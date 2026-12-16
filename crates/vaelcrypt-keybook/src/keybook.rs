//! Persistent `SQLite` recipient keybook, TOFU forge pinning, and recipient list resolution.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
    sync::Arc,
    time::Duration,
};

use neotales_crypto_file::{PqcAssessment, Recipient};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, TransactionBehavior, limits::Limit, params,
};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization as _;

use crate::{
    MAX_RECIPIENTS,
    error::{Error, ErrorCode, Result},
    remote::{FetchedKeys, RemoteSource, valid_slug},
};

pub(crate) const APPLICATION_ID: i64 = 0x5643_5259;
pub(crate) const KEYBOOK_VERSION: i64 = 2;
const MAX_GROUP_DEPTH: usize = 32;
const MAX_RESOLUTION_STEPS: usize = 8192;
const MAX_CHAINS_PER_NODE: usize = 64;

/// A snapshot of one contact's pinned public keys.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Contact {
    /// Local name or canonical `provider:handle`.
    pub name: String,
    /// Unix timestamp in seconds of the last applied pin set.
    pub pinned_at_unix: i64,
    /// Current keys, ordered by canonical public key text.
    pub keys: Vec<Recipient>,
}

impl Contact {
    /// Returns the overall post-quantum classification across this contact's pinned keys.
    #[must_use]
    pub fn pqc_assessment(&self) -> PqcAssessment {
        assess_recipients_pqc(&self.keys)
    }

    /// Returns a JSON-serializable summary of this contact and its keys.
    #[must_use]
    pub fn to_json_summary(&self) -> ContactSummary {
        ContactSummary {
            name: self.name.clone(),
            pinned_at_unix: self.pinned_at_unix,
            keys: self
                .keys
                .iter()
                .map(|key| KeySummary {
                    key: key.as_str().to_owned(),
                    kind: key.kind().as_str().to_owned(),
                    fingerprint: key.fingerprint().to_string(),
                    post_quantum: key.is_post_quantum(),
                })
                .collect(),
        }
    }
}

/// JSON-serializable summary of a [`Contact`] for CLI `--json` output.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ContactSummary {
    /// Contact name or canonical `provider:handle`.
    pub name: String,
    /// Unix timestamp in seconds of the last pin update.
    pub pinned_at_unix: i64,
    /// Pinned public keys.
    pub keys: Vec<KeySummary>,
}

/// JSON-serializable summary of one public key.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct KeySummary {
    /// Canonical recipient string.
    pub key: String,
    /// Recipient algorithm/format name.
    pub kind: String,
    /// `SHA256:<b64>` fingerprint.
    pub fingerprint: String,
    /// Whether this key is post-quantum hybrid.
    pub post_quantum: bool,
}

/// An explicit contact, individual public key, or nested recipient list (group).
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Member {
    /// Pinned local or forge contact by name.
    Contact(String),
    /// An individual public recipient.
    Key(Recipient),
    /// A nested recipient list by name (stored without `@` prefix).
    Group(String),
}

impl Member {
    /// Parses a CLI member operand: `@<list>` becomes [`Member::Group`], valid recipient
    /// strings become [`Member::Key`], and valid contact names become [`Member::Contact`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`] if the token is neither a valid recipient,
    /// `@<list>`, nor a valid contact/forge name.
    pub fn parse(token: &str) -> Result<Self> {
        if let Some(group) = token.strip_prefix('@') {
            check_name(group)?;
            return Ok(Self::Group(group.to_owned()));
        }
        if let Ok(key) = Recipient::parse(token) {
            return Ok(Self::Key(key));
        }
        let normalized = normalize_contact(token)?;
        Ok(Self::Contact(normalized))
    }

    /// Formats this member as a CLI operand (`@<list>`, `<contact>`, or `<key>`).
    #[must_use]
    pub fn to_cli_token(&self) -> String {
        match self {
            Self::Contact(name) => name.clone(),
            Self::Key(key) => key.as_str().to_owned(),
            Self::Group(name) => format!("@{name}"),
        }
    }
}

/// One deduplicated resolved recipient with its post-quantum classification and
/// exact attribution back to the requested top-level selections.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ResolvedRecipient {
    /// The canonical recipient to review and use for encryption.
    pub recipient: Recipient,
    /// Zero-based indices into the input slice passed to resolution, in input order.
    pub source_indices: Vec<usize>,
    /// Attribution chains from top-level selections to this key (e.g., `["@eng", "@crypto", "alice"]`).
    pub attribution_chains: Vec<Vec<String>>,
}

impl ResolvedRecipient {
    /// Constructs a [`ResolvedRecipient`] entry.
    #[must_use]
    pub const fn new(
        recipient: Recipient,
        source_indices: Vec<usize>,
        attribution_chains: Vec<Vec<String>>,
    ) -> Self {
        Self {
            recipient,
            source_indices,
            attribution_chains,
        }
    }

    /// Returns `true` if this recipient uses post-quantum hybrid cryptography.
    #[must_use]
    pub const fn is_post_quantum(&self) -> bool {
        self.recipient.is_post_quantum()
    }

    /// Returns [`PqcAssessment::PostQuantum`] or [`PqcAssessment::ClassicalOnly`]
    /// for this individual recipient.
    #[must_use]
    pub const fn pqc_assessment(&self) -> PqcAssessment {
        if self.recipient.is_post_quantum() {
            PqcAssessment::PostQuantum
        } else {
            PqcAssessment::ClassicalOnly
        }
    }

    /// Returns a JSON-serializable summary for `vcrypt list resolve --json`.
    #[must_use]
    pub fn to_json_summary(&self) -> ResolvedRecipientSummary {
        ResolvedRecipientSummary {
            recipient: self.recipient.as_str().to_owned(),
            kind: self.recipient.kind().as_str().to_owned(),
            fingerprint: self.recipient.fingerprint().to_string(),
            post_quantum: self.is_post_quantum(),
            source_indices: self.source_indices.clone(),
            attribution_chains: self.attribution_chains.clone(),
        }
    }
}

/// JSON-serializable summary of a [`ResolvedRecipient`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ResolvedRecipientSummary {
    /// Canonical public recipient string.
    pub recipient: String,
    /// Algorithm/format identifier.
    pub kind: String,
    /// `SHA256:<b64>` fingerprint.
    pub fingerprint: String,
    /// Whether this recipient is post-quantum hybrid.
    pub post_quantum: bool,
    /// Zero-based indices of top-level selections contributing this key.
    pub source_indices: Vec<usize>,
    /// Attribution paths from top-level selections to this key.
    pub attribution_chains: Vec<Vec<String>>,
}

/// Computes the aggregate [`PqcAssessment`] across a slice of recipients.
#[must_use]
pub fn assess_recipients_pqc(recipients: &[Recipient]) -> PqcAssessment {
    if recipients.is_empty() {
        return PqcAssessment::Unknown;
    }
    let pq_count = recipients.iter().filter(|r| r.is_post_quantum()).count();
    if pq_count == recipients.len() {
        PqcAssessment::PostQuantum
    } else if pq_count == 0 {
        PqcAssessment::ClassicalOnly
    } else {
        PqcAssessment::MixedClassical
    }
}

/// Computes the aggregate [`PqcAssessment`] across resolved recipients.
#[must_use]
pub fn assess_resolved_pqc(resolved: &[ResolvedRecipient]) -> PqcAssessment {
    if resolved.is_empty() {
        return PqcAssessment::Unknown;
    }
    let pq_count = resolved.iter().filter(|r| r.is_post_quantum()).count();
    if pq_count == resolved.len() {
        PqcAssessment::PostQuantum
    } else if pq_count == 0 {
        PqcAssessment::ClassicalOnly
    } else {
        PqcAssessment::MixedClassical
    }
}

/// An inspected group's direct members and revision used for checked writes.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct GroupInspection {
    name: String,
    revision: [u8; 16],
    members: Vec<Member>,
    parents: Vec<String>,
}

impl GroupInspection {
    /// The exact group name that was inspected.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Direct members in deterministic order.
    #[must_use]
    pub fn members(&self) -> &[Member] {
        &self.members
    }

    /// Groups with a direct reference to this group, in name order.
    #[must_use]
    pub fn parents(&self) -> &[String] {
        &self.parents
    }
}

/// Exact pins and group references for a proposed saved-contact removal.
#[derive(Debug)]
#[non_exhaustive]
pub struct ContactRemoval {
    origin: Arc<()>,
    token: Arc<()>,
    change: i64,
    name: String,
    keys: Vec<Recipient>,
    groups: Vec<String>,
}

impl ContactRemoval {
    /// The exact stored contact name (local name or canonical forge account).
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Every pin that would be removed from this contact.
    #[must_use]
    pub fn keys(&self) -> &[Recipient] {
        &self.keys
    }

    /// Groups that would lose their direct reference to this contact, in name order.
    #[must_use]
    pub fn groups(&self) -> &[String] {
        &self.groups
    }
}

/// A snapshot of a target group and the exact members proposed for addition.
#[derive(Debug)]
#[non_exhaustive]
pub struct GroupAddition {
    target: String,
    target_revision: [u8; 16],
    members: Vec<Member>,
    group_revisions: BTreeMap<String, [u8; 16]>,
    contact_revisions: BTreeMap<String, i64>,
}

impl GroupAddition {
    /// The group that will receive the reviewed members.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The proposed members in input order, excluding any unchecked members.
    #[must_use]
    pub fn members(&self) -> &[Member] {
        &self.members
    }

    /// Drops one proposed member and returns it, or `None` for an invalid index.
    pub fn uncheck(&mut self, index: usize) -> Option<Member> {
        (index < self.members.len()).then(|| self.members.remove(index))
    }
}

/// A frozen, untrusted proposal for a first forge import or pin refresh.
#[derive(Debug)]
#[non_exhaustive]
pub struct PinUpdate {
    origin: Arc<()>,
    fetched: FetchedKeys,
    revision: Option<i64>,
    change: i64,
    previous: Vec<Recipient>,
    added: Vec<Recipient>,
    removed: Vec<Recipient>,
}

impl PinUpdate {
    /// Returns the exact response being proposed, including skipped types.
    #[must_use]
    pub const fn fetched(&self) -> &FetchedKeys {
        &self.fetched
    }

    /// Returns newly observed keys, sorted by canonical key.
    #[must_use]
    pub fn added(&self) -> &[Recipient] {
        &self.added
    }

    /// Returns previously pinned keys missing from this observation.
    #[must_use]
    pub fn removed(&self) -> &[Recipient] {
        &self.removed
    }

    /// Whether this proposal changes the trusted pin set.
    #[must_use]
    pub const fn changed(&self) -> bool {
        !self.added.is_empty() || !self.removed.is_empty()
    }
}

/// A local `SQLite` keybook storing pinned public recipients and named recipient lists.
#[derive(Debug)]
pub struct Keybook {
    database: Connection,
    origin: Arc<()>,
    removal_review: Option<Arc<()>>,
}

impl Keybook {
    /// Opens the shared per-user keybook in the native user data directory.
    ///
    /// Creates a missing directory and database with `0700`/`0600` permissions on Unix,
    /// performs zero network access, and rejects non-private directories/files/sidecars.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::KeybookNotPrivate`] if permissions/ownership fail validation,
    /// [`ErrorCode::SchemaMismatch`] on unrecognized schemas, or [`ErrorCode::DatabaseFailure`].
    pub fn for_user() -> Result<Self> {
        let dirs = directories::ProjectDirs::from("", "", "vaelcrypt").ok_or_else(|| {
            Error::from(io::Error::new(
                io::ErrorKind::NotFound,
                "user data directory unavailable",
            ))
        })?;
        let dir = dirs.data_local_dir();
        let path = dir.join("keybook.sqlite3");
        #[cfg(unix)]
        prepare_private_keybook(dir, &path)?;
        #[cfg(not(unix))]
        std::fs::create_dir_all(dir)?;
        Self::open(&path)
    }

    /// Opens or initializes a keybook at `path` (parent directory must exist).
    ///
    /// Upgrades v1 databases to v2 in place and refuses unknown schemas.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::SchemaMismatch`], [`ErrorCode::DatabaseBusy`], or
    /// [`ErrorCode::DatabaseFailure`].
    pub fn open(path: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use rustix::{
                fs::{Mode, OFlags, open},
                io::Errno,
            };
            match open(
                path,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            ) {
                Ok(_) | Err(Errno::EXIST) => {}
                Err(Errno::LOOP) => {
                    return Err(Error::new(
                        ErrorCode::KeybookNotPrivate,
                        "keybook database path is a symlink",
                    ));
                }
                Err(err) => return Err(io::Error::from(err).into()),
            }
        }
        let flags =
            (OpenFlags::default() - OpenFlags::SQLITE_OPEN_URI) | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let mut database = Connection::open_with_flags(path, flags)?;
        database.busy_timeout(Duration::from_secs(5))?;
        database.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
        database.set_limit(Limit::SQLITE_LIMIT_LENGTH, 64 * 1024)?;
        database.set_limit(Limit::SQLITE_LIMIT_TRIGGER_DEPTH, 8)?;
        database.execute_batch("PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF;")?;

        let transaction = database.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let app_id: i64 = transaction.pragma_query_value(None, "application_id", |v| v.get(0))?;
        let version: i64 = transaction.pragma_query_value(None, "user_version", |v| v.get(0))?;
        match (app_id, version) {
            (APPLICATION_ID, 1 | KEYBOOK_VERSION) => {}
            (0, 0) => {
                let objects: i64 =
                    transaction
                        .query_row("SELECT count(*) FROM sqlite_schema", [], |v| v.get(0))?;
                if objects != 0 {
                    return Err(Error::new(
                        ErrorCode::SchemaMismatch,
                        "non-empty database is not a vaelcrypt keybook",
                    ));
                }
                transaction.execute_batch(
                    "CREATE TABLE contacts (
                         name TEXT PRIMARY KEY, revision INTEGER NOT NULL, pinned_at INTEGER NOT NULL
                     ) STRICT;
                     CREATE TABLE pins (
                         contact TEXT NOT NULL REFERENCES contacts(name), key TEXT NOT NULL,
                         kind TEXT NOT NULL, fingerprint TEXT NOT NULL,
                         PRIMARY KEY (contact, key)
                     ) STRICT;
                     CREATE TABLE groups (name TEXT PRIMARY KEY) STRICT;
                     CREATE TABLE members (
                         parent TEXT NOT NULL REFERENCES groups(name),
                         kind TEXT NOT NULL CHECK (kind IN ('contact','group','key')),
                         value TEXT NOT NULL,
                         PRIMARY KEY (parent, kind, value)
                     ) STRICT;",
                )?;
                transaction.pragma_update(None, "application_id", APPLICATION_ID)?;
            }
            _ => {
                return Err(Error::new(
                    ErrorCode::SchemaMismatch,
                    "unsupported keybook application_id or schema version",
                ));
            }
        }
        if version < KEYBOOK_VERSION {
            transaction.execute_batch(
                "ALTER TABLE groups ADD COLUMN revision BLOB NOT NULL DEFAULT X''
                    CHECK(length(revision) IN (0, 16));
                 UPDATE groups SET revision = randomblob(16);
                 CREATE TRIGGER members_insert_revision AFTER INSERT ON members BEGIN
                     UPDATE groups SET revision = randomblob(16)
                         WHERE name = NEW.parent OR (NEW.kind = 'group' AND name = NEW.value);
                 END;
                 CREATE TRIGGER members_delete_revision AFTER DELETE ON members BEGIN
                     UPDATE groups SET revision = randomblob(16)
                         WHERE name = OLD.parent OR (OLD.kind = 'group' AND name = OLD.value);
                 END;",
            )?;
            transaction.pragma_update(None, "user_version", KEYBOOK_VERSION)?;
        }
        transaction.commit()?;
        Ok(Self {
            database,
            origin: Arc::new(()),
            removal_review: None,
        })
    }

    /// Checks the local contact name syntax accepted by [`Self::add_local_contact`],
    /// including the case-insensitive reserved `age1` prefix.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`] if the name is malformed or reserved.
    pub fn validate_local_name(name: &str) -> Result<()> {
        check_contact_name(name)
    }

    /// Pins one manually supplied recipient under a new local contact name.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`] if `name` is invalid, or
    /// [`ErrorCode::AlreadyExists`] if the contact already exists.
    pub fn add_local_contact(&mut self, name: &str, key: &Recipient) -> Result<()> {
        self.removal_review = None;
        Self::validate_local_name(name)?;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        create_contact(&transaction, name)?;
        insert_pin(&transaction, name, key)?;
        transaction.commit()?;
        Ok(())
    }

    /// Appends an additional public key to an existing local contact.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`] if `name` is not a valid local name,
    /// [`ErrorCode::NotFound`] if the contact does not exist,
    /// [`ErrorCode::AlreadyExists`] if the key is already pinned to this contact, or
    /// [`ErrorCode::LimitExceeded`] if the contact already has `128` keys.
    pub fn add_local_key(&mut self, name: &str, key: &Recipient) -> Result<()> {
        self.removal_review = None;
        Self::validate_local_name(name)?;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if contact_revision(&transaction, name)?.is_none() {
            return Err(Error::new(ErrorCode::NotFound, "contact not found"));
        }
        let existing = pinned_keys(&transaction, name)?;
        if existing.iter().any(|item| item.as_str() == key.as_str()) {
            return Err(Error::new(
                ErrorCode::AlreadyExists,
                "key is already pinned to this contact",
            ));
        }
        if existing.len() >= MAX_RECIPIENTS {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "contact exceeds maximum key count",
            ));
        }
        bump_contact_revision(&transaction, name)?;
        insert_pin(&transaction, name, key)?;
        transaction.commit()?;
        Ok(())
    }

    /// Removes one key identified by its `SHA256:...` fingerprint from a local contact.
    ///
    /// Rejects removing the last remaining key on a contact (use [`Self::remove_contact`]
    /// or [`Self::remove_reviewed_contact`] instead).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`] for non-local/invalid names,
    /// [`ErrorCode::NotFound`] if the contact or fingerprint does not exist, or
    /// [`ErrorCode::CannotRemoveLastKey`] if removing it would leave the contact empty.
    pub fn remove_local_key(&mut self, name: &str, fingerprint: &str) -> Result<Recipient> {
        self.removal_review = None;
        Self::validate_local_name(name)?;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if contact_revision(&transaction, name)?.is_none() {
            return Err(Error::new(ErrorCode::NotFound, "contact not found"));
        }
        let existing = pinned_keys(&transaction, name)?;
        let matched = existing
            .iter()
            .find(|key| key.fingerprint().as_str() == fingerprint)
            .cloned()
            .ok_or_else(|| Error::new(ErrorCode::NotFound, "key fingerprint not found"))?;
        if existing.len() <= 1 {
            return Err(Error::new(
                ErrorCode::CannotRemoveLastKey,
                "cannot remove the last key from a contact; remove the contact instead",
            ));
        }
        let deleted = transaction.execute(
            "DELETE FROM pins WHERE contact = ?1 AND key = ?2",
            params![name, matched.as_str()],
        )?;
        if deleted == 0 {
            return Err(Error::new(ErrorCode::NotFound, "key pin not found"));
        }
        bump_contact_revision(&transaction, name)?;
        transaction.commit()?;
        Ok(matched)
    }

    /// Renames a contact atomically across `contacts`, `pins`, and `members`,
    /// bumping affected group revisions.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`] if either name is invalid (or `new` is a forge handle),
    /// [`ErrorCode::NotFound`] if `old` does not exist, or
    /// [`ErrorCode::AlreadyExists`] if `new` already exists.
    pub fn rename_contact(&mut self, old: &str, new: &str) -> Result<()> {
        self.removal_review = None;
        let old_canonical = normalize_contact(old)?;
        check_contact_name(new)?;

        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(i64, i64)> = transaction
            .query_row(
                "SELECT revision, pinned_at FROM contacts WHERE name = ?1",
                [&old_canonical],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((rev, pinned_at)) = row else {
            return Err(Error::new(ErrorCode::NotFound, "contact not found"));
        };
        if contact_revision(&transaction, new)?.is_some() {
            return Err(Error::new(
                ErrorCode::AlreadyExists,
                "target contact name already exists",
            ));
        }
        let next_rev = rev.saturating_add(1);
        transaction.execute(
            "INSERT INTO contacts (name, revision, pinned_at) VALUES (?1, ?2, ?3)",
            params![new, next_rev, pinned_at],
        )?;
        transaction.execute(
            "UPDATE pins SET contact = ?1 WHERE contact = ?2",
            params![new, &old_canonical],
        )?;
        transaction.execute(
            "UPDATE groups SET revision = randomblob(16)
             WHERE name IN (SELECT parent FROM members WHERE kind = 'contact' AND value = ?1)",
            [&old_canonical],
        )?;
        transaction.execute(
            "UPDATE members SET value = ?1 WHERE kind = 'contact' AND value = ?2",
            params![new, &old_canonical],
        )?;
        transaction.execute("DELETE FROM contacts WHERE name = ?1", [&old_canonical])?;
        transaction.commit()?;
        Ok(())
    }

    /// Inspects a saved contact and its direct group references prior to removal.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`] or [`ErrorCode::NotFound`].
    pub fn review_remove_contact(&mut self, name: &str) -> Result<ContactRemoval> {
        let name = normalize_contact(name)?;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if contact_revision(&transaction, &name)?.is_none() {
            return Err(Error::new(ErrorCode::NotFound, "contact not found"));
        }
        let change = data_version(&transaction)?;
        let keys = pinned_keys(&transaction, &name)?;
        let groups = inbound_groups(&transaction, "contact", &name)?;
        transaction.commit()?;
        let token = Arc::new(());
        self.removal_review = Some(token.clone());
        Ok(ContactRemoval {
            origin: self.origin.clone(),
            token,
            change,
            name,
            keys,
            groups,
        })
    }

    /// Removes a reviewed contact, all its pins, and its incoming group references atomically.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::WrongKeybook`] if prepared on another instance or
    /// [`ErrorCode::StaleContact`] if the database changed since review.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "consumes one-shot contact removal review capability"
    )]
    pub fn remove_reviewed_contact(&mut self, review: ContactRemoval) -> Result<()> {
        if !Arc::ptr_eq(&self.origin, &review.origin) {
            return Err(Error::new(
                ErrorCode::WrongKeybook,
                "contact removal review belongs to another keybook instance",
            ));
        }
        let old = self.removal_review.take();
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !old.is_some_and(|token| Arc::ptr_eq(&token, &review.token))
            || data_version(&transaction)? != review.change
        {
            return Err(Error::new(
                ErrorCode::StaleContact,
                "keybook changed since contact removal review",
            ));
        }
        delete_contact_rows(&transaction, &review.name)?;
        transaction.commit()?;
        Ok(())
    }

    /// Directly removes a contact, all its pins, and its incoming group references atomically.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`] or [`ErrorCode::NotFound`].
    pub fn remove_contact(&mut self, name: &str) -> Result<()> {
        self.removal_review = None;
        let name = normalize_contact(name)?;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if contact_revision(&transaction, &name)?.is_none() {
            return Err(Error::new(ErrorCode::NotFound, "contact not found"));
        }
        delete_contact_rows(&transaction, &name)?;
        transaction.commit()?;
        Ok(())
    }

    /// Retrieves a single contact by local name or canonical `provider:handle`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`], [`ErrorCode::NotFound`], or [`ErrorCode::SchemaMismatch`].
    pub fn get_contact(&self, name_or_account: &str) -> Result<Contact> {
        let canonical = normalize_contact(name_or_account)?;
        let transaction = self.database.unchecked_transaction()?;
        let row: Option<(String, i64)> = transaction
            .query_row(
                "SELECT name, pinned_at FROM contacts WHERE name = ?1",
                [&canonical],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((name, pinned_at_unix)) = row else {
            return Err(Error::new(ErrorCode::NotFound, "contact not found"));
        };
        let keys = pinned_keys(&transaction, &name)?;
        transaction.commit()?;
        Ok(Contact {
            name,
            pinned_at_unix,
            keys,
        })
    }

    /// Lists contacts by name, optionally filtered by a literal substring matching
    /// contact name, key kind, or fingerprint.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::SchemaMismatch`] or [`ErrorCode::DatabaseFailure`].
    pub fn list_contacts(&self, search: Option<&str>) -> Result<Vec<Contact>> {
        let normalized_search = search.map(|term| term.nfc().collect::<String>());
        let transaction = self.database.unchecked_transaction()?;
        let result = {
            let mut statement = transaction.prepare(
                "SELECT name, pinned_at FROM contacts WHERE ?1 IS NULL
                 OR instr(lower(name), lower(?1)) > 0 OR EXISTS (
                     SELECT 1 FROM pins WHERE contact = name
                     AND (instr(fingerprint, ?1) > 0 OR instr(kind, lower(?1)) > 0)
                 ) ORDER BY name",
            )?;
            statement
                .query_map([normalized_search.as_deref()], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                })?
                .map(|row| {
                    let (name, pinned_at_unix) = row?;
                    if normalize_contact(&name)? != name {
                        return Err(Error::new(
                            ErrorCode::SchemaMismatch,
                            "invalid contact name in database",
                        ));
                    }
                    let keys = pinned_keys(&transaction, &name)?;
                    Ok(Contact {
                        name,
                        pinned_at_unix,
                        keys,
                    })
                })
                .collect::<Result<Vec<_>>>()?
        };
        transaction.commit()?;
        Ok(result)
    }

    /// Previews a first TOFU forge import without mutating trusted pins.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::AlreadyExists`] if the forge account is already pinned.
    pub fn preview_forge_import(&self, fetched: FetchedKeys) -> Result<PinUpdate> {
        self.preview(fetched, false)
    }

    /// Previews a refresh of an already-pinned forge account against a snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotFound`] if the forge account has never been pinned.
    pub fn preview_forge_refresh(&self, fetched: FetchedKeys) -> Result<PinUpdate> {
        self.preview(fetched, true)
    }

    fn preview(&self, fetched: FetchedKeys, refresh: bool) -> Result<PinUpdate> {
        let name = fetched.source().to_string();
        let transaction =
            rusqlite::Transaction::new_unchecked(&self.database, TransactionBehavior::Immediate)?;
        let change = data_version(&transaction)?;
        let revision = contact_revision(&transaction, &name)?;
        match (refresh, revision.is_some()) {
            (false, true) => {
                return Err(Error::new(
                    ErrorCode::AlreadyExists,
                    "forge account is already pinned; use refresh instead",
                ));
            }
            (true, false) => {
                return Err(Error::new(
                    ErrorCode::NotFound,
                    "forge account is not yet pinned",
                ));
            }
            _ => {}
        }
        let previous = pinned_keys(&transaction, &name)?;
        transaction.commit()?;
        let added = key_difference(fetched.keys(), &previous);
        let removed = key_difference(&previous, fetched.keys());
        Ok(PinUpdate {
            origin: Arc::clone(&self.origin),
            fetched,
            revision,
            change,
            previous,
            added,
            removed,
        })
    }

    /// Atomically persists a reviewed [`PinUpdate`] proposal onto this [`Keybook`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::WrongKeybook`] if prepared on another instance, or
    /// [`ErrorCode::StaleUpdate`] if the database changed since preview.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "consumes one-shot TOFU pin update proposal"
    )]
    pub fn save_reviewed_forge_pins(&mut self, approved: PinUpdate) -> Result<()> {
        self.removal_review = None;
        if !Arc::ptr_eq(&self.origin, &approved.origin) {
            return Err(Error::new(
                ErrorCode::WrongKeybook,
                "pin update belongs to another keybook instance",
            ));
        }
        let name = approved.fetched.source().to_string();
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let revision = contact_revision(&transaction, &name)?;
        let keys = pinned_keys(&transaction, &name)?;
        if data_version(&transaction)? != approved.change
            || revision != approved.revision
            || !keys
                .iter()
                .map(Recipient::as_str)
                .eq(approved.previous.iter().map(Recipient::as_str))
        {
            return Err(Error::new(
                ErrorCode::StaleUpdate,
                "keybook pins changed since preview",
            ));
        }
        if approved.changed() {
            if revision.is_some() {
                bump_contact_revision(&transaction, &name)?;
                transaction.execute("DELETE FROM pins WHERE contact = ?1", [&name])?;
            } else {
                create_contact(&transaction, &name)?;
            }
            for key in approved.fetched.keys() {
                insert_pin(&transaction, &name, key)?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    /// Creates an empty recipient list (group).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`] or [`ErrorCode::AlreadyExists`].
    pub fn create_group(&mut self, name: &str) -> Result<()> {
        self.removal_review = None;
        check_name(name)?;
        let inserted = self.database.execute(
            "INSERT OR IGNORE INTO groups (name, revision) VALUES (?1, randomblob(16))",
            [name],
        )?;
        if inserted == 0 {
            Err(Error::new(
                ErrorCode::AlreadyExists,
                "recipient list already exists",
            ))
        } else {
            Ok(())
        }
    }

    /// Deletes a recipient list and all inbound nested references without deleting contacts.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`] or [`ErrorCode::NotFound`].
    pub fn delete_group(&mut self, name: &str) -> Result<()> {
        self.removal_review = None;
        check_name(name)?;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_group(&transaction, name)?;
        delete_group_rows(&transaction, name)?;
        transaction.commit()?;
        Ok(())
    }

    /// Deletes an inspected group only if its revision still matches.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::StaleGroup`] if the group or inbound edges changed.
    pub fn delete_inspected_group(&mut self, inspection: &GroupInspection) -> Result<()> {
        self.removal_review = None;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_inspection(&transaction, inspection)?;
        delete_group_rows(&transaction, inspection.name())?;
        transaction.commit()?;
        Ok(())
    }

    /// Atomically renames a recipient list across `groups` and nested `@old` member edges.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`] if either name is invalid,
    /// [`ErrorCode::NotFound`] if `old` does not exist, or
    /// [`ErrorCode::AlreadyExists`] if `new` already exists.
    pub fn rename_group(&mut self, old: &str, new: &str) -> Result<()> {
        self.removal_review = None;
        check_name(old)?;
        check_name(new)?;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_group(&transaction, old)?;
        if group_revision(&transaction, new)?.is_some() {
            return Err(Error::new(
                ErrorCode::AlreadyExists,
                "target recipient list already exists",
            ));
        }
        transaction.execute(
            "INSERT INTO groups (name, revision) VALUES (?1, randomblob(16))",
            [new],
        )?;
        transaction.execute(
            "UPDATE groups SET revision = randomblob(16)
             WHERE name IN (SELECT parent FROM members WHERE kind = 'group' AND value = ?1)",
            [old],
        )?;
        transaction.execute(
            "UPDATE members SET parent = ?1 WHERE parent = ?2",
            params![new, old],
        )?;
        transaction.execute(
            "UPDATE members SET value = ?1 WHERE kind = 'group' AND value = ?2",
            params![new, old],
        )?;
        transaction.execute("DELETE FROM groups WHERE name = ?1", [old])?;
        transaction.commit()?;
        Ok(())
    }

    /// Lists all recipient list names in lexical order.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::SchemaMismatch`] or [`ErrorCode::DatabaseFailure`].
    pub fn list_groups(&self) -> Result<Vec<String>> {
        let mut statement = self
            .database
            .prepare("SELECT name FROM groups ORDER BY name")?;
        let groups = statement.query_map([], |row| row.get::<_, String>(0))?;
        groups
            .map(|group| {
                let name = group?;
                check_name(&name)?;
                Ok(name)
            })
            .collect()
    }

    /// Returns direct members of `name` ordered by member kind and value.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`], [`ErrorCode::NotFound`], or [`ErrorCode::SchemaMismatch`].
    pub fn group_members(&self, name: &str) -> Result<Vec<Member>> {
        check_name(name)?;
        let transaction = self.database.unchecked_transaction()?;
        let members = group_members(&transaction, name)?;
        transaction.commit()?;
        Ok(members)
    }

    /// Reads direct members, inbound parent groups, and revision of `name`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`], [`ErrorCode::NotFound`], or [`ErrorCode::SchemaMismatch`].
    pub fn inspect_group(&self, name: &str) -> Result<GroupInspection> {
        check_name(name)?;
        let transaction = self.database.unchecked_transaction()?;
        let revision = group_revision(&transaction, name)?
            .ok_or_else(|| Error::new(ErrorCode::NotFound, "recipient list not found"))?;
        let members = group_members(&transaction, name)?;
        let parents = inbound_groups(&transaction, "group", name)?;
        transaction.commit()?;
        Ok(GroupInspection {
            name: name.to_owned(),
            revision,
            members,
            parents,
        })
    }

    /// Alias for [`Self::inspect_group`].
    ///
    /// # Errors
    ///
    /// Same as [`Self::inspect_group`].
    pub fn show_group(&self, name: &str) -> Result<GroupInspection> {
        self.inspect_group(name)
    }

    /// Adds one or more contacts, nested groups, or public keys to `group` atomically.
    ///
    /// Duplicate memberships are no-ops; missing targets or cycles reject the batch.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`], [`ErrorCode::NotFound`],
    /// [`ErrorCode::GroupCycle`], or [`ErrorCode::LimitExceeded`].
    pub fn add_group_members(&mut self, group: &str, members: &[Member]) -> Result<()> {
        self.removal_review = None;
        check_name(group)?;
        if members.len() > MAX_RECIPIENTS {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "too many members in batch",
            ));
        }
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        add_member_rows(&transaction, group, members)?;
        transaction.commit()?;
        Ok(())
    }

    /// Removes one or more direct members from `group` atomically without deleting
    /// underlying contacts, pins, or nested groups.
    ///
    /// If any specified member is not a direct member of `group`, the entire batch fails
    /// with [`ErrorCode::NotFound`] and leaves `group` unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`], [`ErrorCode::NotFound`], or [`ErrorCode::LimitExceeded`].
    pub fn remove_group_members(&mut self, group: &str, members: &[Member]) -> Result<()> {
        self.removal_review = None;
        check_name(group)?;
        if members.len() > MAX_RECIPIENTS {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "too many members in batch",
            ));
        }
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_group(&transaction, group)?;
        for member in members {
            remove_member_row(&transaction, group, member)?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Snapshots `target` and proposed additions for review.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidName`], [`ErrorCode::NotFound`], or [`ErrorCode::LimitExceeded`].
    pub fn review_add_members(&self, target: &str, members: Vec<Member>) -> Result<GroupAddition> {
        self.review_addition(target, None, members)
    }

    /// Snapshots proposed additions only if `target` still matches `inspection`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::StaleGroup`], [`ErrorCode::InvalidName`], [`ErrorCode::NotFound`],
    /// or [`ErrorCode::LimitExceeded`].
    pub fn review_inspected_addition(
        &self,
        target: &GroupInspection,
        members: Vec<Member>,
    ) -> Result<GroupAddition> {
        self.review_addition(target.name(), Some(target.revision), members)
    }

    fn review_addition(
        &self,
        target: &str,
        expected: Option<[u8; 16]>,
        members: Vec<Member>,
    ) -> Result<GroupAddition> {
        check_name(target)?;
        if members.len() > MAX_RECIPIENTS {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "too many members in batch",
            ));
        }
        let transaction = self.database.unchecked_transaction()?;
        if let Some(expected) = expected {
            require_revision(&transaction, target, expected)?;
        }
        let target_revision = group_revision(&transaction, target)?
            .ok_or_else(|| Error::new(ErrorCode::NotFound, "recipient list not found"))?;
        let mut group_revisions = BTreeMap::new();
        let mut contact_revisions = BTreeMap::new();
        for member in &members {
            match member {
                Member::Group(name) => {
                    check_name(name)?;
                    let rev = group_revision(&transaction, name)?.ok_or_else(|| {
                        Error::new(ErrorCode::NotFound, "nested recipient list not found")
                    })?;
                    group_revisions.entry(name.clone()).or_insert(rev);
                }
                Member::Contact(name) => {
                    let canonical = normalize_contact(name)?;
                    let rev = contact_revision(&transaction, &canonical)?
                        .ok_or_else(|| Error::new(ErrorCode::NotFound, "contact not found"))?;
                    contact_revisions.insert(name.clone(), rev);
                }
                Member::Key(_) => {}
            }
        }
        transaction.commit()?;
        Ok(GroupAddition {
            target: target.to_owned(),
            target_revision,
            members,
            group_revisions,
            contact_revisions,
        })
    }

    /// Applies a reviewed [`GroupAddition`] if all checked revisions still match.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::StaleGroup`], [`ErrorCode::StaleContact`], [`ErrorCode::NotFound`],
    /// or [`ErrorCode::GroupCycle`].
    #[allow(
        clippy::needless_pass_by_value,
        reason = "consumes one-shot group addition proposal"
    )]
    pub fn apply_group_addition(&mut self, addition: GroupAddition) -> Result<()> {
        self.removal_review = None;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_revision(&transaction, &addition.target, addition.target_revision)?;
        for member in &addition.members {
            match member {
                Member::Group(name) => {
                    require_revision(&transaction, name, addition.group_revisions[name])?;
                }
                Member::Contact(name)
                    if contact_revision(&transaction, &normalize_contact(name)?)?
                        != Some(addition.contact_revisions[name]) =>
                {
                    return Err(Error::new(
                        ErrorCode::StaleContact,
                        "contact changed since addition review",
                    ));
                }
                _ => {}
            }
        }
        add_member_rows(&transaction, &addition.target, &addition.members)?;
        transaction.commit()?;
        Ok(())
    }

    /// Removes the direct member at `index` in `inspection` if the group revision still matches.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NotFound`] if `index` is out of bounds or
    /// [`ErrorCode::StaleGroup`] if the group changed since inspection.
    pub fn remove_inspected_member(
        &mut self,
        inspection: &GroupInspection,
        index: usize,
    ) -> Result<()> {
        self.removal_review = None;
        let member = inspection
            .members()
            .get(index)
            .ok_or_else(|| Error::new(ErrorCode::NotFound, "member index out of range"))?;
        let transaction = self
            .database
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_inspection(&transaction, inspection)?;
        remove_member_row(&transaction, inspection.name(), member)?;
        transaction.commit()?;
        Ok(())
    }

    /// Resolves members into deduplicated recipients sorted by canonical key.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NoKeys`], [`ErrorCode::NotFound`], [`ErrorCode::EmptyGroup`],
    /// [`ErrorCode::GroupCycle`], or [`ErrorCode::LimitExceeded`].
    pub fn resolve(&self, members: &[Member]) -> Result<Vec<Recipient>> {
        Ok(self
            .resolve_internal(members)?
            .keys
            .into_values()
            .map(|item| item.recipient)
            .collect())
    }

    /// Resolves recipient list names (with optional `@` prefix) into deduplicated
    /// [`ResolvedRecipient`] records with post-quantum status and attribution chains.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NoKeys`], [`ErrorCode::InvalidName`], [`ErrorCode::NotFound`],
    /// [`ErrorCode::EmptyGroup`], [`ErrorCode::GroupCycle`], or [`ErrorCode::LimitExceeded`].
    pub fn resolve_with_sources(&self, list_names: &[String]) -> Result<Vec<ResolvedRecipient>> {
        let mut members = Vec::with_capacity(list_names.len());
        for raw in list_names {
            let trimmed = raw.strip_prefix('@').unwrap_or(raw);
            check_name(trimmed)?;
            members.push(Member::Group(trimmed.to_owned()));
        }
        self.resolve_members_with_sources(&members)
    }

    /// Like [`Self::resolve_with_sources`], accepting heterogeneous [`Member`] selections
    /// (lists, contacts, and inline recipients).
    ///
    /// # Errors
    ///
    /// Same as [`Self::resolve`].
    pub fn resolve_members_with_sources(
        &self,
        members: &[Member],
    ) -> Result<Vec<ResolvedRecipient>> {
        let resolution = self.resolve_internal(members)?;
        Ok(resolution
            .keys
            .into_values()
            .map(|item| {
                let source_indices = resolution
                    .selections
                    .iter()
                    .enumerate()
                    .filter_map(|(index, mask)| (mask & item.bit != 0).then_some(index))
                    .collect();
                let mut attribution_chains = Vec::new();
                for chain in &resolution.chains {
                    if (chain.mask & item.bit) != 0 && !attribution_chains.contains(&chain.path) {
                        attribution_chains.push(chain.path.clone());
                    }
                }
                ResolvedRecipient {
                    recipient: item.recipient,
                    source_indices,
                    attribution_chains,
                }
            })
            .collect())
    }

    fn resolve_internal(&self, members: &[Member]) -> Result<Resolution> {
        if members.is_empty() {
            return Err(Error::new(ErrorCode::NoKeys, "no selections provided"));
        }
        if members.len() > MAX_RESOLUTION_STEPS {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "selection count exceeds resolution limit",
            ));
        }
        let transaction = self.database.unchecked_transaction()?;
        let mut resolver = Resolver {
            database: &transaction,
            keys: BTreeMap::new(),
            active_groups: BTreeSet::new(),
            resolved_groups: BTreeMap::new(),
            resolved_contacts: BTreeMap::new(),
            steps: 0,
        };
        let mut selections = Vec::with_capacity(members.len());
        let mut chains = Vec::new();
        for member in members {
            let outcome = resolver.visit(member, 0)?;
            selections.push(outcome.mask);
            for chain in outcome.chains {
                if chains.len() < MAX_CHAINS_PER_NODE * MAX_RECIPIENTS {
                    chains.push(chain);
                }
            }
        }
        let keys = resolver.keys;
        transaction.commit()?;
        Ok(Resolution {
            keys,
            selections,
            chains,
        })
    }
}

#[cfg(unix)]
fn check_private_fd(file: &std::os::fd::OwnedFd, user: u32, directory: bool) -> Result<()> {
    use rustix::fs::{FileType, fstat};
    let meta = fstat(file).map_err(io::Error::from)?;
    let kind = FileType::from_raw_mode(meta.st_mode);
    let valid_type = if directory {
        kind == FileType::Directory
    } else {
        kind == FileType::RegularFile && meta.st_nlink == 1
    };
    if meta.st_uid != user || (meta.st_mode & 0o077) != 0 || !valid_type {
        return Err(Error::new(
            ErrorCode::KeybookNotPrivate,
            "keybook directory or database must be owned by user with 0700/0600 permissions",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn check_ancestor_fd(file: &std::os::fd::OwnedFd, user: u32) -> Result<()> {
    use rustix::fs::fstat;
    let meta = fstat(file).map_err(io::Error::from)?;
    let sticky_root = meta.st_uid == 0 && (meta.st_mode & 0o1000) != 0;
    if (meta.st_uid != 0 && meta.st_uid != user) || ((meta.st_mode & 0o022) != 0 && !sticky_root) {
        return Err(Error::new(
            ErrorCode::KeybookNotPrivate,
            "keybook ancestor directory is writable by other users",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn prepare_private_keybook(dir: &Path, path: &Path) -> Result<()> {
    use rustix::{
        fs::{Mode, OFlags, mkdirat, open, openat},
        io::Errno,
        process::geteuid,
    };
    use std::path::Component;

    let user = geteuid().as_raw();
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;

    let mut parts = dir.components().peekable();
    if parts.next() != Some(Component::RootDir) || parts.peek().is_none() {
        return Err(Error::new(
            ErrorCode::KeybookNotPrivate,
            "default keybook path must be absolute",
        ));
    }
    let mut parent = open("/", dir_flags, Mode::empty()).map_err(io::Error::from)?;
    check_ancestor_fd(&parent, user)?;

    while let Some(part) = parts.next() {
        let Component::Normal(part) = part else {
            return Err(Error::new(
                ErrorCode::KeybookNotPrivate,
                "invalid path component in keybook directory",
            ));
        };
        let file = match openat(&parent, part, dir_flags, Mode::empty()) {
            Err(Errno::NOENT) => {
                match mkdirat(&parent, part, Mode::RWXU) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(error) => return Err(io::Error::from(error).into()),
                }
                openat(&parent, part, dir_flags, Mode::empty())
            }
            result => result,
        }
        .map_err(|error| match error {
            Errno::LOOP | Errno::NOTDIR => Error::new(
                ErrorCode::KeybookNotPrivate,
                "keybook directory contains a symlink or non-directory",
            ),
            other => io::Error::from(other).into(),
        })?;
        if parts.peek().is_some() {
            check_ancestor_fd(&file, user)?;
        } else {
            check_private_fd(&file, user, true)?;
        }
        parent = file;
    }

    for sidecar in [
        "keybook.sqlite3-journal",
        "keybook.sqlite3-wal",
        "keybook.sqlite3-shm",
    ] {
        match openat(&parent, sidecar, file_flags, Mode::empty()) {
            Ok(file) => check_private_fd(&file, user, false)?,
            Err(Errno::NOENT) => {}
            Err(Errno::LOOP) => {
                return Err(Error::new(
                    ErrorCode::KeybookNotPrivate,
                    "keybook sidecar file is a symlink",
                ));
            }
            Err(error) => return Err(io::Error::from(error).into()),
        }
    }

    let name = path.file_name().ok_or_else(|| {
        Error::new(
            ErrorCode::KeybookNotPrivate,
            "missing keybook database filename",
        )
    })?;
    let file = match openat(
        &parent,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    ) {
        Err(Errno::EXIST) => openat(&parent, name, file_flags, Mode::empty()),
        result => result,
    }
    .map_err(|error| match error {
        Errno::LOOP => Error::new(
            ErrorCode::KeybookNotPrivate,
            "keybook database file is a symlink",
        ),
        other => io::Error::from(other).into(),
    })?;
    check_private_fd(&file, user, false)
}

pub(crate) fn check_name(name: &str) -> Result<()> {
    if valid_slug(name) {
        Ok(())
    } else {
        Err(Error::new(
            ErrorCode::InvalidName,
            "invalid contact or recipient list name",
        ))
    }
}

pub(crate) fn normalize_contact(name: &str) -> Result<String> {
    if name.contains(':') {
        Ok(name.parse::<RemoteSource>()?.to_string())
    } else {
        check_contact_name(name)?;
        Ok(name.to_owned())
    }
}

fn check_contact_name(name: &str) -> Result<()> {
    check_name(name)?;
    if name
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("age1"))
    {
        return Err(Error::new(
            ErrorCode::InvalidName,
            "contact name cannot start with reserved prefix 'age1'",
        ));
    }
    Ok(())
}

fn create_contact(database: &Connection, name: &str) -> Result<()> {
    if database.execute(
        "INSERT OR IGNORE INTO contacts VALUES (?1, (random() & 4611686018427387903) + 1, unixepoch())",
        [name],
    )? == 0
    {
        return Err(Error::new(
            ErrorCode::AlreadyExists,
            "contact already exists",
        ));
    }
    Ok(())
}

fn bump_contact_revision(database: &Connection, name: &str) -> Result<()> {
    database.execute(
        "UPDATE contacts SET revision = revision + 1, pinned_at = unixepoch() WHERE name = ?1",
        [name],
    )?;
    Ok(())
}

fn delete_contact_rows(database: &Connection, name: &str) -> Result<()> {
    database.execute(
        "DELETE FROM members WHERE kind = 'contact' AND value = ?1",
        [name],
    )?;
    database.execute("DELETE FROM pins WHERE contact = ?1", [name])?;
    database.execute("DELETE FROM contacts WHERE name = ?1", [name])?;
    Ok(())
}

fn contact_revision(database: &Connection, name: &str) -> Result<Option<i64>> {
    Ok(database
        .query_row(
            "SELECT revision FROM contacts WHERE name = ?1",
            [name],
            |row| row.get(0),
        )
        .optional()?)
}

fn data_version(database: &Connection) -> Result<i64> {
    Ok(database.pragma_query_value(None, "data_version", |row| row.get(0))?)
}

fn inbound_groups(database: &Connection, kind: &str, name: &str) -> Result<Vec<String>> {
    let mut statement = database
        .prepare("SELECT parent FROM members WHERE kind = ?1 AND value = ?2 ORDER BY parent")?;
    Ok(statement
        .query_map(params![kind, name], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

fn insert_pin(database: &Connection, name: &str, key: &Recipient) -> Result<()> {
    database.execute(
        "INSERT INTO pins VALUES (?1, ?2, ?3, ?4)",
        params![
            name,
            key.as_str(),
            key.kind().as_str(),
            key.fingerprint().as_str(),
        ],
    )?;
    Ok(())
}

fn pinned_keys(database: &Connection, name: &str) -> Result<Vec<Recipient>> {
    let limit = i64::try_from(MAX_RECIPIENTS).unwrap_or(i64::MAX) + 1;
    let mut statement =
        database.prepare("SELECT key FROM pins WHERE contact = ?1 ORDER BY key LIMIT ?2")?;
    let keys = statement
        .query_map(params![name, limit], |row| row.get::<_, String>(0))?
        .map(|row| row?.parse().map_err(Error::from))
        .collect::<Result<Vec<_>>>()?;
    if keys.len() > MAX_RECIPIENTS {
        return Err(Error::new(
            ErrorCode::LimitExceeded,
            "contact exceeds maximum pinned keys",
        ));
    }
    Ok(keys)
}

fn key_difference(left: &[Recipient], right: &[Recipient]) -> Vec<Recipient> {
    let right: BTreeSet<_> = right.iter().map(Recipient::as_str).collect();
    left.iter()
        .filter(|key| !right.contains(key.as_str()))
        .cloned()
        .collect()
}

fn require_group(database: &Connection, name: &str) -> Result<()> {
    let exists: bool = database.query_row(
        "SELECT EXISTS(SELECT 1 FROM groups WHERE name = ?1)",
        [name],
        |row| row.get(0),
    )?;
    if exists {
        Ok(())
    } else {
        Err(Error::new(ErrorCode::NotFound, "recipient list not found"))
    }
}

fn group_revision(database: &Connection, name: &str) -> Result<Option<[u8; 16]>> {
    Ok(database
        .query_row(
            "SELECT revision FROM groups WHERE name = ?1",
            [name],
            |row| row.get(0),
        )
        .optional()?)
}

fn require_inspection(database: &Connection, inspection: &GroupInspection) -> Result<()> {
    require_revision(database, inspection.name(), inspection.revision)
}

fn require_revision(database: &Connection, name: &str, revision: [u8; 16]) -> Result<()> {
    if group_revision(database, name)? != Some(revision) {
        return Err(Error::new(
            ErrorCode::StaleGroup,
            "recipient list changed since inspection",
        ));
    }
    Ok(())
}

fn add_member_rows(database: &Connection, group: &str, members: &[Member]) -> Result<()> {
    require_group(database, group)?;
    for member in members {
        let (kind, value) = match member {
            Member::Contact(value) => {
                let value = normalize_contact(value)?;
                if contact_revision(database, &value)?.is_none() {
                    return Err(Error::new(ErrorCode::NotFound, "contact not found"));
                }
                ("contact", value)
            }
            Member::Group(value) => {
                check_name(value)?;
                require_group(database, value)?;
                let would_cycle: bool = database.query_row(
                    "WITH RECURSIVE nested(name) AS (
                         SELECT ?1 UNION SELECT members.value FROM members
                         JOIN nested ON members.parent = nested.name WHERE kind = 'group'
                     ) SELECT EXISTS(SELECT 1 FROM nested WHERE name = ?2)",
                    params![value, group],
                    |row| row.get(0),
                )?;
                if would_cycle {
                    return Err(Error::new(
                        ErrorCode::GroupCycle,
                        "group membership would form a cycle",
                    ));
                }
                ("group", value.clone())
            }
            Member::Key(key) => ("key", key.as_str().to_owned()),
        };
        database.execute(
            "INSERT OR IGNORE INTO members VALUES (?1, ?2, ?3)",
            params![group, kind, value],
        )?;
    }
    Ok(())
}

fn delete_group_rows(database: &Connection, name: &str) -> Result<()> {
    database.execute(
        "DELETE FROM members WHERE parent = ?1 OR (kind = 'group' AND value = ?1)",
        [name],
    )?;
    database.execute("DELETE FROM groups WHERE name = ?1", [name])?;
    Ok(())
}

fn remove_member_row(database: &Connection, group: &str, member: &Member) -> Result<()> {
    let (kind, value) = match member {
        Member::Contact(name) => ("contact", normalize_contact(name)?),
        Member::Group(name) => {
            check_name(name)?;
            ("group", name.clone())
        }
        Member::Key(key) => ("key", key.as_str().to_owned()),
    };
    let removed = database.execute(
        "DELETE FROM members WHERE parent = ?1 AND kind = ?2 AND value = ?3",
        params![group, kind, value],
    )?;
    if removed == 0 {
        return Err(Error::new(
            ErrorCode::NotFound,
            "direct member not found in recipient list",
        ));
    }
    Ok(())
}

fn group_members(database: &Connection, name: &str) -> Result<Vec<Member>> {
    require_group(database, name)?;
    let limit = i64::try_from(MAX_RESOLUTION_STEPS).unwrap_or(i64::MAX) + 1;
    let mut statement = database.prepare(
        "SELECT kind, value FROM members WHERE parent = ?1 ORDER BY kind, value LIMIT ?2",
    )?;
    let members = statement
        .query_map(params![name, limit], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .map(|row| {
            let (kind, value) = row?;
            match kind.as_str() {
                "contact" if normalize_contact(&value)? == value => Ok(Member::Contact(value)),
                "group" => {
                    check_name(&value)?;
                    Ok(Member::Group(value))
                }
                "key" => Ok(Member::Key(value.parse()?)),
                _ => Err(Error::new(
                    ErrorCode::SchemaMismatch,
                    "invalid member kind in database",
                )),
            }
        })
        .collect::<Result<Vec<_>>>()?;
    if members.len() > MAX_RESOLUTION_STEPS {
        return Err(Error::new(
            ErrorCode::LimitExceeded,
            "recipient list member count exceeds limit",
        ));
    }
    Ok(members)
}

type RecipientSet = u128;
const _: () = assert!(MAX_RECIPIENTS <= RecipientSet::BITS as usize);

struct IndexedRecipient {
    recipient: Recipient,
    bit: RecipientSet,
}

#[derive(Clone)]
struct AttributionChain {
    path: Vec<String>,
    mask: RecipientSet,
}

#[derive(Clone)]
struct VisitOutcome {
    mask: RecipientSet,
    chains: Vec<AttributionChain>,
}

struct Resolution {
    keys: BTreeMap<String, IndexedRecipient>,
    selections: Vec<RecipientSet>,
    chains: Vec<AttributionChain>,
}

struct Resolver<'a> {
    database: &'a Connection,
    keys: BTreeMap<String, IndexedRecipient>,
    active_groups: BTreeSet<String>,
    resolved_groups: BTreeMap<String, VisitOutcome>,
    resolved_contacts: BTreeMap<String, VisitOutcome>,
    steps: usize,
}

impl Resolver<'_> {
    fn insert(&mut self, key: &Recipient) -> Result<RecipientSet> {
        if let Some(indexed) = self.keys.get(key.as_str()) {
            return Ok(indexed.bit);
        }
        if self.keys.len() == MAX_RECIPIENTS {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "resolved recipient count exceeds maximum (128)",
            ));
        }
        let bit = 1 << self.keys.len();
        self.keys.insert(
            key.as_str().to_owned(),
            IndexedRecipient {
                recipient: key.clone(),
                bit,
            },
        );
        Ok(bit)
    }

    fn visit(&mut self, member: &Member, depth: usize) -> Result<VisitOutcome> {
        self.steps += 1;
        if self.steps > MAX_RESOLUTION_STEPS || depth > MAX_GROUP_DEPTH {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "recipient graph exceeds resolution depth or step limit",
            ));
        }
        match member {
            Member::Key(key) => {
                let bit = self.insert(key)?;
                Ok(VisitOutcome {
                    mask: bit,
                    chains: vec![AttributionChain {
                        path: vec![key.fingerprint().to_string()],
                        mask: bit,
                    }],
                })
            }
            Member::Contact(name) => {
                let name = normalize_contact(name)?;
                if let Some(cached) = self.resolved_contacts.get(&name) {
                    return Ok(cached.clone());
                }
                let keys = pinned_keys(self.database, &name)?;
                if keys.is_empty() {
                    return Err(Error::new(
                        ErrorCode::NotFound,
                        "contact has no pinned keys",
                    ));
                }
                let mut mask = 0;
                for key in &keys {
                    mask |= self.insert(key)?;
                }
                let outcome = VisitOutcome {
                    mask,
                    chains: vec![AttributionChain {
                        path: vec![name.clone()],
                        mask,
                    }],
                };
                self.resolved_contacts.insert(name, outcome.clone());
                Ok(outcome)
            }
            Member::Group(name) => {
                check_name(name)?;
                if let Some(cached) = self.resolved_groups.get(name) {
                    return Ok(cached.clone());
                }
                if !self.active_groups.insert(name.clone()) {
                    return Err(Error::new(
                        ErrorCode::GroupCycle,
                        "recipient list contains a cycle",
                    ));
                }
                let members = group_members(self.database, name)?;
                if members.is_empty() {
                    return Err(Error::new(
                        ErrorCode::EmptyGroup,
                        "selected recipient list is empty",
                    ));
                }
                let prefix_label = format!("@{name}");
                let mut mask = 0;
                let mut chains = Vec::new();
                for nested in &members {
                    let child = self.visit(nested, depth + 1)?;
                    mask |= child.mask;
                    for mut child_chain in child.chains {
                        if chains.len() < MAX_CHAINS_PER_NODE {
                            let mut path = Vec::with_capacity(1 + child_chain.path.len());
                            path.push(prefix_label.clone());
                            path.append(&mut child_chain.path);
                            chains.push(AttributionChain {
                                path,
                                mask: child_chain.mask,
                            });
                        }
                    }
                }
                self.active_groups.remove(name);
                let outcome = VisitOutcome { mask, chains };
                self.resolved_groups.insert(name.clone(), outcome.clone());
                Ok(outcome)
            }
        }
    }
}
