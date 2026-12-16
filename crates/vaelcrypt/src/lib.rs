//! High-level `vaelcrypt` facade combining [`neotales_crypto_file`],
//! [`vaelcrypt_keybook`], and [`vaelcrypt_archive`].
//!
//! # Security invariants
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - Zero third-party crypto, `SQLite`, or HTTP types exposed in public signatures.
//! - Zero library logging and zero terminal I/O.
//! - Never overwrites existing output files (`write_new_ciphertext_file` / `write_new_file`).

#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

pub mod error;

use std::{
    collections::BTreeMap,
    fs,
    io::{self, BufReader},
    path::{Path, PathBuf},
};

pub use neotales_crypto_file as crypto;
pub use vaelcrypt_archive as archive;
pub use vaelcrypt_keybook as keybook;

pub use neotales_crypto_file::{
    Argon2Params, CancelFlag, CipherId, CipherPreference, ClassicalWarning, ContainerFormat,
    DecryptOptions, EncryptOptions, ExportToAgeOptions, Fido2CredentialDescriptor, Fingerprint,
    GeneratedKey, HeaderInspection, HmacSecretDevice, Identity, KeyBytes, KeyGenKind, OpenLimits,
    OpenReport, PassphraseCallback, PassphraseKdf, Pbkdf2Params, PqcAdvisory, PqcAssessment,
    PqcEnforcement, PqcPolicy, ProgressEvent, PublicMetadata, Recipient, RecipientKind,
    RecoveryKey, ScryptParams, SealReport, SealTarget, SecretBytes, SlotKind, SlotSummary,
    UnlockCredential, VerifiedPublicMetadata, export_to_age_stream,
    extract_unverified_ssh_public_key, generate_key, inspect_stream, open_stream, seal_stream,
};
#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        any(target_os = "macos", windows)
    )
))]
pub use vaelcrypt_archive::VerifiedCiphertextTarget;
pub use vaelcrypt_archive::{
    ARCHIVE_OUTPUT_AVAILABLE, ArchiveCreateReport, ArchiveExtractReport, ArchiveOptions,
    PRIVATE_OUTPUT_AVAILABLE, Publication, VERIFIED_CIPHERTEXT_OUTPUT_AVAILABLE, ZipExportOptions,
    ZipExportReport, ZipHandoff, is_ciphertext_stage_name, write_checked_private_file,
    write_new_ciphertext_file, write_new_file, write_new_unnamed_file,
};
pub use vaelcrypt_keybook::{
    AppearanceFile, CompletionTarget, Contact, ContactRemoval, ContactSummary, FetchedKeys,
    GroupAddition, GroupInspection, Keybook, MAX_RECIPIENTS, Member, PinUpdate, RemoteSource,
    ResolvedRecipient, ResolvedRecipientSummary, Rgb, SenderSettings, TerminalTheme,
    completion_candidates_readonly, fetch_keys,
};

pub use error::{Error, ErrorCode, Result};

/// Returns the workspace facade version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Declarative recipient specification resolving `--to`, `--list`/`--group`, and optional
/// self-inclusion into deduplicated recipients with post-quantum and attribution metadata.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RecipientTargetSpec {
    /// Raw recipient public-key strings OR pinned contact / `provider:handle` names (`--to`).
    pub to: Vec<String>,
    /// Named recipient list / group names (`--list` / `--group`, optional leading `@`).
    pub lists: Vec<String>,
    /// Whether to include the configured [`SenderSettings`] public key (`!no_self`).
    pub include_self: bool,
}

impl RecipientTargetSpec {
    /// Creates an empty [`RecipientTargetSpec`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            to: Vec::new(),
            lists: Vec::new(),
            include_self: false,
        }
    }

    /// Appends a raw public key or pinned contact name (`--to`).
    #[must_use]
    pub fn with_to(mut self, target: impl Into<String>) -> Self {
        self.to.push(target.into());
        self
    }

    /// Appends a recipient list / group name (`--list` / `--group`).
    #[must_use]
    pub fn with_list(mut self, list: impl Into<String>) -> Self {
        self.lists.push(list.into());
        self
    }

    /// Sets whether the configured [`SenderSettings`] self-recipient should be included.
    #[must_use]
    pub const fn with_include_self(mut self, include_self: bool) -> Self {
        self.include_self = include_self;
        self
    }

    /// Resolves all targets against `keybook` and optional `sender` settings.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NoRecipients`] if neither `to` nor `lists` is specified,
    /// [`ErrorCode::InvalidInput`] / [`ErrorCode::InvalidName`] / [`ErrorCode::NotFound`] /
    /// [`ErrorCode::EmptyGroup`] / [`ErrorCode::GroupCycle`] / [`ErrorCode::LimitExceeded`]
    /// if keybook resolution fails or exceeds 128 recipients, or [`ErrorCode::SettingsError`]
    /// if `sender` fails validation.
    pub fn resolve(
        &self,
        keybook: &Keybook,
        sender: Option<&SenderSettings>,
    ) -> Result<ResolvedTargets> {
        self.resolve_optional(Some(keybook), sender)
    }

    /// Resolves all targets using `keybook` when contacts or lists are referenced, or without
    /// opening a keybook when only raw public keys (plus optional `sender`) are supplied.
    ///
    /// # Errors
    ///
    /// Same as [`Self::resolve`], plus [`ErrorCode::NotFound`] if contacts or lists are
    /// referenced while `keybook` is `None`.
    pub fn resolve_optional(
        &self,
        keybook: Option<&Keybook>,
        sender: Option<&SenderSettings>,
    ) -> Result<ResolvedTargets> {
        if self.to.is_empty() && self.lists.is_empty() {
            return Err(Error::new(
                ErrorCode::NoRecipients,
                "at least one recipient or list is required",
            ));
        }

        let mut members = Vec::with_capacity(self.to.len().saturating_add(self.lists.len()));
        for raw in &self.to {
            members.push(parse_to_member(raw)?);
        }
        for raw_list in &self.lists {
            let trimmed = raw_list.strip_prefix('@').unwrap_or(raw_list);
            let parsed = Member::parse(&format!("@{trimmed}"))?;
            members.push(parsed);
        }

        let mut attributions = if members.iter().all(|m| matches!(m, Member::Key(_))) {
            resolve_inline_keys(&members)?
        } else if let Some(kb) = keybook {
            kb.resolve_members_with_sources(&members)?
        } else {
            return Err(Error::new(
                ErrorCode::NotFound,
                "a keybook is required to resolve contact or list names",
            ));
        };

        let mut included_self = false;
        if self.include_self
            && let Some(sender_settings) = sender
            && let Some(self_key) = sender_settings.load()?
        {
            included_self = true;
            if let Some(existing) = attributions
                .iter_mut()
                .find(|item| item.recipient.as_str() == self_key.as_str())
            {
                let self_chain = vec!["self".to_owned()];
                if !existing.attribution_chains.contains(&self_chain) {
                    existing.attribution_chains.push(self_chain);
                }
            } else {
                if attributions.len() >= MAX_RECIPIENTS {
                    return Err(Error::new(
                        ErrorCode::LimitExceeded,
                        "including configured sender exceeds maximum recipient count (128)",
                    ));
                }
                let insert_at = attributions
                    .partition_point(|item| item.recipient.as_str() < self_key.as_str());
                attributions.insert(
                    insert_at,
                    ResolvedRecipient::new(self_key, Vec::new(), vec![vec!["self".to_owned()]]),
                );
            }
        }

        let recipients: Vec<Recipient> = attributions
            .iter()
            .map(|item| item.recipient.clone())
            .collect();
        let pqc_assessment = vaelcrypt_keybook::assess_recipients_pqc(&recipients);

        Ok(ResolvedTargets {
            recipients,
            pqc_assessment,
            attributions,
            included_self,
        })
    }
}

/// Deduplicated recipients and metadata produced by [`RecipientTargetSpec::resolve`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedTargets {
    /// Deduplicated canonical recipients (`1..=128`).
    pub recipients: Vec<Recipient>,
    /// Aggregate post-quantum classification across `recipients`.
    pub pqc_assessment: PqcAssessment,
    /// Per-recipient attribution chains and source indices (aligned with `recipients`).
    pub attributions: Vec<ResolvedRecipient>,
    /// `true` if a configured [`SenderSettings`] self-recipient was included.
    pub included_self: bool,
}

impl ResolvedTargets {
    /// Borrows each resolved [`Recipient`] as a [`SealTarget::Recipient`] slice.
    #[must_use]
    pub fn seal_targets(&self) -> Vec<SealTarget<'_>> {
        self.recipients.iter().map(SealTarget::Recipient).collect()
    }

    /// Returns `true` when every resolved recipient is post-quantum.
    #[must_use]
    pub const fn is_post_quantum(&self) -> bool {
        matches!(self.pqc_assessment, PqcAssessment::PostQuantum)
    }
}

fn parse_to_member(raw: &str) -> Result<Member> {
    if let Ok(key) = Recipient::parse(raw) {
        return Ok(Member::Key(key));
    }
    if raw.starts_with("age1")
        || raw.starts_with("ssh-")
        || raw.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err(Recipient::parse(raw)
            .expect_err("Recipient::parse just failed")
            .into());
    }
    if raw.starts_with('@') {
        return Err(Error::new(
            ErrorCode::InvalidName,
            "list references belong in `lists`, not `to`",
        ));
    }
    Ok(Member::parse(raw)?)
}

fn resolve_inline_keys(members: &[Member]) -> Result<Vec<ResolvedRecipient>> {
    struct Entry {
        recipient: Recipient,
        source_indices: Vec<usize>,
        chains: Vec<Vec<String>>,
    }

    let mut map: BTreeMap<String, Entry> = BTreeMap::new();
    for (idx, member) in members.iter().enumerate() {
        let Member::Key(key) = member else {
            unreachable!("caller verified all members are Member::Key");
        };
        let canonical = key.as_str().to_owned();
        if !map.contains_key(&canonical) && map.len() >= MAX_RECIPIENTS {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "recipient count exceeds maximum (128)",
            ));
        }
        let entry = map.entry(canonical.clone()).or_insert_with(|| Entry {
            recipient: key.clone(),
            source_indices: Vec::new(),
            chains: Vec::new(),
        });
        entry.source_indices.push(idx);
        let chain = vec![canonical];
        if !entry.chains.contains(&chain) {
            entry.chains.push(chain);
        }
    }

    Ok(map
        .into_values()
        .map(|entry| ResolvedRecipient::new(entry.recipient, entry.source_indices, entry.chains))
        .collect())
}

/// Outcome returned by [`encrypt_file`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileSealReport {
    /// Atomic publication outcome of `output`.
    pub publication: Publication,
    /// Cryptographic seal report (format, cipher, chunk size, classical warning).
    pub seal: SealReport,
    /// Measured regular-file input length in bytes.
    pub input_bytes: u64,
}

/// Outcome returned by [`decrypt_file`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileOpenReport {
    /// Cryptographic open report (format, cipher, chunk size, verified metadata, PQC advisory).
    pub open: OpenReport,
    /// Measured regular-file ciphertext length in bytes.
    pub input_bytes: u64,
}

/// Outcome returned by [`export_file_to_age`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileExportReport {
    /// Atomic publication outcome of the exported `.age` ciphertext file.
    pub publication: Publication,
    /// Cryptographic seal report (`ContainerFormat::Age`, classical warning).
    pub seal: SealReport,
    /// Measured `.vcrypt` v1 ciphertext input length in bytes.
    pub input_bytes: u64,
}

fn open_regular_input(input: &Path) -> Result<(fs::File, u64)> {
    let file = fs::File::open(input)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "input path is not a regular file",
        ));
    }
    Ok((file, meta.len()))
}

/// Encrypts a regular file `input` into a new ciphertext file `output`.
///
/// Measures `input` regular-file length to populate `opts.known_total_bytes`, stages
/// ciphertext via [`vaelcrypt_archive::publish_new_ciphertext_file`], and never
/// overwrites an existing output path.
///
/// # Errors
///
/// Returns [`ErrorCode::OutputExists`] if `output` already exists,
/// [`ErrorCode::InvalidInput`] if `input` is not a regular file or options are invalid,
/// [`ErrorCode::NoRecipients`] / [`ErrorCode::PqcPolicyRejected`] / [`ErrorCode::CryptoFailure`]
/// on cryptographic errors, or [`ErrorCode::Io`] on filesystem errors.
#[allow(
    clippy::missing_panics_doc,
    reason = "seal_report is populated when closure succeeds"
)]
pub fn encrypt_file(
    input: &Path,
    output: &Path,
    targets: &[SealTarget<'_>],
    mut opts: EncryptOptions<'_>,
) -> Result<FileSealReport> {
    let (in_file, input_bytes) = open_regular_input(input)?;
    opts.known_total_bytes = opts.known_total_bytes.or(Some(input_bytes));

    let mut seal_report: Option<SealReport> = None;
    let publication = vaelcrypt_archive::publish_new_ciphertext_file(output, |out_file| {
        let report =
            neotales_crypto_file::seal_stream(BufReader::new(in_file), out_file, targets, opts)?;
        seal_report = Some(report);
        Ok(())
    })?;

    Ok(FileSealReport {
        publication,
        seal: seal_report.expect("seal report populated on success"),
        input_bytes,
    })
}

/// Decrypts an encrypted regular file `input` (`.vcrypt` v1 or binary/armored `.age`)
/// into a new private plaintext file `output`.
///
/// Measures ciphertext length for progress reporting and parallel thresholding, and stages
/// plaintext privately via [`write_new_file`] so partial or unauthenticated plaintext is
/// never published.
///
/// # Errors
///
/// Returns [`ErrorCode::OutputExists`] if `output` exists,
/// [`ErrorCode::UntrustedDestination`] / [`ErrorCode::PrivateOutputUnsupported`] if private
/// staging fails, [`ErrorCode::KeyCommitmentMismatch`] / [`ErrorCode::AuthenticationFailed`] /
/// [`ErrorCode::NoMatchingCredential`] / [`ErrorCode::PqcPolicyRejected`] on unlock/auth
/// failures, or [`ErrorCode::Io`].
#[allow(
    clippy::missing_panics_doc,
    reason = "open_report is populated when closure succeeds"
)]
pub fn decrypt_file(
    input: &Path,
    output: &Path,
    credentials: &[UnlockCredential<'_>],
    mut opts: DecryptOptions<'_>,
) -> Result<FileOpenReport> {
    let (in_file, input_bytes) = open_regular_input(input)?;
    opts.known_ciphertext_bytes = opts.known_ciphertext_bytes.or(Some(input_bytes));

    let mut open_report: Option<OpenReport> = None;
    write_new_file(output, |out_file| {
        let report = neotales_crypto_file::open_stream(
            BufReader::new(in_file),
            out_file,
            credentials,
            opts,
        )?;
        open_report = Some(report);
        Ok(())
    })?;

    Ok(FileOpenReport {
        open: open_report.expect("open report populated on success"),
        input_bytes,
    })
}

/// Streams a `.vcrypt` v1 file `input` directly into a standard `.age` file `output`
/// without staging plaintext to disk.
///
/// # Errors
///
/// Returns [`ErrorCode::OutputExists`] if `output` exists,
/// [`ErrorCode::UnsupportedFormat`] if `input` is not `.vcrypt` v1, or any unlock, seal,
/// PQC policy, or I/O error.
#[allow(
    clippy::missing_panics_doc,
    reason = "seal_report is populated when closure succeeds"
)]
pub fn export_file_to_age(
    input: &Path,
    output: &Path,
    credentials: &[UnlockCredential<'_>],
    targets: &[SealTarget<'_>],
    mut opts: ExportToAgeOptions<'_>,
) -> Result<FileExportReport> {
    let (in_file, input_bytes) = open_regular_input(input)?;
    opts.decrypt.known_ciphertext_bytes = opts.decrypt.known_ciphertext_bytes.or(Some(input_bytes));

    let mut seal_report: Option<SealReport> = None;
    let publication = vaelcrypt_archive::publish_new_ciphertext_file(output, |out_file| {
        let report = neotales_crypto_file::export_to_age_stream(
            BufReader::new(in_file),
            out_file,
            credentials,
            targets,
            opts,
        )?;
        seal_report = Some(report);
        Ok(())
    })?;

    Ok(FileExportReport {
        publication,
        seal: seal_report.expect("seal report populated on success"),
        input_bytes,
    })
}

/// Inspects a `.vcrypt` v1 or `.age` file header without decrypting its payload.
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidInput`] if `input` is not a regular file,
/// [`ErrorCode::UnsupportedFormat`], [`ErrorCode::HeaderTooLarge`],
/// [`ErrorCode::InvalidHeader`], [`ErrorCode::LimitExceeded`], [`ErrorCode::Truncated`],
/// or [`ErrorCode::Io`].
pub fn inspect_file(input: &Path, limits: &OpenLimits) -> Result<HeaderInspection> {
    let (file, _) = open_regular_input(input)?;
    Ok(neotales_crypto_file::inspect_stream(
        BufReader::new(file),
        limits,
    )?)
}

/// Creates an encrypted TAR+Zstd archive at `destination` without replacing existing files.
///
/// Delegates to [`vaelcrypt_archive::create_archive`] and maps errors into unified [`Error`].
///
/// # Errors
///
/// See [`vaelcrypt_archive::create_archive`].
pub fn create_archive(
    inputs: &[PathBuf],
    destination: &Path,
    targets: &[SealTarget<'_>],
    options: ArchiveOptions<'_>,
) -> Result<ArchiveCreateReport> {
    Ok(vaelcrypt_archive::create_archive(
        inputs,
        destination,
        targets,
        options,
    )?)
}

/// Extracts an encrypted `.tar.zst.vcrypt` or binary `.tar.zst.age` archive into `destination`.
///
/// Delegates to [`vaelcrypt_archive::extract_archive`] and maps errors into unified [`Error`].
/// Enforces a process-global single-flight extraction lock: overlapping calls in the same
/// process immediately fail with [`ErrorCode::LimitExceeded`].
///
/// # Errors
///
/// See [`vaelcrypt_archive::extract_archive`].
pub fn extract_archive(
    input: impl io::Read,
    destination: &Path,
    credentials: &[UnlockCredential<'_>],
    options: DecryptOptions<'_>,
) -> Result<ArchiveExtractReport> {
    Ok(vaelcrypt_archive::extract_archive(
        input,
        destination,
        credentials,
        options,
    )?)
}

/// Creates an AES-256 AE-2 encrypted ZIP bundle (`archive.zip` + optional `password.age`).
///
/// Delegates to [`vaelcrypt_archive::create_encrypted_zip`] and maps errors into unified [`Error`].
///
/// # Errors
///
/// See [`vaelcrypt_archive::create_encrypted_zip`].
pub fn create_encrypted_zip(
    inputs: &[PathBuf],
    destination: &Path,
    handoff: ZipHandoff<'_>,
    options: ZipExportOptions<'_>,
) -> Result<ZipExportReport> {
    Ok(vaelcrypt_archive::create_encrypted_zip(
        inputs,
        destination,
        handoff,
        options,
    )?)
}
