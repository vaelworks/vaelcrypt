//! Opaque validated public recipients, private identities, key generation, and OpenSSH `DoS` guards.

use std::{
    fmt,
    io::Read,
    str::FromStr,
    sync::{Arc, OnceLock},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::SigningKey;
use hpke::{Deserializable, Kem as KemTrait, Serializable, kem::XWingRejectNonContrib};
use neotales_age::{
    AgeError, AgeIdentity, AgeRecipient, ClientUi, Identity as AgeIdentityTrait, PluginIdentity,
    PluginRecipient, Recipient as AgeRecipientTrait, Stanza,
};
use neotales_x509::pem;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    error::{Error, ErrorCode, Result},
    types::{Fingerprint, SecretBytes, read_secret_bounded},
};

/// Maximum size of an identity file read into memory (`1 MiB`).
const MAX_IDENTITY_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum number of recipients or identities in a single text file.
const MAX_KEY_ENTRIES: usize = 1024;
/// Maximum accepted OpenSSH bcrypt KDF round count (`DoS` protection).
pub const MAX_SSH_BCRYPT_ROUNDS: u32 = 64;

const OPENSSH_KEY_V1_MAGIC: &[u8] = b"openssh-key-v1\0";
const OPENSSH_PEM_LABEL: &str = "OPENSSH PRIVATE KEY";

/// Callback invoked synchronously when unlocking a passphrase-protected SSH identity.
///
/// Returning `Ok(None)` skips the identity; returning `Err(_)` aborts unlocking.
pub type PassphraseCallback = Arc<dyn Fn(&str) -> Result<Option<SecretBytes>> + Send + Sync>;

/// Supported asymmetric public-key / recipient formats.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum RecipientKind {
    /// Post-quantum hybrid ML-KEM-768 + X25519 (`age1pq1...`).
    AgeMlKem768X25519,
    /// Classical native age X25519 (`age1...`).
    AgeX25519,
    /// Classical OpenSSH Ed25519 (`ssh-ed25519 ...`).
    SshEd25519,
    /// Classical OpenSSH RSA >= 2048-bit (`ssh-rsa ...`).
    SshRsa,
    /// Classical tagged P-256 hardware recipient (`age1tag1...` / `age1yubikey1...`).
    AgeTagV2Classic,
    /// Post-quantum hybrid tagged ML-KEM-768 + P-256 recipient (`age1tagpq1...`).
    AgeTagV2Hybrid,
    /// External age plugin recipient (`age1<name>1...`).
    Plugin,
}

impl RecipientKind {
    /// Returns the canonical lowercase algorithm/format name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgeMlKem768X25519 => "mlkem768x25519",
            Self::AgeX25519 => "age-x25519",
            Self::SshEd25519 => "ssh-ed25519",
            Self::SshRsa => "ssh-rsa",
            Self::AgeTagV2Classic => "p256tagv2",
            Self::AgeTagV2Hybrid => "mlkem768p256tagv2",
            Self::Plugin => "age-plugin",
        }
    }

    /// Returns `true` ONLY for post-quantum hybrid formats (`AgeMlKem768X25519`, `AgeTagV2Hybrid`).
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::AgeMlKem768X25519 | Self::AgeTagV2Hybrid)
    }
}

impl fmt::Display for RecipientKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An opaque validated public recipient (`age1pq1...`, `age1...`, `ssh-*`, `age1tag*`, plugin).
#[derive(Clone)]
pub struct Recipient {
    text: String,
    kind: RecipientKind,
    inner: RecipientInner,
}

#[derive(Clone)]
enum RecipientInner {
    Native(AgeRecipient),
    Plugin(PluginRecipient),
}

impl fmt::Debug for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recipient")
            .field("kind", &self.kind)
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl PartialEq for Recipient {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind && self.text == other.text
    }
}

impl Eq for Recipient {}

impl FromStr for Recipient {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Recipient {
    /// Parses and validates a single public recipient line (`age1pq1...`, `age1...`,
    /// `ssh-ed25519 ...`, `ssh-rsa ...`, `age1tag1...`, `age1tagpq1...`, `age1<plugin>1...`).
    ///
    /// SSH authorized-key options, certificates, and comments are rejected or stripped:
    /// SSH comments after the base64 blob are discarded, and options/certificates fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidInput`] if the recipient is malformed, unsupported, or
    /// violates canonical encoding / curve / RSA modulus rules.
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > 16 * 1024 || text.contains(['\n', '\r', '\0']) {
            return Err(Error::new(
                ErrorCode::InvalidInput,
                "recipient string exceeds bounds or contains control characters",
            ));
        }
        let mut fields = text.split_ascii_whitespace();
        let first = fields
            .next()
            .ok_or_else(|| Error::new(ErrorCode::InvalidInput, "empty recipient string"))?;

        if matches!(first, "ssh-ed25519" | "ssh-rsa") {
            let encoded = fields.next().ok_or_else(|| {
                Error::new(ErrorCode::InvalidInput, "missing SSH public-key payload")
            })?;
            // Reject options or malformed prefixes; trailing fields are SSH comments and ignored.
            let candidate = format!("{first} {encoded}");
            let age_rec = AgeRecipient::from_ssh_public_key(&candidate)?;
            let canonical = age_rec.to_public_key()?;
            let kind = match age_rec.kind() {
                "ssh-ed25519" => RecipientKind::SshEd25519,
                "ssh-rsa" => RecipientKind::SshRsa,
                _ => {
                    return Err(Error::new(
                        ErrorCode::InvalidInput,
                        "unsupported SSH recipient kind",
                    ));
                }
            };
            return Ok(Self {
                text: canonical,
                kind,
                inner: RecipientInner::Native(age_rec),
            });
        }

        if fields.next().is_some() {
            return Err(Error::new(
                ErrorCode::InvalidInput,
                "unexpected whitespace or extra fields in recipient",
            ));
        }

        if let Ok(age_rec) = AgeRecipient::from_public_key(first) {
            let kind = match age_rec.kind() {
                "mlkem768x25519" => RecipientKind::AgeMlKem768X25519,
                "X25519" => RecipientKind::AgeX25519,
                "p256tagv2" => RecipientKind::AgeTagV2Classic,
                "mlkem768p256tagv2" => RecipientKind::AgeTagV2Hybrid,
                _ => {
                    return Err(Error::new(
                        ErrorCode::InvalidInput,
                        "unsupported age recipient kind",
                    ));
                }
            };
            let canonical = age_rec.to_public_key()?;
            return Ok(Self {
                text: canonical,
                kind,
                inner: RecipientInner::Native(age_rec),
            });
        }

        // Plugin fallback: must not shadow reserved native HRPs.
        if let Ok((name, data)) = neotales_age::parse_plugin_recipient(first) {
            if matches!(name.as_str(), "pq" | "tag" | "tagpq") {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "invalid payload for native age recipient",
                ));
            }
            let canonical = neotales_age::encode_recipient(&name, &data).ok_or_else(|| {
                Error::new(ErrorCode::InvalidInput, "invalid plugin recipient encoding")
            })?;
            let plugin = PluginRecipient::new(&canonical, ClientUi::new())?;
            let kind = if name == "yubikey" {
                RecipientKind::AgeTagV2Classic
            } else {
                RecipientKind::Plugin
            };
            return Ok(Self {
                text: canonical,
                kind,
                inner: RecipientInner::Plugin(plugin),
            });
        }

        Err(Error::new(
            ErrorCode::InvalidInput,
            "unrecognized or malformed public recipient",
        ))
    }

    /// Returns the validated [`RecipientKind`].
    #[must_use]
    pub const fn kind(&self) -> RecipientKind {
        self.kind
    }

    /// Returns `true` ONLY for post-quantum hybrid recipients (`AgeMlKem768X25519`, `AgeTagV2Hybrid`).
    #[must_use]
    pub const fn is_post_quantum(&self) -> bool {
        self.kind.is_post_quantum()
    }

    /// Returns `SHA256:<unpadded-b64>` matching OpenSSH for SSH keys and SHA-256 of canonical
    /// recipient text for `age` keys.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        match self.kind {
            RecipientKind::SshEd25519 | RecipientKind::SshRsa => {
                if let Some((_, b64)) = self.text.split_once(' ')
                    && let Ok(wire) = STANDARD.decode(b64)
                {
                    return Fingerprint::from_bytes(&wire);
                }
                Fingerprint::from_bytes(self.text.as_bytes())
            }
            _ => Fingerprint::from_bytes(self.text.as_bytes()),
        }
    }

    /// Returns the canonical public recipient string without comments.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub(crate) fn hybrid_public_key_bytes(&self) -> Result<Vec<u8>> {
        match &self.inner {
            RecipientInner::Native(age_rec) => {
                age_rec.hybrid_public_key_bytes().map_err(Into::into)
            }
            RecipientInner::Plugin(_) => Err(Error::new(
                ErrorCode::InvalidInput,
                "plugin recipient does not expose XWing public key bytes",
            )),
        }
    }

    pub(crate) fn wrap_stanza(&self, stanza_secret: &[u8]) -> Result<Vec<Stanza>> {
        match &self.inner {
            RecipientInner::Native(age_rec) => age_rec
                .wrap(stanza_secret)
                .map(|s| vec![s])
                .map_err(Into::into),
            RecipientInner::Plugin(plugin) => plugin.wrap(stanza_secret).map_err(Into::into),
        }
    }

    pub(crate) fn as_native(&self) -> Option<&AgeRecipient> {
        match &self.inner {
            RecipientInner::Native(age_rec) => Some(age_rec),
            RecipientInner::Plugin(_) => None,
        }
    }

    pub(crate) fn to_boxed_age_recipient(&self) -> Box<dyn AgeRecipientTrait> {
        match &self.inner {
            RecipientInner::Native(age_rec) => Box::new(age_rec.clone()),
            RecipientInner::Plugin(plugin) => Box::new(plugin.clone()),
        }
    }
}

/// An opaque private decryption identity (`AGE-SECRET-KEY-PQ-1...`, `AGE-SECRET-KEY-1...`,
/// OpenSSH Ed25519/RSA, or `AGE-PLUGIN-...`). Zeroized on drop.
pub struct Identity {
    kind: RecipientKind,
    inner: IdentityInner,
    xwing_cache: OnceLock<XWingKeyCache>,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct XWingKeyCache {
    sk_bytes: Zeroizing<[u8; 32]>,
    pk_tag: [u8; 4],
}

#[derive(Clone)]
enum IdentityInner {
    Native(AgeIdentity),
    Plugin(PluginIdentity),
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct SshPromptSkipped;

impl fmt::Display for SshPromptSkipped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SSH passphrase prompt skipped")
    }
}

impl std::error::Error for SshPromptSkipped {}

#[derive(Debug)]
struct SshPromptAborted(Error);

impl fmt::Display for SshPromptAborted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for SshPromptAborted {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl Identity {
    /// Parses one or more identities from `input`.
    ///
    /// Supports:
    /// - Line-delimited native age secret keys (`AGE-SECRET-KEY-PQ-1...`, `AGE-SECRET-KEY-1...`)
    ///   and plugin identities (`AGE-PLUGIN-...`), ignoring `#` comments and empty lines.
    /// - Single OpenSSH Ed25519/RSA private key PEMs (`openssh-key-v1`) or unencrypted RSA PKCS#1/8 PEMs.
    ///
    /// Encrypted OpenSSH keys are inspected for bcrypt `rounds` **before** delegation to `neotales-age`,
    /// failing closed with [`ErrorCode::SshWorkFactorExceeded`] if `rounds > 64`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::LimitExceeded`] if input exceeds 1 MiB or 1024 entries,
    /// [`ErrorCode::SshWorkFactorExceeded`] if OpenSSH bcrypt rounds exceed 64,
    /// [`ErrorCode::PassphraseMissing`] if an encrypted OpenSSH key has no callback, or
    /// [`ErrorCode::InvalidInput`] on malformed key data.
    pub fn read(input: impl Read, prompt: Option<&PassphraseCallback>) -> Result<Vec<Self>> {
        let raw = read_secret_bounded(
            input,
            usize::try_from(MAX_IDENTITY_FILE_BYTES).unwrap_or(usize::MAX),
            "identity input exceeds 1 MiB limit",
        )?;

        let trimmed = trim_ascii_start(&raw);
        if trimmed.starts_with(b"-----BEGIN ") {
            let text = std::str::from_utf8(&raw)
                .map_err(|_| Error::new(ErrorCode::InvalidInput, "PEM identity is not UTF-8"))?;
            return Ok(vec![Self::read_pem(text, prompt)?]);
        }

        let text = std::str::from_utf8(&raw)
            .map_err(|_| Error::new(ErrorCode::InvalidInput, "identity file is not UTF-8"))?;
        let mut identities = Vec::new();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if identities.len() >= MAX_KEY_ENTRIES {
                return Err(Error::new(
                    ErrorCode::LimitExceeded,
                    "too many identities in identity file",
                ));
            }
            identities.push(Self::parse_text_line(line)?);
        }
        if identities.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidInput,
                "no identities found in input",
            ));
        }
        Ok(identities)
    }

    /// Extracts the unencrypted public [`Recipient`] embedded inside an OpenSSH private key
    /// PEM without requiring the passphrase.
    ///
    /// Returns `Ok(None)` when `input` is not a PEM block (e.g., native `AGE-SECRET-KEY-*`
    /// identities).
    ///
    /// **Security note:** When the OpenSSH key is passphrase-protected, the extracted public
    /// key is unverified against the encrypted private scalar until unlocked with the
    /// passphrase.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::LimitExceeded`] if input exceeds 1 MiB,
    /// [`ErrorCode::SshWorkFactorExceeded`] if OpenSSH bcrypt rounds exceed 64, or
    /// [`ErrorCode::InvalidInput`] on malformed PEM/SSH data.
    pub fn extract_unverified_ssh_public_key(input: impl Read) -> Result<Option<Recipient>> {
        let raw = read_secret_bounded(
            input,
            usize::try_from(MAX_IDENTITY_FILE_BYTES).unwrap_or(usize::MAX),
            "identity input exceeds 1 MiB limit",
        )?;

        let trimmed = trim_ascii_start(&raw);
        if !trimmed.starts_with(b"-----BEGIN ") {
            return Ok(None);
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| Error::new(ErrorCode::InvalidInput, "PEM identity is not UTF-8"))?;
        if text.contains(OPENSSH_PEM_LABEL) {
            enforce_openssh_bcrypt_bound(text)?;
        }
        match AgeIdentity::from_ssh_private_key(text) {
            Ok(age_id) => {
                let pub_text = age_id.recipient()?.to_public_key()?;
                Ok(Some(Recipient::parse(&pub_text)?))
            }
            Err(AgeError::PassphraseMissing { public_key }) => {
                Ok(Some(Recipient::parse(&public_key)?))
            }
            Err(err) => Err(err.into()),
        }
    }

    fn parse_text_line(line: &str) -> Result<Self> {
        if let Ok(age_id) = AgeIdentity::from_private_key(line) {
            let kind = kind_from_age_identity(&age_id)?;
            return Ok(Self {
                kind,
                inner: IdentityInner::Native(age_id),
                xwing_cache: OnceLock::new(),
            });
        }
        if let Ok((name, _)) = neotales_age::parse_plugin_identity(line) {
            let plugin = PluginIdentity::new(line, ClientUi::new())?;
            let kind = if name == "yubikey" {
                RecipientKind::AgeTagV2Classic
            } else {
                RecipientKind::Plugin
            };
            return Ok(Self {
                kind,
                inner: IdentityInner::Plugin(plugin),
                xwing_cache: OnceLock::new(),
            });
        }
        Err(Error::new(
            ErrorCode::InvalidInput,
            "invalid age or plugin secret key line",
        ))
    }

    fn read_pem(pem_text: &str, prompt: Option<&PassphraseCallback>) -> Result<Self> {
        if pem_text.contains(OPENSSH_PEM_LABEL) {
            enforce_openssh_bcrypt_bound(pem_text)?;
        }
        match AgeIdentity::from_ssh_private_key(pem_text) {
            Ok(age_id) => {
                let kind = kind_from_age_identity(&age_id)?;
                Ok(Self {
                    kind,
                    inner: IdentityInner::Native(age_id),
                    xwing_cache: OnceLock::new(),
                })
            }
            Err(AgeError::PassphraseMissing { public_key }) => {
                let Some(cb) = prompt else {
                    return Err(Error::new(
                        ErrorCode::PassphraseMissing,
                        "SSH private key requires a passphrase",
                    ));
                };
                let rec = Recipient::parse(&public_key)?;
                let kind = rec.kind();
                let cb = Arc::clone(cb);
                let age_id = AgeIdentity::from_encrypted_ssh_private_key(
                    &public_key,
                    pem_text,
                    move || match cb("SSH identity passphrase: ") {
                        Ok(Some(secret)) => Ok(Zeroizing::new(secret.expose().to_vec())),
                        Ok(None) => Err(AgeError::Io(std::io::Error::other(SshPromptSkipped))),
                        Err(err) => Err(AgeError::Io(std::io::Error::other(SshPromptAborted(err)))),
                    },
                )?;
                Ok(Self {
                    kind,
                    inner: IdentityInner::Native(age_id),
                    xwing_cache: OnceLock::new(),
                })
            }
            Err(err) => Err(err.into()),
        }
    }

    /// Parses a single native age Bech32 secret key (`AGE-SECRET-KEY-PQ-1...` or
    /// `AGE-SECRET-KEY-1...`).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidInput`] if the key is malformed or not a native age identity.
    pub fn parse_age(line: &str) -> Result<Self> {
        let trimmed = line.trim();
        let age_id = AgeIdentity::from_private_key(trimmed)?;
        let kind = kind_from_age_identity(&age_id)?;
        Ok(Self {
            kind,
            inner: IdentityInner::Native(age_id),
            xwing_cache: OnceLock::new(),
        })
    }

    /// Returns the identity's [`RecipientKind`].
    #[must_use]
    pub const fn kind(&self) -> RecipientKind {
        self.kind
    }

    /// Returns `true` ONLY for post-quantum hybrid identities.
    #[must_use]
    pub const fn is_post_quantum(&self) -> bool {
        self.kind.is_post_quantum()
    }

    /// Derives the corresponding public [`Recipient`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::UnsupportedFormat`] for plugin identities that have no static
    /// public recipient derivation.
    pub fn public_recipient(&self) -> Result<Recipient> {
        match &self.inner {
            IdentityInner::Native(age_id) => {
                let text = age_id.recipient()?.to_public_key()?;
                Recipient::parse(&text)
            }
            IdentityInner::Plugin(_) => Err(Error::new(
                ErrorCode::UnsupportedFormat,
                "plugin identity cannot derive a public recipient offline",
            )),
        }
    }

    pub(crate) fn xwing_unwrap_material(&self) -> Result<(&[u8; 32], &[u8; 4])> {
        if let Some(cached) = self.xwing_cache.get() {
            return Ok((&cached.sk_bytes, &cached.pk_tag));
        }
        match &self.inner {
            IdentityInner::Native(age_id) if self.kind == RecipientKind::AgeMlKem768X25519 => {
                let encoded = Zeroizing::new(age_id.to_private_key()?);
                let (_hrp, bytes) = neotales_age::bech32::decode(&encoded)?;
                let bytes = Zeroizing::new(bytes);
                let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                    Error::new(ErrorCode::InvalidInput, "invalid XWing private key length")
                })?;
                let sk_bytes = Zeroizing::new(arr);
                let sk = <XWingRejectNonContrib as KemTrait>::PrivateKey::from_bytes(&*sk_bytes)
                    .map_err(|_| {
                        Error::new(ErrorCode::InvalidInput, "invalid XWing private key")
                    })?;
                let pk = XWingRejectNonContrib::sk_to_pk(&sk);
                let pk_bytes = pk.to_bytes();
                let digest = Sha256::digest(pk_bytes.as_slice());
                let mut pk_tag = [0u8; 4];
                pk_tag.copy_from_slice(&digest[..4]);
                let _ = self.xwing_cache.set(XWingKeyCache { sk_bytes, pk_tag });
                let cached = self.xwing_cache.get().ok_or_else(|| {
                    Error::new(ErrorCode::CryptoFailure, "failed to cache XWing key")
                })?;
                Ok((&cached.sk_bytes, &cached.pk_tag))
            }
            _ => Err(Error::new(
                ErrorCode::InvalidInput,
                "identity is not an ML-KEM-768+X25519 key",
            )),
        }
    }

    pub(crate) fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let res = match &self.inner {
            IdentityInner::Native(age_id) => age_id.unwrap(stanzas),
            IdentityInner::Plugin(plugin) => plugin.unwrap(stanzas),
        };
        match res {
            Ok(opt) => Ok(opt),
            Err(AgeError::Io(io_err)) => {
                if io_err.get_ref().is_some_and(
                    <dyn std::error::Error + Send + Sync + 'static>::is::<SshPromptSkipped>,
                ) {
                    return Ok(None);
                }
                match io_err.downcast::<SshPromptAborted>() {
                    Ok(aborted) => Err(aborted.0),
                    Err(other) => Err(Error::from(other)),
                }
            }
            Err(other) => Err(other.into()),
        }
    }

    pub(crate) fn as_native(&self) -> Option<&AgeIdentity> {
        match &self.inner {
            IdentityInner::Native(age_id) => Some(age_id),
            IdentityInner::Plugin(_) => None,
        }
    }

    pub(crate) fn to_boxed_age_identity(&self) -> Box<dyn AgeIdentityTrait> {
        match &self.inner {
            IdentityInner::Native(age_id) => Box::new(age_id.clone()),
            IdentityInner::Plugin(plugin) => Box::new(plugin.clone()),
        }
    }
}

fn kind_from_age_identity(age_id: &AgeIdentity) -> Result<RecipientKind> {
    match age_id.kind() {
        "mlkem768x25519" => Ok(RecipientKind::AgeMlKem768X25519),
        "X25519" => Ok(RecipientKind::AgeX25519),
        "ssh-ed25519" => Ok(RecipientKind::SshEd25519),
        "ssh-rsa" => Ok(RecipientKind::SshRsa),
        _ => Err(Error::new(
            ErrorCode::InvalidInput,
            "unsupported age identity kind",
        )),
    }
}

/// Inspects an `OPENSSH PRIVATE KEY` PEM block using `neotales-x509` PEM decoding and wire
/// parsing, failing closed with [`ErrorCode::SshWorkFactorExceeded`] if bcrypt `rounds > 64`.
fn enforce_openssh_bcrypt_bound(pem_text: &str) -> Result<()> {
    let decoded = Zeroizing::new(
        pem::decode(pem_text.trim(), OPENSSH_PEM_LABEL)
            .map_err(|_| Error::new(ErrorCode::InvalidInput, "invalid OpenSSH PEM framing"))?,
    );
    let mut cursor = SshWireCursor::new(&decoded);
    if !decoded.starts_with(OPENSSH_KEY_V1_MAGIC) {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "missing openssh-key-v1 magic",
        ));
    }
    cursor.advance(OPENSSH_KEY_V1_MAGIC.len())?;
    let cipher = cursor.read_string()?;
    let kdf = cursor.read_string()?;
    let kdf_options = cursor.read_string()?;
    let key_count = cursor.read_u32()?;
    if key_count != 1 {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "multi-key OpenSSH private keys are not supported",
        ));
    }
    let _public_blob = cursor.read_string()?;
    let _private_blob = cursor.read_string()?;
    if !cursor.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "trailing bytes in OpenSSH private key container",
        ));
    }

    if cipher == b"none" && kdf == b"none" {
        if !kdf_options.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidInput,
                "unencrypted OpenSSH key must have empty kdf_options",
            ));
        }
        return Ok(());
    }

    if kdf != b"bcrypt" {
        return Err(Error::new(
            ErrorCode::UnsupportedFormat,
            "unsupported OpenSSH private key KDF",
        ));
    }

    let mut kdf_cur = SshWireCursor::new(kdf_options);
    let salt = kdf_cur.read_string()?;
    let rounds = kdf_cur.read_u32()?;
    if !kdf_cur.is_empty() || salt.is_empty() || rounds == 0 {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "malformed OpenSSH bcrypt KDF options",
        ));
    }
    if rounds > MAX_SSH_BCRYPT_ROUNDS {
        return Err(Error::with_detail(
            ErrorCode::SshWorkFactorExceeded,
            "OpenSSH bcrypt work factor exceeds 64-round limit",
            format!("rounds={rounds}"),
        ));
    }
    Ok(())
}

struct SshWireCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SshWireCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn is_empty(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn advance(&mut self, len: usize) -> Result<()> {
        let next = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or_else(|| Error::new(ErrorCode::InvalidInput, "truncated OpenSSH key blob"))?;
        self.pos = next;
        Ok(())
    }

    fn read_u32(&mut self) -> Result<u32> {
        let end = self
            .pos
            .checked_add(4)
            .filter(|&e| e <= self.bytes.len())
            .ok_or_else(|| Error::new(ErrorCode::InvalidInput, "truncated OpenSSH u32"))?;
        let mut buf = [0u8; 4];
        buf.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
        Ok(u32::from_be_bytes(buf))
    }

    fn read_string(&mut self) -> Result<&'a [u8]> {
        let len = usize::try_from(self.read_u32()?)
            .map_err(|_| Error::new(ErrorCode::InvalidInput, "OpenSSH string length overflow"))?;
        let end = self
            .pos
            .checked_add(len)
            .filter(|&e| e <= self.bytes.len())
            .ok_or_else(|| Error::new(ErrorCode::InvalidInput, "truncated OpenSSH string"))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
}

/// Key generation algorithms supported by [`generate_key`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum KeyGenKind {
    /// Post-quantum ML-KEM-768 + X25519 hybrid (`age1pq1...` / `AGE-SECRET-KEY-PQ-1...`).
    #[default]
    AgePq,
    /// Classical X25519 age key (`age1...` / `AGE-SECRET-KEY-1...`).
    AgeClassic,
    /// Classical unencrypted OpenSSH Ed25519 PEM (`openssh-key-v1`).
    SshEd25519,
}

/// Freshly generated public/private keypair with zeroized private material.
#[derive(Debug)]
pub struct GeneratedKey {
    /// Validated public recipient.
    pub public: Recipient,
    /// Private key encoded as Bech32 (`AGE-SECRET-KEY-*`) or OpenSSH PEM (`OPENSSH PRIVATE KEY`).
    pub private_pem_or_bech32: SecretBytes,
}

/// Generates a new asymmetric keypair of the requested [`KeyGenKind`].
///
/// # Errors
///
/// Returns [`ErrorCode::RandomUnavailable`] if OS entropy fails or [`ErrorCode::CryptoFailure`]
/// if encoding/validation fails.
pub fn generate_key(kind: KeyGenKind) -> Result<GeneratedKey> {
    match kind {
        KeyGenKind::AgePq => {
            let id = AgeIdentity::generate_hybrid()?;
            let public = Recipient::parse(&id.recipient()?.to_public_key()?)?;
            let private = SecretBytes::from_string(id.to_private_key()?);
            Ok(GeneratedKey {
                public,
                private_pem_or_bech32: private,
            })
        }
        KeyGenKind::AgeClassic => {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(seed.as_mut())
                .map_err(|_| Error::new(ErrorCode::RandomUnavailable, "OS entropy unavailable"))?;
            let id = AgeIdentity::from_x25519_bytes(*seed);
            let public = Recipient::parse(&id.recipient()?.to_public_key()?)?;
            let private = SecretBytes::from_string(id.to_private_key()?);
            Ok(GeneratedKey {
                public,
                private_pem_or_bech32: private,
            })
        }
        KeyGenKind::SshEd25519 => generate_ssh_ed25519_key(),
    }
}

fn generate_ssh_ed25519_key() -> Result<GeneratedKey> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut())
        .map_err(|_| Error::new(ErrorCode::RandomUnavailable, "OS entropy unavailable"))?;
    let mut check_bytes = [0u8; 4];
    getrandom::fill(&mut check_bytes)
        .map_err(|_| Error::new(ErrorCode::RandomUnavailable, "OS entropy unavailable"))?;
    let check_int = u32::from_be_bytes(check_bytes);

    let signing = SigningKey::from_bytes(&seed);
    let public_bytes = signing.verifying_key().to_bytes();

    let mut public_blob = Vec::with_capacity(64);
    write_ssh_string(&mut public_blob, b"ssh-ed25519");
    write_ssh_string(&mut public_blob, &public_bytes);

    let mut private_key_pair = Zeroizing::new([0u8; 64]);
    private_key_pair[..32].copy_from_slice(&*seed);
    private_key_pair[32..].copy_from_slice(&public_bytes);

    let mut private_section = Zeroizing::new(Vec::with_capacity(144));
    private_section.extend_from_slice(&check_int.to_be_bytes());
    private_section.extend_from_slice(&check_int.to_be_bytes());
    write_ssh_string(&mut private_section, b"ssh-ed25519");
    write_ssh_string(&mut private_section, &public_bytes);
    write_ssh_string(&mut private_section, &*private_key_pair);
    write_ssh_string(&mut private_section, b"");
    // OpenSSH 'none' cipher pads to 8-byte block boundary with 1, 2, 3, ...
    let mut pad = 1u8;
    while !private_section.len().is_multiple_of(8) {
        private_section.push(pad);
        pad = pad.wrapping_add(1);
    }

    let mut container = Zeroizing::new(Vec::with_capacity(256));
    container.extend_from_slice(OPENSSH_KEY_V1_MAGIC);
    write_ssh_string(&mut container, b"none");
    write_ssh_string(&mut container, b"none");
    write_ssh_string(&mut container, b"");
    container.extend_from_slice(&1u32.to_be_bytes());
    write_ssh_string(&mut container, &public_blob);
    write_ssh_string(&mut container, &private_section);

    let mut pem_text = pem::encode_zeroizing(OPENSSH_PEM_LABEL, &container)
        .map_err(|_| Error::new(ErrorCode::CryptoFailure, "failed to encode OpenSSH PEM"))?;

    // Verify round-trip parsing through both Identity::read and neotales-age directly.
    let parsed = Identity::read(pem_text.as_bytes(), None)?;
    let _direct = AgeIdentity::from_ssh_private_key(pem_text.as_str())?;
    let identity = parsed
        .into_iter()
        .next()
        .ok_or_else(|| Error::new(ErrorCode::CryptoFailure, "generated SSH key parsed empty"))?;
    let public = identity.public_recipient()?;

    let secret = SecretBytes::from_string(std::mem::take(&mut *pem_text));
    Ok(GeneratedKey {
        public,
        private_pem_or_bech32: secret,
    })
}

fn write_ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
}

/// Extracts the embedded unencrypted public [`Recipient`] from an OpenSSH private key PEM
/// without requiring the passphrase.
///
/// Convenience wrapper for [`Identity::extract_unverified_ssh_public_key`].
///
/// # Errors
///
/// Returns [`ErrorCode::LimitExceeded`], [`ErrorCode::SshWorkFactorExceeded`], or
/// [`ErrorCode::InvalidInput`] on oversized or malformed input.
pub fn extract_unverified_ssh_public_key(input: impl Read) -> Result<Option<Recipient>> {
    Identity::extract_unverified_ssh_public_key(input)
}

fn trim_ascii_start(mut bytes: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = bytes.split_first() {
        if b.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}
