//! Zeroizing secret wrappers, domain identifiers, cancellation, progress, and resource limits.

use std::{
    fmt,
    io::{self, Read},
    num::NonZeroUsize,
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use bech32::{Bech32m, Hrp, primitives::decode::CheckedHrpstring};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, ErrorCode, Result};

/// Maximum valid UTC timestamp for `.vcrypt` v1 public metadata (`9999-12-31T23:59:59Z`).
pub const MAX_CREATED_UNIX_SECS: u64 = 253_402_300_799;

/// Fixed 32-byte symmetric key material that zeroizes on drop and redacts `Debug`.
///
/// Intentionally does not implement `Clone` or `Display` to prevent accidental key copying
/// or logging.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeyBytes([u8; 32]);

impl KeyBytes {
    /// Wraps an existing 32-byte key array.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Generates 32 fresh random bytes from the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::RandomUnavailable`] if OS entropy fails.
    pub fn generate() -> Result<Self> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes)
            .map_err(|_| Error::new(ErrorCode::RandomUnavailable, "OS entropy unavailable"))?;
        Ok(Self(bytes))
    }

    /// Exposes the underlying 32-byte key slice.
    #[must_use]
    pub const fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// Exposes a mutable reference to the underlying 32-byte key array.
    pub fn expose_mut(&mut self) -> &mut [u8; 32] {
        &mut self.0
    }

    /// Constant-time comparison against another [`KeyBytes`].
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl fmt::Debug for KeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyBytes([REDACTED])")
    }
}

/// Variable-length secret buffer (passphrases, private keys, PINs) zeroized on drop.
///
/// Intentionally omits `Clone` and `Display`, and redacts `Debug`.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Wraps raw secret bytes; takes ownership so caller's buffer is not duplicated.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Wraps UTF-8 secret text and wipes the source `String` buffer.
    #[must_use]
    pub fn from_string(mut text: String) -> Self {
        let bytes = text.as_bytes().to_vec();
        text.zeroize();
        Self(Zeroizing::new(bytes))
    }

    /// Copies a byte slice into a zeroizing buffer.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self(Zeroizing::new(bytes.to_vec()))
    }

    /// Exposes the raw secret bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Exposes the secret as UTF-8 text.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidInput`] if the bytes are not valid UTF-8.
    pub fn as_str(&self) -> Result<&str> {
        std::str::from_utf8(&self.0)
            .map_err(|_| Error::new(ErrorCode::InvalidInput, "secret bytes are not valid UTF-8"))
    }

    /// Returns the number of secret bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the secret buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

/// A 256-bit recovery key encoded in `VCR1` Bech32m format.
pub struct RecoveryKey {
    secret: KeyBytes,
}

impl RecoveryKey {
    const HRP: Hrp = Hrp::parse_unchecked("vcr");

    /// Generates a fresh random 256-bit recovery key.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::RandomUnavailable`] if OS entropy fails.
    pub fn generate() -> Result<Self> {
        Ok(Self {
            secret: KeyBytes::generate()?,
        })
    }

    /// Wraps a raw 32-byte recovery secret.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            secret: KeyBytes::new(bytes),
        }
    }

    /// Parses and validates a `VCR1...` Bech32m recovery key string.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidInput`] if the HRP, Bech32m checksum, or payload length
    /// is invalid.
    pub fn parse(encoded: &str) -> Result<Self> {
        let trimmed = encoded.trim();
        let checked = CheckedHrpstring::new::<Bech32m>(trimmed)
            .map_err(|_| Error::new(ErrorCode::InvalidInput, "invalid VCR1 recovery key"))?;
        if !checked.hrp().as_str().eq_ignore_ascii_case("vcr") {
            return Err(Error::new(
                ErrorCode::InvalidInput,
                "invalid recovery key prefix; expected VCR1",
            ));
        }
        let mut array = Zeroizing::new([0u8; 32]);
        let mut idx = 0usize;
        for b in checked.byte_iter() {
            if idx >= 32 {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "invalid VCR1 recovery key payload length",
                ));
            }
            array[idx] = b;
            idx += 1;
        }
        if idx != 32 {
            return Err(Error::new(
                ErrorCode::InvalidInput,
                "invalid VCR1 recovery key payload length",
            ));
        }
        Ok(Self {
            secret: KeyBytes::new(*array),
        })
    }

    /// Encodes this recovery key into an uppercase `VCR1...` Bech32m string wrapped in
    /// [`SecretBytes`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::CryptoFailure`] if Bech32m encoding fails.
    pub fn to_bech32m(&self) -> Result<SecretBytes> {
        let encoded = bech32::encode_upper::<Bech32m>(Self::HRP, self.secret.expose())
            .map_err(|_| Error::new(ErrorCode::CryptoFailure, "VCR1 encoding failed"))?;
        Ok(SecretBytes::from_string(encoded))
    }

    /// Exposes the underlying 32-byte recovery secret.
    #[must_use]
    pub const fn expose_bytes(&self) -> &[u8; 32] {
        self.secret.expose()
    }

    /// Computes the public 8-byte HKDF key identifier stored in `.vcrypt` v1 slot `0x000A`.
    #[must_use]
    #[allow(clippy::missing_panics_doc, reason = "8-byte HKDF expand cannot fail")]
    pub fn key_id(&self) -> [u8; 8] {
        let hkdf = Hkdf::<Sha256>::new(Some(b"vcrypt:v1:recovery-key-id"), self.secret.expose());
        let mut id = [0u8; 8];
        hkdf.expand(b"key-id", &mut id)
            .expect("8-byte HKDF output is valid");
        id
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let id = self.key_id();
        let mut hex = String::with_capacity(16);
        for b in id {
            use fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        f.debug_struct("RecoveryKey")
            .field("key_id", &hex)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Canonical `SHA256:<unpadded-base64>` public-key fingerprint.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Fingerprint(String);

impl Fingerprint {
    /// Formats a 32-byte SHA-256 digest as `SHA256:<unpadded-b64>`.
    #[must_use]
    pub fn from_digest(digest: &[u8; 32]) -> Self {
        Self(format!("SHA256:{}", STANDARD_NO_PAD.encode(digest)))
    }

    /// Hashes `bytes` with SHA-256 and formats as `SHA256:<unpadded-b64>`.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        Self::from_digest(&digest)
    }

    /// Returns the fingerprint string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Cooperative thread-safe cancellation flag passed into streaming and KDF operations.
#[derive(Clone, Debug, Default)]
pub struct CancelFlag {
    cancelled: Arc<AtomicBool>,
}

impl CancelFlag {
    /// Creates a new uncancelled flag.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Wraps an existing shared `Arc<AtomicBool>`.
    #[must_use]
    pub const fn from_atomic(cancelled: Arc<AtomicBool>) -> Self {
        Self { cancelled }
    }

    /// Signals cancellation to any operation observing this flag.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Returns `true` if cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(crate) fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            return Err(Error::new(ErrorCode::Cancelled, "operation cancelled"));
        }
        Ok(())
    }
}

/// Synchronous progress events emitted on the caller's thread during streaming operations.
///
/// Events carry no secrets, paths, or payload data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ProgressEvent {
    /// Parsing/validating headers, recipients, or options.
    Preparing,
    /// Running a key derivation function (e.g., Argon2id, scrypt, PBKDF2) during seal.
    DerivingKey,
    /// Attempting to unlock header slots or stanzas during open.
    Unlocking,
    /// Reports known total input/ciphertext byte length when supplied by caller.
    TotalBytes(u64),
    /// Reports cumulative payload bytes processed so far.
    Bytes(u64),
    /// Finalizing stream framing, flushing, and authentication.
    Finalizing,
}

/// Optional unencrypted public metadata stored in a `.vcrypt` v1 header (`HAS_PUBLIC_METADATA`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PublicMetadata<'a> {
    /// Optional creation timestamp in whole seconds since Unix epoch (`<= 253_402_300_799`).
    pub created_unix_secs: Option<u64>,
    /// Optional lowercase `type/subtype` MIME media type (`1..=255` bytes).
    pub mime_type: Option<&'a str>,
}

impl<'a> PublicMetadata<'a> {
    /// Creates empty public metadata.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            created_unix_secs: None,
            mime_type: None,
        }
    }

    /// Sets the creation timestamp in Unix seconds.
    #[must_use]
    pub const fn with_created_unix_secs(mut self, secs: u64) -> Self {
        self.created_unix_secs = Some(secs);
        self
    }

    /// Sets the MIME type (`type/subtype`).
    #[must_use]
    pub const fn with_mime_type(mut self, mime: &'a str) -> Self {
        self.mime_type = Some(mime);
        self
    }

    /// Returns the current UTC Unix timestamp clamped to `>= 0` for public metadata.
    #[must_use]
    pub fn now_unix_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs().min(MAX_CREATED_UNIX_SECS))
    }

    /// Validates timestamp bounds and MIME syntax.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidInput`] if timestamp or MIME is invalid.
    pub fn validate(&self) -> Result<()> {
        if let Some(secs) = self.created_unix_secs {
            let ts = i64::try_from(secs).map_err(|_| {
                Error::new(
                    ErrorCode::InvalidInput,
                    "created_unix_secs exceeds maximum supported timestamp",
                )
            })?;
            if secs > MAX_CREATED_UNIX_SECS
                || time::OffsetDateTime::from_unix_timestamp(ts).is_err()
            {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "created_unix_secs exceeds maximum supported timestamp",
                ));
            }
        }
        if let Some(mime) = self.mime_type {
            validate_mime_type(mime)?;
        }
        Ok(())
    }
}

/// Verified public metadata decoded from a `.vcrypt` v1 header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedPublicMetadata {
    /// Creation timestamp in Unix seconds if present (`> 0` or explicitly set).
    pub created_unix_secs: Option<u64>,
    /// Validated lowercase `type/subtype` MIME media type if present.
    pub mime_type: Option<String>,
}

/// Validates a lowercase `type/subtype` MIME string (`1..=255` bytes, no parameters).
pub(crate) fn validate_mime_type(mime: &str) -> Result<()> {
    if mime.is_empty() || mime.len() > 255 {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "MIME type must be 1..=255 bytes",
        ));
    }
    let Some((major, minor)) = mime.split_once('/') else {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "MIME type must contain '/'",
        ));
    };
    if minor.contains('/') || !is_mime_token(major) || !is_mime_token(minor) {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "MIME type must be lowercase ASCII type/subtype",
        ));
    }
    Ok(())
}

fn is_mime_token(part: &str) -> bool {
    !part.is_empty()
        && part.bytes().all(|b| {
            matches!(
                b,
                b'a'..=b'z'
                    | b'0'..=b'9'
                    | b'!'
                    | b'#'
                    | b'$'
                    | b'&'
                    | b'-'
                    | b'^'
                    | b'_'
                    | b'.'
                    | b'+'
            )
        })
}

/// Bounded concurrency semaphore for memory-heavy KDF operations (e.g., Argon2id).
#[derive(Clone, Debug)]
pub struct KdfBudget {
    inner: Arc<KdfBudgetInner>,
}

#[derive(Debug)]
struct KdfBudgetInner {
    state: Mutex<usize>,
    condvar: Condvar,
    max: usize,
    wait_timeout: Duration,
}

/// RAII permit acquired from [`KdfBudget`]. Released on drop.
#[derive(Debug)]
pub struct KdfPermit<'a> {
    budget: &'a KdfBudgetInner,
}

impl Drop for KdfPermit<'_> {
    fn drop(&mut self) {
        let mut active = self
            .budget
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *active = active.saturating_sub(1);
        self.budget.condvar.notify_one();
    }
}

static CACHED_PARALLELISM: OnceLock<Option<usize>> = OnceLock::new();

fn cached_available_parallelism() -> Option<usize> {
    *CACHED_PARALLELISM.get_or_init(|| {
        std::thread::available_parallelism()
            .ok()
            .map(NonZeroUsize::get)
    })
}

/// Reads up to `max_bytes` from `input` into a pre-allocated [`Zeroizing<Vec<u8>>`] without
/// ever letting `Vec::realloc` copy and free unzeroized secret bytes.
pub(crate) fn read_secret_bounded(
    mut input: impl Read,
    max_bytes: usize,
    too_large_msg: &'static str,
) -> Result<Zeroizing<Vec<u8>>> {
    let limit_plus_one = max_bytes.saturating_add(1);
    let init_len = limit_plus_one.clamp(1, 64 * 1024);
    let mut buf = Zeroizing::new(vec![0u8; init_len]);
    let mut pos = 0usize;

    loop {
        if pos == buf.len() {
            if pos > max_bytes {
                return Err(Error::new(ErrorCode::LimitExceeded, too_large_msg));
            }
            let next_len = buf.len().saturating_mul(2).min(limit_plus_one);
            let mut next = Zeroizing::new(vec![0u8; next_len]);
            next[..pos].copy_from_slice(&buf[..pos]);
            buf.zeroize();
            buf = next;
        }
        match input.read(&mut buf[pos..]) {
            Ok(0) => break,
            Ok(n) => {
                pos += n;
                if pos > max_bytes {
                    return Err(Error::new(ErrorCode::LimitExceeded, too_large_msg));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }

    buf[pos..].zeroize();
    buf.truncate(pos);
    Ok(buf)
}

impl Default for KdfBudget {
    fn default() -> Self {
        let default_concurrency = cached_available_parallelism().unwrap_or(4).min(4);
        Self::new(
            NonZeroUsize::new(default_concurrency).unwrap_or(NonZeroUsize::MIN),
            Duration::from_secs(30),
        )
    }
}

impl KdfBudget {
    /// Creates a new concurrency budget allowing up to `max_concurrent` simultaneous KDFs,
    /// failing with [`ErrorCode::LimitExceeded`] if waiting exceeds `wait_timeout`.
    #[must_use]
    pub fn new(max_concurrent: NonZeroUsize, wait_timeout: Duration) -> Self {
        Self {
            inner: Arc::new(KdfBudgetInner {
                state: Mutex::new(0),
                condvar: Condvar::new(),
                max: max_concurrent.get(),
                wait_timeout,
            }),
        }
    }

    /// Acquires a KDF execution permit, checking `cancel` and bounding wait time.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Cancelled`] if cancelled or [`ErrorCode::LimitExceeded`] on timeout.
    pub fn acquire(&self, cancel: Option<&CancelFlag>) -> Result<KdfPermit<'_>> {
        let deadline = Instant::now() + self.inner.wait_timeout;
        let mut active = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *active >= self.inner.max {
            if let Some(flag) = cancel
                && let Err(err) = flag.check()
            {
                self.inner.condvar.notify_one();
                return Err(err);
            }
            let now = Instant::now();
            if now >= deadline {
                self.inner.condvar.notify_one();
                return Err(Error::new(
                    ErrorCode::LimitExceeded,
                    "KDF concurrency budget timed out",
                ));
            }
            let step = (deadline - now).min(Duration::from_millis(50));
            let (guard, _) = self
                .inner
                .condvar
                .wait_timeout(active, step)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            active = guard;
        }
        if let Some(flag) = cancel
            && let Err(err) = flag.check()
        {
            self.inner.condvar.notify_one();
            return Err(err);
        }
        *active += 1;
        Ok(KdfPermit {
            budget: &self.inner,
        })
    }
}

/// Resource limits enforced before allocating headers, KDF work memory, or parallel batches.
#[derive(Clone, Debug)]
pub struct OpenLimits {
    /// Maximum header bytes (default: 2 MiB).
    pub max_header_bytes: usize,
    /// Maximum key slots / stanzas (default: 64; hard upper limit 1024).
    pub max_slots: usize,
    /// Maximum bytes per slot body (default: 16 KiB).
    pub max_slot_body_bytes: usize,
    /// Minimum accepted Argon2id memory in KiB (default: 16 MiB).
    pub min_argon2_m_kib: u32,
    /// Maximum accepted Argon2id memory in KiB (default: 256 MiB).
    pub max_argon2_m_kib: u32,
    /// Maximum accepted Argon2id time cost `t` (default: 16).
    pub max_argon2_t: u32,
    /// Maximum accepted Argon2id parallelism `p` (default: 16).
    pub max_argon2_p: u32,
    /// Maximum accepted scrypt `log2(N)` work factor (default: 22).
    pub max_scrypt_log_n: u32,
    /// Minimum accepted PBKDF2-HMAC-SHA256 iterations (default: `600_000`).
    pub min_pbkdf2_iterations: u32,
    /// Maximum accepted PBKDF2-HMAC-SHA256 iterations (default: `5_000_000`).
    pub max_pbkdf2_iterations: u32,
    /// Maximum decrypted payload bytes (default: `u64::MAX`).
    pub max_payload_bytes: u64,
    /// Maximum in-flight batch memory for parallel AEAD (default: 16 MiB).
    pub max_in_flight_bytes: usize,
    /// Optional worker thread cap (default: `None` -> `min(available_parallelism, 16)`).
    pub max_threads: Option<NonZeroUsize>,
    /// Bounded concurrent KDF execution budget.
    pub kdf_budget: KdfBudget,
}

impl Default for OpenLimits {
    fn default() -> Self {
        Self {
            max_header_bytes: 2 * 1024 * 1024,
            max_slots: 64,
            max_slot_body_bytes: 16 * 1024,
            min_argon2_m_kib: 16_384,
            max_argon2_m_kib: 262_144,
            max_argon2_t: 16,
            max_argon2_p: 16,
            max_scrypt_log_n: 22,
            min_pbkdf2_iterations: 600_000,
            max_pbkdf2_iterations: 5_000_000,
            max_payload_bytes: u64::MAX,
            max_in_flight_bytes: 16 * 1024 * 1024,
            max_threads: None,
            kdf_budget: KdfBudget::default(),
        }
    }
}

impl OpenLimits {
    /// Creates default resource limits.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates that configured limits are internally consistent.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidInput`] if any bound is zero or inverted.
    pub fn validate(&self) -> Result<()> {
        if self.max_header_bytes < 64
            || self.max_slots == 0
            || self.max_slots > 1024
            || self.max_slot_body_bytes < 16
            || self.min_argon2_m_kib > self.max_argon2_m_kib
            || self.min_pbkdf2_iterations > self.max_pbkdf2_iterations
            || self.max_in_flight_bytes < 65_536
        {
            return Err(Error::new(
                ErrorCode::InvalidInput,
                "OpenLimits bounds are invalid or inconsistent",
            ));
        }
        Ok(())
    }

    pub(crate) fn effective_threads(&self) -> usize {
        self.max_threads.map_or_else(
            || cached_available_parallelism().unwrap_or(1).min(16),
            NonZeroUsize::get,
        )
    }
}
