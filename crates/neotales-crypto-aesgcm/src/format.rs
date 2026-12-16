//! Binary header, options, and pre-KDF bounds for `neotales-crypto-aesgcm`.

use crate::error::{Error, ErrorCode, Result};

/// Supported envelope format version.
pub const FORMAT_VERSION: i16 = 1;

/// Fixed binary header size in bytes.
pub const HEADER_LEN: usize = 16;

/// AES-GCM nonce length in bytes (96-bit standard IV).
pub const NONCE_LEN: usize = 12;

/// AES-GCM authentication tag length in bytes (128-bit tag).
pub const TAG_LEN: usize = 16;

/// Default salt size in bytes for both `.NET`/`JS` compatibility and hardened profiles.
pub const DEFAULT_SALT_BYTES: usize = 32;

/// Minimum allowed salt size in bytes by default.
pub const DEFAULT_MIN_SALT_BYTES: usize = 8;

/// Maximum allowed salt size in bytes by default.
pub const DEFAULT_MAX_SALT_BYTES: usize = 64;

/// Default maximum in-memory payload size in bytes (`64 MiB`).
pub const DEFAULT_MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;

/// Default PBKDF2 iteration count for `.NET`/`JS` compatibility writes.
pub const DOTNET_COMPAT_ITERATIONS: u32 = 60_000;

/// Default PBKDF2 iteration count for hardened writes.
pub const HARDENED_ITERATIONS: u32 = 600_000;

/// Default minimum PBKDF2 iteration count enforced by [`OpenLimits`].
pub const DEFAULT_MIN_ITERATIONS: u32 = 60_000;

/// Default maximum PBKDF2 iteration count enforced by [`OpenLimits`].
pub const DEFAULT_MAX_ITERATIONS: u32 = 1_000_000;

/// PBKDF2 PRF hash algorithm identifier matching `Neotales.Crypto.HashType.Id`.
///
/// Legacy weak hashes (MD5, SHA-1) are intentionally excluded and rejected on parse.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
#[repr(i16)]
#[non_exhaustive]
pub enum HashAlgorithm {
    /// HMAC-SHA-256 (`HashType.Id = 4`).
    #[default]
    Sha256 = 4,
    /// HMAC-SHA-384 (`HashType.Id = 5`).
    Sha384 = 5,
    /// HMAC-SHA-512 (`HashType.Id = 6`).
    Sha512 = 6,
}

impl HashAlgorithm {
    /// Returns the wire `i16` identifier matching `.NET` `HashType.Id`.
    #[must_use]
    pub const fn id(self) -> i16 {
        self as i16
    }

    /// Resolves a wire `i16` hash identifier to a supported [`HashAlgorithm`].
    #[must_use]
    pub const fn from_id(id: i16) -> Option<Self> {
        match id {
            4 => Some(Self::Sha256),
            5 => Some(Self::Sha384),
            6 => Some(Self::Sha512),
            _ => None,
        }
    }

    /// Returns the digest output size in bytes.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// AES key length in bytes.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
#[repr(i16)]
#[non_exhaustive]
pub enum KeySize {
    /// AES-128-GCM (`16` bytes).
    Aes128 = 16,
    /// AES-256-GCM (`32` bytes, default).
    #[default]
    Aes256 = 32,
}

impl KeySize {
    /// Returns the key length in bytes as `usize`.
    #[must_use]
    pub const fn bytes(self) -> usize {
        self as usize
    }

    /// Returns the wire `i16` key size in bytes.
    #[must_use]
    pub const fn wire_value(self) -> i16 {
        self as i16
    }

    /// Resolves a wire `i16` key size in bytes to a supported [`KeySize`].
    #[must_use]
    pub const fn from_bytes(bytes: i16) -> Option<Self> {
        match bytes {
            16 => Some(Self::Aes128),
            32 => Some(Self::Aes256),
            _ => None,
        }
    }
}

/// Encryption parameters for [`crate::encrypt`].
///
/// [`Default`] selects [`EncryptOptions::hardened`], using AES-256-GCM, 32-byte salt,
/// PBKDF2-HMAC-SHA256, and `600_000` iterations. Use [`EncryptOptions::dotnet_compat`]
/// when writing envelopes targeting the `60_000`-iteration `.NET`/`JS` compatibility profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptOptions {
    salt_size: usize,
    key_size: KeySize,
    kdf_hash: HashAlgorithm,
    iterations: u32,
    max_input_bytes: usize,
}

impl EncryptOptions {
    /// Returns the `.NET`/`JS` compatibility profile (`1/32/32/4/12/16`, `60_000` iterations).
    #[must_use]
    pub const fn dotnet_compat() -> Self {
        Self {
            salt_size: DEFAULT_SALT_BYTES,
            key_size: KeySize::Aes256,
            kdf_hash: HashAlgorithm::Sha256,
            iterations: DOTNET_COMPAT_ITERATIONS,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
        }
    }

    /// Returns the hardened write profile (`1/32/32/4/12/16`, `600_000` iterations).
    #[must_use]
    pub const fn hardened() -> Self {
        Self {
            salt_size: DEFAULT_SALT_BYTES,
            key_size: KeySize::Aes256,
            kdf_hash: HashAlgorithm::Sha256,
            iterations: HARDENED_ITERATIONS,
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
        }
    }

    /// Sets the salt length in bytes (validated against `8..=64` on encrypt).
    #[must_use]
    pub const fn with_salt_size(mut self, salt_size: usize) -> Self {
        self.salt_size = salt_size;
        self
    }

    /// Sets the AES key size ([`KeySize::Aes128`] or [`KeySize::Aes256`]).
    #[must_use]
    pub const fn with_key_size(mut self, key_size: KeySize) -> Self {
        self.key_size = key_size;
        self
    }

    /// Sets the PBKDF2 PRF hash algorithm.
    #[must_use]
    pub const fn with_kdf_hash(mut self, kdf_hash: HashAlgorithm) -> Self {
        self.kdf_hash = kdf_hash;
        self
    }

    /// Sets the PBKDF2 iteration count (validated against `60_000..=1_000_000` on encrypt).
    #[must_use]
    pub const fn with_iterations(mut self, iterations: u32) -> Self {
        self.iterations = iterations;
        self
    }

    /// Sets the maximum plaintext input size in bytes.
    #[must_use]
    pub const fn with_max_input_bytes(mut self, max_input_bytes: usize) -> Self {
        self.max_input_bytes = max_input_bytes;
        self
    }

    /// Returns the configured salt length in bytes.
    #[must_use]
    pub const fn salt_size(&self) -> usize {
        self.salt_size
    }

    /// Returns the configured AES key size.
    #[must_use]
    pub const fn key_size(&self) -> KeySize {
        self.key_size
    }

    /// Returns the configured PBKDF2 hash algorithm.
    #[must_use]
    pub const fn kdf_hash(&self) -> HashAlgorithm {
        self.kdf_hash
    }

    /// Returns the configured PBKDF2 iteration count.
    #[must_use]
    pub const fn iterations(&self) -> u32 {
        self.iterations
    }

    /// Returns the configured maximum plaintext input length in bytes.
    #[must_use]
    pub const fn max_input_bytes(&self) -> usize {
        self.max_input_bytes
    }

    pub(crate) fn validate(&self, plaintext_len: usize) -> Result<()> {
        if plaintext_len > self.max_input_bytes {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "plaintext exceeds maximum configured input size",
            ));
        }
        if self.salt_size < DEFAULT_MIN_SALT_BYTES || self.salt_size > DEFAULT_MAX_SALT_BYTES {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "salt size must be between 8 and 64 bytes",
            ));
        }
        if self.iterations < DEFAULT_MIN_ITERATIONS || self.iterations > DEFAULT_MAX_ITERATIONS {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "PBKDF2 iteration count must be between 60_000 and 1_000_000",
            ));
        }
        Ok(())
    }
}

impl Default for EncryptOptions {
    fn default() -> Self {
        Self::hardened()
    }
}

/// Pre-KDF denial-of-service bounds and profile constraints enforced during [`parse_header`]
/// and [`crate::decrypt`].
///
/// [`Default`] permits `<= 64 MiB` envelopes, `8..=64` byte salts, `60_000..=1_000_000`
/// PBKDF2 iterations, AES-128 or AES-256, and SHA-256/384/512.
/// Use [`OpenLimits::dotnet_strict`] to pin exact `.NET`/`JS` compatibility parameters
/// (`1/32/32/4/12/16` at `60_000` iterations).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenLimits {
    max_input_bytes: usize,
    min_salt_bytes: usize,
    max_salt_bytes: usize,
    min_iterations: u32,
    max_iterations: u32,
    required_key_size: Option<KeySize>,
    required_kdf_hash: Option<HashAlgorithm>,
}

impl OpenLimits {
    /// Returns strict limits pinning the exact `.NET`/`JS` default profile:
    /// `version = 1`, `salt_size = 32`, `key_size = 32`, `kdf_hash = Sha256`,
    /// `nonce_size = 12`, `tag_size = 16`, `iterations = 60_000`, `max_input_bytes = 64 MiB`.
    #[must_use]
    pub const fn dotnet_strict() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            min_salt_bytes: DEFAULT_SALT_BYTES,
            max_salt_bytes: DEFAULT_SALT_BYTES,
            min_iterations: DOTNET_COMPAT_ITERATIONS,
            max_iterations: DOTNET_COMPAT_ITERATIONS,
            required_key_size: Some(KeySize::Aes256),
            required_kdf_hash: Some(HashAlgorithm::Sha256),
        }
    }

    /// Sets the maximum accepted envelope size in bytes.
    #[must_use]
    pub const fn with_max_input_bytes(mut self, max_input_bytes: usize) -> Self {
        self.max_input_bytes = max_input_bytes;
        self
    }

    /// Sets the minimum accepted salt length in bytes.
    #[must_use]
    pub const fn with_min_salt_bytes(mut self, min_salt_bytes: usize) -> Self {
        self.min_salt_bytes = min_salt_bytes;
        self
    }

    /// Sets the maximum accepted salt length in bytes.
    #[must_use]
    pub const fn with_max_salt_bytes(mut self, max_salt_bytes: usize) -> Self {
        self.max_salt_bytes = max_salt_bytes;
        self
    }

    /// Sets the minimum accepted PBKDF2 iteration count.
    #[must_use]
    pub const fn with_min_iterations(mut self, min_iterations: u32) -> Self {
        self.min_iterations = min_iterations;
        self
    }

    /// Sets the maximum accepted PBKDF2 iteration count.
    #[must_use]
    pub const fn with_max_iterations(mut self, max_iterations: u32) -> Self {
        self.max_iterations = max_iterations;
        self
    }

    /// Pins decryption to a specific [`KeySize`], or `None` to allow any supported key size.
    #[must_use]
    pub const fn with_required_key_size(mut self, key_size: Option<KeySize>) -> Self {
        self.required_key_size = key_size;
        self
    }

    /// Pins decryption to a specific [`HashAlgorithm`], or `None` to allow any supported hash.
    #[must_use]
    pub const fn with_required_kdf_hash(mut self, kdf_hash: Option<HashAlgorithm>) -> Self {
        self.required_kdf_hash = kdf_hash;
        self
    }

    /// Returns the maximum accepted envelope size in bytes.
    #[must_use]
    pub const fn max_input_bytes(&self) -> usize {
        self.max_input_bytes
    }

    /// Returns the minimum accepted salt length in bytes.
    #[must_use]
    pub const fn min_salt_bytes(&self) -> usize {
        self.min_salt_bytes
    }

    /// Returns the maximum accepted salt length in bytes.
    #[must_use]
    pub const fn max_salt_bytes(&self) -> usize {
        self.max_salt_bytes
    }

    /// Returns the minimum accepted PBKDF2 iteration count.
    #[must_use]
    pub const fn min_iterations(&self) -> u32 {
        self.min_iterations
    }

    /// Returns the maximum accepted PBKDF2 iteration count.
    #[must_use]
    pub const fn max_iterations(&self) -> u32 {
        self.max_iterations
    }

    /// Returns the pinned [`KeySize`], if any.
    #[must_use]
    pub const fn required_key_size(&self) -> Option<KeySize> {
        self.required_key_size
    }

    /// Returns the pinned [`HashAlgorithm`], if any.
    #[must_use]
    pub const fn required_kdf_hash(&self) -> Option<HashAlgorithm> {
        self.required_kdf_hash
    }

    fn validate(&self) -> Result<()> {
        if self.min_salt_bytes == 0
            || self.min_salt_bytes > self.max_salt_bytes
            || self.max_salt_bytes > i16::MAX as usize
        {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "invalid OpenLimits salt range configuration",
            ));
        }
        if self.min_iterations == 0
            || self.min_iterations > self.max_iterations
            || self.max_iterations > i32::MAX as u32
        {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "invalid OpenLimits iteration range configuration",
            ));
        }
        Ok(())
    }
}

impl Default for OpenLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            min_salt_bytes: DEFAULT_MIN_SALT_BYTES,
            max_salt_bytes: DEFAULT_MAX_SALT_BYTES,
            min_iterations: DEFAULT_MIN_ITERATIONS,
            max_iterations: DEFAULT_MAX_ITERATIONS,
            required_key_size: None,
            required_kdf_hash: None,
        }
    }
}

/// Validated metadata and byte offsets parsed from an AES-GCM envelope header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct EnvelopeHeader {
    /// Envelope format version (`1`).
    pub version: i16,
    /// Salt length in bytes.
    pub salt_size: usize,
    /// AES key size (`16` or `32` bytes).
    pub key_size: KeySize,
    /// PBKDF2 HMAC hash algorithm.
    pub kdf_hash: HashAlgorithm,
    /// AEAD nonce length in bytes (`12`).
    pub nonce_size: usize,
    /// AEAD authentication tag length in bytes (`16`).
    pub tag_size: usize,
    /// PBKDF2 iteration count.
    pub iterations: u32,
    /// Byte offset where the salt begins (`16`).
    pub salt_offset: usize,
    /// Byte offset where the 12-byte nonce begins.
    pub nonce_offset: usize,
    /// Byte offset where the 16-byte authentication tag begins.
    pub tag_offset: usize,
    /// Byte offset where the ciphertext begins.
    pub ciphertext_offset: usize,
    /// Ciphertext length in bytes (equals plaintext length; `0` is valid).
    pub ciphertext_len: usize,
}

/// Parses and validates an AES-GCM envelope header and section offsets before any KDF
/// or payload allocation.
///
/// # Errors
///
/// Returns:
/// - [`ErrorCode::LimitExceeded`] if `envelope` exceeds `limits.max_input_bytes()`, or if
///   `salt_size` or `iterations` falls outside `limits`.
/// - [`ErrorCode::InvalidHeader`] if `envelope` is shorter than the header or body framing,
///   or contains non-positive integer fields.
/// - [`ErrorCode::UnsupportedProfile`] if `version`, `key_size`, `kdf_hash`, `nonce_size`,
///   or `tag_size` is unsupported or disallowed by `limits`.
pub fn parse_header(envelope: &[u8], limits: &OpenLimits) -> Result<EnvelopeHeader> {
    limits.validate()?;

    if envelope.len() > limits.max_input_bytes {
        return Err(Error::new(
            ErrorCode::LimitExceeded,
            "envelope exceeds maximum allowed input size",
        ));
    }
    if envelope.len() < HEADER_LEN {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "envelope is shorter than 16-byte header",
        ));
    }

    let version = parse_version(i16::from_le_bytes([envelope[0], envelope[1]]))?;
    let salt_size = parse_salt_size(i16::from_le_bytes([envelope[2], envelope[3]]), limits)?;
    let key_size = parse_key_size(i16::from_le_bytes([envelope[4], envelope[5]]), limits)?;
    let kdf_hash = parse_kdf_hash(i16::from_le_bytes([envelope[6], envelope[7]]), limits)?;
    validate_fixed_len(
        i16::from_le_bytes([envelope[8], envelope[9]]),
        NONCE_LEN,
        "nonce size must be positive",
        "unsupported AES-GCM nonce size (expected 12 bytes)",
    )?;
    validate_fixed_len(
        i16::from_le_bytes([envelope[10], envelope[11]]),
        TAG_LEN,
        "tag size must be positive",
        "unsupported AES-GCM tag size (expected 16 bytes)",
    )?;
    let iterations = parse_iterations(
        i32::from_le_bytes([envelope[12], envelope[13], envelope[14], envelope[15]]),
        limits,
    )?;

    let salt_offset = HEADER_LEN;
    let nonce_offset = salt_offset
        .checked_add(salt_size)
        .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "salt offset overflow"))?;
    let tag_offset = nonce_offset
        .checked_add(NONCE_LEN)
        .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "nonce offset overflow"))?;
    let ciphertext_offset = tag_offset
        .checked_add(TAG_LEN)
        .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "tag offset overflow"))?;

    if envelope.len() < ciphertext_offset {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "envelope is truncated before end of salt, nonce, and tag",
        ));
    }

    let ciphertext_len = envelope.len() - ciphertext_offset;

    Ok(EnvelopeHeader {
        version,
        salt_size,
        key_size,
        kdf_hash,
        nonce_size: NONCE_LEN,
        tag_size: TAG_LEN,
        iterations,
        salt_offset,
        nonce_offset,
        tag_offset,
        ciphertext_offset,
        ciphertext_len,
    })
}

fn parse_version(version: i16) -> Result<i16> {
    if version <= 0 {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "envelope version must be positive",
        ));
    }
    if version != FORMAT_VERSION {
        return Err(Error::new(
            ErrorCode::UnsupportedProfile,
            "unsupported envelope version",
        ));
    }
    Ok(version)
}

fn parse_salt_size(raw: i16, limits: &OpenLimits) -> Result<usize> {
    if raw <= 0 {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "salt size must be positive",
        ));
    }
    let salt_size = usize::try_from(raw)
        .map_err(|_| Error::new(ErrorCode::InvalidHeader, "invalid salt size"))?;
    if salt_size < limits.min_salt_bytes || salt_size > limits.max_salt_bytes {
        return Err(Error::new(
            ErrorCode::LimitExceeded,
            "salt size outside configured OpenLimits",
        ));
    }
    Ok(salt_size)
}

fn parse_key_size(raw: i16, limits: &OpenLimits) -> Result<KeySize> {
    if raw <= 0 {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "key size must be positive",
        ));
    }
    let key_size = KeySize::from_bytes(raw)
        .ok_or_else(|| Error::new(ErrorCode::UnsupportedProfile, "unsupported AES key size"))?;
    if let Some(required) = limits.required_key_size
        && key_size != required
    {
        return Err(Error::new(
            ErrorCode::UnsupportedProfile,
            "envelope key size does not match required profile",
        ));
    }
    Ok(key_size)
}

fn parse_kdf_hash(raw: i16, limits: &OpenLimits) -> Result<HashAlgorithm> {
    if raw <= 0 {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "KDF hash identifier must be positive",
        ));
    }
    let kdf_hash = HashAlgorithm::from_id(raw).ok_or_else(|| {
        Error::new(
            ErrorCode::UnsupportedProfile,
            "unsupported or legacy KDF hash algorithm",
        )
    })?;
    if let Some(required) = limits.required_kdf_hash
        && kdf_hash != required
    {
        return Err(Error::new(
            ErrorCode::UnsupportedProfile,
            "envelope KDF hash does not match required profile",
        ));
    }
    Ok(kdf_hash)
}

fn validate_fixed_len(
    raw: i16,
    expected: usize,
    non_pos_msg: &'static str,
    unsupported_msg: &'static str,
) -> Result<()> {
    if raw <= 0 {
        return Err(Error::new(ErrorCode::InvalidHeader, non_pos_msg));
    }
    if usize::try_from(raw).ok() != Some(expected) {
        return Err(Error::new(ErrorCode::UnsupportedProfile, unsupported_msg));
    }
    Ok(())
}

fn parse_iterations(raw: i32, limits: &OpenLimits) -> Result<u32> {
    if raw <= 0 {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "PBKDF2 iteration count must be positive",
        ));
    }
    let iterations = u32::try_from(raw)
        .map_err(|_| Error::new(ErrorCode::InvalidHeader, "invalid iteration count"))?;
    if iterations < limits.min_iterations || iterations > limits.max_iterations {
        return Err(Error::new(
            ErrorCode::LimitExceeded,
            "PBKDF2 iteration count outside configured OpenLimits",
        ));
    }
    Ok(iterations)
}
