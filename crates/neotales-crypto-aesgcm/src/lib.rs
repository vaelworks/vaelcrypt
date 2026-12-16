//! Cross-language PBKDF2 + AES-GCM single-shot binary envelope codec compatible with
//! `neotales/dn-crypto` (`Neotales.Crypto.AesGcmEncryptionProvider`) and
//! `neotales/js-crypto` (`encryptDotNetAesGcm` / `decryptDotNetAesGcm`).
//!
//! # Scope and Memory Model
//!
//! This crate is designed strictly for **small-to-medium in-memory payloads**
//! (bounded by [`DEFAULT_MAX_INPUT_BYTES`] = `64 MiB` by default). It buffers the full
//! envelope in memory and is **not** intended for streaming large files — use
//! `neotales-crypto-file` for streaming multi-megabyte/terabyte files or multi-recipient
//! envelopes.
//!
//! # Wire Format (16-Byte Little-Endian Header)
//!
//! All header integers are signed little-endian (`i16 LE` / `i32 LE`). Critically, the
//! 16-byte authentication tag **precedes** the ciphertext:
//!
//! ```text
//! [0..2]     version      : i16 LE = 1
//! [2..4]     salt_size    : i16 LE (default 32; OpenLimits default 8..=64)
//! [4..6]     key_size     : i16 LE (32 = AES-256 [default], 16 = AES-128)
//! [6..8]     kdf_hash_id  : i16 LE (4 = SHA-256 [default], 5 = SHA-384, 6 = SHA-512)
//! [8..10]    nonce_size   : i16 LE = 12
//! [10..12]   tag_size     : i16 LE = 16
//! [12..16]   iterations   : i32 LE (.NET/JS compat = 60_000; hardened = 600_000)
//! [16..16+S] salt         : [u8; salt_size] (fresh OS CSPRNG)
//! [+12]      nonce        : [u8; 12]        (fresh OS CSPRNG)
//! [+16]      tag          : [u8; 16]        (AES-GCM tag, no AAD)
//! [..]       ciphertext   : [u8; plaintext.len()]
//! ```
//!
//! # Example
//!
//! ```
//! use neotales_crypto_aesgcm::{decrypt, encrypt, EncryptOptions, OpenLimits};
//!
//! let password = b"correct-horse-battery-staple";
//! let plaintext = b"hello from vaelcrypt";
//!
//! // Write with the .NET/JS 60,000-iteration compatibility profile.
//! let envelope = encrypt(password, plaintext, &EncryptOptions::dotnet_compat())?;
//!
//! // Open with strict .NET/JS profile pinning.
//! let recovered = decrypt(password, &envelope, &OpenLimits::dotnet_strict())?;
//! assert_eq!(recovered.as_slice(), plaintext);
//! # Ok::<(), neotales_crypto_aesgcm::Error>(())
//! ```

#![forbid(unsafe_code)]

mod error;
mod format;

use std::{fmt, ops::Deref};

use aes_gcm::{
    Aes128Gcm, Aes256Gcm, Nonce, Tag,
    aead::{AeadInOut, KeyInit, inout::InOutBuf},
};
use pbkdf2::pbkdf2_hmac;
use sha2::{Sha256, Sha384, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use error::{Error, ErrorCode, Result};
pub use format::{
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_ITERATIONS, DEFAULT_MAX_SALT_BYTES,
    DEFAULT_MIN_ITERATIONS, DEFAULT_MIN_SALT_BYTES, DEFAULT_SALT_BYTES, DOTNET_COMPAT_ITERATIONS,
    EncryptOptions, EnvelopeHeader, FORMAT_VERSION, HARDENED_ITERATIONS, HEADER_LEN, HashAlgorithm,
    KeySize, NONCE_LEN, OpenLimits, TAG_LEN, parse_header,
};

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Variable-length secret plaintext buffer that zeroizes on drop and redacts `Debug`.
///
/// Intentionally omits `Clone` and `Display` to prevent accidental secret copying or logging.
#[derive(ZeroizeOnDrop)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Wraps raw secret bytes; takes ownership so the caller's buffer is not duplicated.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub(crate) fn from_zeroizing(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    /// Exposes the raw secret bytes as a slice.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Returns the raw secret bytes as a slice (alias for [`Self::expose`]).
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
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

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Deref for SecretBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

/// Encrypts `plaintext` into a single-shot AES-GCM binary envelope using a fresh OS CSPRNG
/// salt and 12-byte nonce.
///
/// Empty `plaintext` is valid and produces a header + salt + nonce + 16-byte tag with zero
/// ciphertext bytes. Empty `password` is rejected with [`ErrorCode::EmptyPassword`].
///
/// # Errors
///
/// Returns:
/// - [`ErrorCode::EmptyPassword`] if `password` is empty.
/// - [`ErrorCode::LimitExceeded`] if `plaintext` exceeds `options.max_input_bytes()` or
///   `options.salt_size()` / `options.iterations()` are out of range.
/// - [`ErrorCode::RngFailed`] if the operating system CSPRNG fails.
pub fn encrypt(password: &[u8], plaintext: &[u8], options: &EncryptOptions) -> Result<Vec<u8>> {
    if password.is_empty() {
        return Err(Error::new(
            ErrorCode::EmptyPassword,
            "password must not be empty",
        ));
    }
    options.validate(plaintext.len())?;

    let mut salt = vec![0u8; options.salt_size()];
    getrandom::fill(&mut salt).map_err(|err| {
        salt.zeroize();
        Error::with_source(ErrorCode::RngFailed, "failed to generate random salt", err)
    })?;

    let mut nonce = [0u8; NONCE_LEN];
    if let Err(err) = getrandom::fill(&mut nonce) {
        salt.zeroize();
        nonce.zeroize();
        return Err(Error::with_source(
            ErrorCode::RngFailed,
            "failed to generate random nonce",
            err,
        ));
    }

    let result = encrypt_with_salt_and_nonce_inner(password, plaintext, options, &salt, &nonce);
    salt.zeroize();
    nonce.zeroize();
    result
}

/// Decrypts and authenticates an AES-GCM binary envelope produced by this crate,
/// `Neotales.Crypto.AesGcmEncryptionProvider`, or `@neotales/crypto`.
///
/// Header fields and denial-of-service bounds in `limits` are validated via [`parse_header`] **before**
/// performing PBKDF2 key derivation or allocating the plaintext buffer.
///
/// # Errors
///
/// Returns:
/// - [`ErrorCode::EmptyPassword`] if `password` is empty.
/// - [`ErrorCode::LimitExceeded`], [`ErrorCode::InvalidHeader`], or
///   [`ErrorCode::UnsupportedProfile`] from pre-KDF [`parse_header`] validation.
/// - [`ErrorCode::AuthFailed`] if authentication tag verification fails.
pub fn decrypt(password: &[u8], envelope: &[u8], limits: &OpenLimits) -> Result<SecretBytes> {
    if password.is_empty() {
        return Err(Error::new(
            ErrorCode::EmptyPassword,
            "password must not be empty",
        ));
    }

    let header = parse_header(envelope, limits)?;
    let salt = &envelope[header.salt_offset..header.nonce_offset];
    let nonce_bytes = &envelope[header.nonce_offset..header.tag_offset];
    let tag_bytes = &envelope[header.tag_offset..header.ciphertext_offset];
    let ciphertext = &envelope[header.ciphertext_offset..];

    let nonce = Nonce::try_from(nonce_bytes)
        .map_err(|_| Error::new(ErrorCode::InvalidHeader, "invalid AES-GCM nonce length"))?;
    let tag = Tag::try_from(tag_bytes)
        .map_err(|_| Error::new(ErrorCode::InvalidHeader, "invalid AES-GCM tag length"))?;

    let mut plaintext = Zeroizing::new(vec![0u8; header.ciphertext_len]);

    let status = match header.key_size {
        KeySize::Aes128 => {
            let mut key = Zeroizing::new([0u8; 16]);
            derive_key(
                password,
                salt,
                header.iterations,
                header.kdf_hash,
                key.as_mut(),
            );
            let cipher = Aes128Gcm::new((&*key).into());
            let buf = InOutBuf::new(ciphertext, plaintext.as_mut_slice()).map_err(|_| {
                Error::new(
                    ErrorCode::InvalidHeader,
                    "ciphertext/plaintext size mismatch",
                )
            })?;
            cipher.decrypt_inout_detached(&nonce, b"", buf, &tag)
        }
        KeySize::Aes256 => {
            let mut key = Zeroizing::new([0u8; 32]);
            derive_key(
                password,
                salt,
                header.iterations,
                header.kdf_hash,
                key.as_mut(),
            );
            let cipher = Aes256Gcm::new((&*key).into());
            let buf = InOutBuf::new(ciphertext, plaintext.as_mut_slice()).map_err(|_| {
                Error::new(
                    ErrorCode::InvalidHeader,
                    "ciphertext/plaintext size mismatch",
                )
            })?;
            cipher.decrypt_inout_detached(&nonce, b"", buf, &tag)
        }
    };

    if status.is_err() {
        plaintext.zeroize();
        return Err(Error::new(
            ErrorCode::AuthFailed,
            "AES-GCM authentication failed",
        ));
    }

    Ok(SecretBytes::from_zeroizing(plaintext))
}

fn encrypt_with_salt_and_nonce_inner(
    password: &[u8],
    plaintext: &[u8],
    options: &EncryptOptions,
    salt: &[u8],
    nonce_bytes: &[u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    let salt_len = salt.len();
    let salt_size_i16 = i16::try_from(salt_len)
        .map_err(|_| Error::new(ErrorCode::LimitExceeded, "salt size overflows i16"))?;
    let nonce_size_i16 = i16::try_from(NONCE_LEN)
        .map_err(|_| Error::new(ErrorCode::LimitExceeded, "nonce size overflows i16"))?;
    let tag_size_i16 = i16::try_from(TAG_LEN)
        .map_err(|_| Error::new(ErrorCode::LimitExceeded, "tag size overflows i16"))?;
    let iterations_i32 = i32::try_from(options.iterations())
        .map_err(|_| Error::new(ErrorCode::LimitExceeded, "iterations overflow i32"))?;

    let nonce_offset = HEADER_LEN
        .checked_add(salt_len)
        .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "envelope size overflow"))?;
    let tag_offset = nonce_offset
        .checked_add(NONCE_LEN)
        .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "envelope size overflow"))?;
    let ciphertext_offset = tag_offset
        .checked_add(TAG_LEN)
        .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "envelope size overflow"))?;
    let total_len = ciphertext_offset
        .checked_add(plaintext.len())
        .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "envelope size overflow"))?;

    let mut out = vec![0u8; total_len];
    out[0..2].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    out[2..4].copy_from_slice(&salt_size_i16.to_le_bytes());
    out[4..6].copy_from_slice(&options.key_size().wire_value().to_le_bytes());
    out[6..8].copy_from_slice(&options.kdf_hash().id().to_le_bytes());
    out[8..10].copy_from_slice(&nonce_size_i16.to_le_bytes());
    out[10..12].copy_from_slice(&tag_size_i16.to_le_bytes());
    out[12..16].copy_from_slice(&iterations_i32.to_le_bytes());
    out[HEADER_LEN..nonce_offset].copy_from_slice(salt);
    out[nonce_offset..tag_offset].copy_from_slice(nonce_bytes);

    let nonce = Nonce::from(*nonce_bytes);
    let tag_result = match options.key_size() {
        KeySize::Aes128 => {
            let mut key = Zeroizing::new([0u8; 16]);
            derive_key(
                password,
                salt,
                options.iterations(),
                options.kdf_hash(),
                key.as_mut(),
            );
            let cipher = Aes128Gcm::new((&*key).into());
            InOutBuf::new(plaintext, &mut out[ciphertext_offset..])
                .map_err(|_| ())
                .and_then(|buf| {
                    cipher
                        .encrypt_inout_detached(&nonce, b"", buf)
                        .map_err(|_| ())
                })
        }
        KeySize::Aes256 => {
            let mut key = Zeroizing::new([0u8; 32]);
            derive_key(
                password,
                salt,
                options.iterations(),
                options.kdf_hash(),
                key.as_mut(),
            );
            let cipher = Aes256Gcm::new((&*key).into());
            InOutBuf::new(plaintext, &mut out[ciphertext_offset..])
                .map_err(|_| ())
                .and_then(|buf| {
                    cipher
                        .encrypt_inout_detached(&nonce, b"", buf)
                        .map_err(|_| ())
                })
        }
    };

    if let Ok(tag) = tag_result {
        out[tag_offset..ciphertext_offset].copy_from_slice(tag.as_slice());
        Ok(out)
    } else {
        out.zeroize();
        Err(Error::new(
            ErrorCode::LimitExceeded,
            "AES-GCM plaintext exceeds AEAD maximum input length",
        ))
    }
}

fn derive_key(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    hash: HashAlgorithm,
    out_key: &mut [u8],
) {
    match hash {
        HashAlgorithm::Sha256 => pbkdf2_hmac::<Sha256>(password, salt, iterations, out_key),
        HashAlgorithm::Sha384 => pbkdf2_hmac::<Sha384>(password, salt, iterations, out_key),
        HashAlgorithm::Sha512 => pbkdf2_hmac::<Sha512>(password, salt, iterations, out_key),
    }
}

/// Deterministic test-only entry point for verifying canonical polyglot test vectors.
/// Never exposed outside `#[cfg(test)]`.
#[cfg(test)]
pub(crate) fn encrypt_deterministic_for_test(
    password: &[u8],
    plaintext: &[u8],
    options: &EncryptOptions,
    salt: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Result<Vec<u8>> {
    if password.is_empty() {
        return Err(Error::new(
            ErrorCode::EmptyPassword,
            "password must not be empty",
        ));
    }
    options.validate(plaintext.len())?;
    if salt.len() != options.salt_size() {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "test salt length mismatch",
        ));
    }
    encrypt_with_salt_and_nonce_inner(password, plaintext, options, salt, nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert!(hex.len().is_multiple_of(2));
        let mut out = Vec::with_capacity(hex.len() / 2);
        let bytes = hex.as_bytes();
        let mut idx = 0;
        while idx < bytes.len() {
            let pair = std::str::from_utf8(&bytes[idx..idx + 2]).expect("ascii hex");
            out.push(u8::from_str_radix(pair, 16).expect("valid hex byte"));
            idx += 2;
        }
        out
    }

    fn extract_json_string_field(obj: &str, key: &str) -> String {
        let needle = format!("\"{key}\": \"");
        let start = obj.find(&needle).expect("json key present") + needle.len();
        let rest = &obj[start..];
        let end = rest.find('"').expect("closing quote");
        rest[..end].to_owned()
    }

    fn extract_json_int_field(obj: &str, key: &str) -> i64 {
        let needle = format!("\"{key}\": ");
        let start = obj.find(&needle).expect("json int key present") + needle.len();
        let rest = &obj[start..];
        let end = rest.find([',', '\n', '}']).expect("number terminator");
        rest[..end].trim().parse::<i64>().expect("valid int")
    }

    // Unit test (case 1 & 3: exercises `#[cfg(test)]` deterministic codec helper not reachable
    // through public API, verifying exact byte-for-byte parity against vectors/vectors.json).
    #[test]
    fn deterministic_encryption_matches_canonical_polyglot_vectors() {
        let raw = include_str!("../vectors/vectors.json");
        let valid_section_start = raw.find("\"valid\": [").expect("valid array");
        let invalid_section_start = raw.find("\"invalid\": [").expect("invalid array");
        let valid_section = &raw[valid_section_start..invalid_section_start];

        let mut count = 0usize;
        for block in valid_section.split('{').skip(1) {
            let password = extract_json_string_field(block, "password_utf8");
            let salt = decode_hex(&extract_json_string_field(block, "salt_hex"));
            let nonce_vec = decode_hex(&extract_json_string_field(block, "nonce_hex"));
            let nonce: [u8; NONCE_LEN] = nonce_vec.try_into().expect("12B nonce");
            let plaintext = decode_hex(&extract_json_string_field(block, "plaintext_hex"));
            let expected_envelope = decode_hex(&extract_json_string_field(block, "envelope_hex"));

            let salt_size = usize::try_from(extract_json_int_field(block, "salt_size")).unwrap();
            let key_size = KeySize::from_bytes(
                i16::try_from(extract_json_int_field(block, "key_size")).unwrap(),
            )
            .unwrap();
            let kdf_hash = HashAlgorithm::from_id(
                i16::try_from(extract_json_int_field(block, "kdf_hash_id")).unwrap(),
            )
            .unwrap();
            let iterations = u32::try_from(extract_json_int_field(block, "iterations")).unwrap();

            let opts = EncryptOptions::dotnet_compat()
                .with_salt_size(salt_size)
                .with_key_size(key_size)
                .with_kdf_hash(kdf_hash)
                .with_iterations(iterations);

            let produced = encrypt_deterministic_for_test(
                password.as_bytes(),
                &plaintext,
                &opts,
                &salt,
                &nonce,
            )
            .expect("deterministic encrypt succeeds");
            assert_eq!(produced, expected_envelope);
            count += 1;
        }
        assert!(count >= 4);
    }
}
