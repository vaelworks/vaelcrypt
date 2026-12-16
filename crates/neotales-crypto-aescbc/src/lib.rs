//! Cross-language PBKDF2 + AES-CBC + Encrypt-then-MAC (HMAC) single-shot binary envelope
//! codec compatible with `neotales/dn-crypto` (`Neotales.Crypto.AesCbcEncryptionProvider`)
//! and `neotales/js-crypto` (`encryptDotNetAes256CbcHmac` / `decryptDotNetAes256CbcHmac`).
//!
//! # Scope and Compatibility Trade-Off
//!
//! - **In-memory payloads only:** Bounded by default to `64 MiB` input and `1 MiB` metadata
//!   ([`DEFAULT_MAX_INPUT_BYTES`] / [`DEFAULT_MAX_METADATA_BYTES`]). Not for streaming large
//!   files — prefer `neotales-crypto-file` for streaming or multi-recipient containers, and
//!   prefer `neotales-crypto-aesgcm` for new single-shot payloads.
//! - **Wire-compatibility key reuse note:** Exact `.NET` / `JS` wire parity uses a single
//!   PBKDF2-derived key for both AES-CBC encryption and HMAC authentication. Authentication
//!   is verified in constant time (`subtle::ConstantTimeEq`) **strictly before** AES-CBC
//!   decryption and PKCS#7 unpadding to prevent padding-oracle attacks.
//!
//! # Wire Format (18-Byte Little-Endian Header)
//!
//! All header integers are signed little-endian (`i16 LE` / `i32 LE`). Inside the HMAC
//! input, the metadata length prefix is encoded as **4-byte big-endian unsigned (`u32 BE`)**:
//!
//! ```text
//! [0..2]          version       : i16 LE = 1
//! [2..4]          salt_size     : i16 LE (default 8 for .NET/JS compat; bounded 8..=64)
//! [4..6]          key_size      : i16 LE (32 = AES-256 [default], 16 = AES-128)
//! [6..8]          kdf_hash_id   : i16 LE (4 = SHA-256 [default], 5 = SHA-384, 6 = SHA-512)
//! [8..10]         hmac_hash_id  : i16 LE (4 = SHA-256 [32B], 5 = SHA-384 [48B], 6 = SHA-512 [64B])
//! [10..14]        iterations    : i32 LE (.NET/JS compat = 60_000; hardened = 600_000)
//! [14..18]        metadata_size : i32 LE (0..=1_048_576)
//! [18..18+S]      salt          : [u8; salt_size] (fresh OS CSPRNG)
//! [+16]           iv            : [u8; 16]        (fresh OS CSPRNG)
//! [+M]            metadata      : [u8; metadata_size]
//! [+T]            hmac_tag      : HMAC(key, u32_be(M) || iv || metadata || ciphertext)
//! [..]            ciphertext    : AES-CBC-PKCS7(key, iv, plaintext), len >= 16 && len % 16 == 0
//! ```
//!
//! # Example
//!
//! ```
//! use neotales_crypto_aescbc::{decrypt, encrypt, EncryptOptions, OpenLimits};
//!
//! let password = b"correct-horse-battery-staple";
//! let plaintext = b"hello from vaelcrypt";
//! let metadata = b"v1:meta";
//!
//! // Write using the .NET/JS 1/8/32/4/4 @ 60,000-iteration compatibility profile.
//! let envelope = encrypt(password, plaintext, metadata, &EncryptOptions::dotnet_compat())?;
//!
//! // Open with strict .NET/JS profile pinning.
//! let opened = decrypt(password, &envelope, &OpenLimits::dotnet_strict())?;
//! assert_eq!(opened.plaintext.as_slice(), plaintext);
//! assert_eq!(opened.metadata.as_slice(), metadata);
//! # Ok::<(), neotales_crypto_aescbc::Error>(())
//! ```

#![forbid(unsafe_code)]

mod error;
mod format;

use std::{fmt, ops::Deref};

use aes::{Aes128, Aes256};
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, KeyInit, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::{Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use error::{Error, ErrorCode, Result};
pub use format::{
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_ITERATIONS, DEFAULT_MAX_METADATA_BYTES,
    DEFAULT_MAX_SALT_BYTES, DEFAULT_MIN_ITERATIONS, DEFAULT_MIN_SALT_BYTES,
    DOTNET_COMPAT_ITERATIONS, DOTNET_COMPAT_SALT_BYTES, EncryptOptions, EnvelopeHeader,
    FORMAT_VERSION, HARDENED_ITERATIONS, HARDENED_SALT_BYTES, HEADER_LEN, HashAlgorithm, IV_LEN,
    KeySize, OpenLimits, parse_header,
};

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

/// Decrypted plaintext (zeroized on drop) and authenticated metadata from [`decrypt`].
#[non_exhaustive]
pub struct DecryptedPayload {
    /// Decrypted plaintext bytes, automatically zeroized when dropped.
    pub plaintext: SecretBytes,
    /// Authenticated, unencrypted metadata bytes carried in the envelope.
    pub metadata: Vec<u8>,
}

impl DecryptedPayload {
    /// Returns the decrypted plaintext slice.
    #[must_use]
    pub fn plaintext(&self) -> &[u8] {
        self.plaintext.as_slice()
    }

    /// Returns the authenticated metadata slice.
    #[must_use]
    pub fn metadata(&self) -> &[u8] {
        &self.metadata
    }

    /// Consumes the payload and returns owned `(plaintext, metadata)`.
    #[must_use]
    pub fn into_parts(self) -> (SecretBytes, Vec<u8>) {
        (self.plaintext, self.metadata)
    }
}

impl fmt::Debug for DecryptedPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedPayload")
            .field("plaintext", &"[REDACTED]")
            .field("plaintext_len", &self.plaintext.len())
            .field("metadata_len", &self.metadata.len())
            .finish()
    }
}

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Encrypts `plaintext` with AES-CBC (PKCS#7) and authenticates `metadata`, `iv`, and
/// `ciphertext` using Encrypt-then-MAC (`HMAC`).
///
/// Empty `plaintext` is valid and pads to one 16-byte block. Empty `metadata` is valid.
/// Empty `password` is rejected with [`ErrorCode::EmptyPassword`].
///
/// # Errors
///
/// Returns:
/// - [`ErrorCode::EmptyPassword`] if `password` is empty.
/// - [`ErrorCode::LimitExceeded`] if `plaintext`, `metadata`, `salt_size`, or `iterations`
///   violates `options`.
/// - [`ErrorCode::RngFailed`] if the operating system CSPRNG fails.
pub fn encrypt(
    password: &[u8],
    plaintext: &[u8],
    metadata: &[u8],
    options: &EncryptOptions,
) -> Result<Vec<u8>> {
    if password.is_empty() {
        return Err(Error::new(
            ErrorCode::EmptyPassword,
            "password must not be empty",
        ));
    }
    options.validate(plaintext.len(), metadata.len())?;

    let mut salt = vec![0u8; options.salt_size()];
    getrandom::fill(&mut salt).map_err(|err| {
        salt.zeroize();
        Error::with_source(ErrorCode::RngFailed, "failed to generate random salt", err)
    })?;

    let mut iv = [0u8; IV_LEN];
    if let Err(err) = getrandom::fill(&mut iv) {
        salt.zeroize();
        iv.zeroize();
        return Err(Error::with_source(
            ErrorCode::RngFailed,
            "failed to generate random IV",
            err,
        ));
    }

    let result = encrypt_with_salt_and_iv_inner(password, plaintext, metadata, options, &salt, &iv);
    salt.zeroize();
    iv.zeroize();
    result
}

/// Verifies HMAC in constant time and decrypts an AES-CBC + HMAC binary envelope produced
/// by this crate, `Neotales.Crypto.AesCbcEncryptionProvider`, or `@neotales/crypto`.
///
/// Header fields and denial-of-service bounds in `limits` are validated via [`parse_header`]
/// **before** PBKDF2 key derivation or buffer allocation. HMAC verification runs **strictly
/// before** AES-CBC decryption or PKCS#7 unpadding.
///
/// # Errors
///
/// Returns:
/// - [`ErrorCode::EmptyPassword`] if `password` is empty.
/// - [`ErrorCode::LimitExceeded`], [`ErrorCode::InvalidHeader`], or
///   [`ErrorCode::UnsupportedProfile`] from pre-KDF [`parse_header`] validation.
/// - [`ErrorCode::AuthFailed`] if HMAC verification or PKCS#7 unpadding fails.
pub fn decrypt(password: &[u8], envelope: &[u8], limits: &OpenLimits) -> Result<DecryptedPayload> {
    if password.is_empty() {
        return Err(Error::new(
            ErrorCode::EmptyPassword,
            "password must not be empty",
        ));
    }

    let header = parse_header(envelope, limits)?;
    let salt = &envelope[header.salt_offset..header.iv_offset];
    let iv = &envelope[header.iv_offset..header.metadata_offset];
    let metadata = &envelope[header.metadata_offset..header.hmac_offset];
    let expected_tag = &envelope[header.hmac_offset..header.ciphertext_offset];
    let ciphertext = &envelope[header.ciphertext_offset..];

    let iv_arr: [u8; IV_LEN] = iv
        .try_into()
        .map_err(|_| Error::new(ErrorCode::InvalidHeader, "invalid AES-CBC IV length"))?;

    match header.key_size {
        KeySize::Aes128 => {
            let mut key = Zeroizing::new([0u8; 16]);
            derive_key(
                password,
                salt,
                header.iterations,
                header.kdf_hash,
                key.as_mut(),
            );
            verify_hmac(
                key.as_ref(),
                header.hmac_hash,
                &iv_arr,
                metadata,
                ciphertext,
                expected_tag,
            )?;
            let plaintext = decrypt_cbc::<Aes128>((&*key).into(), &iv_arr, ciphertext)?;
            Ok(DecryptedPayload {
                plaintext,
                metadata: metadata.to_vec(),
            })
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
            verify_hmac(
                key.as_ref(),
                header.hmac_hash,
                &iv_arr,
                metadata,
                ciphertext,
                expected_tag,
            )?;
            let plaintext = decrypt_cbc::<Aes256>((&*key).into(), &iv_arr, ciphertext)?;
            Ok(DecryptedPayload {
                plaintext,
                metadata: metadata.to_vec(),
            })
        }
    }
}

fn encrypt_with_salt_and_iv_inner(
    password: &[u8],
    plaintext: &[u8],
    metadata: &[u8],
    options: &EncryptOptions,
    salt: &[u8],
    iv_bytes: &[u8; IV_LEN],
) -> Result<Vec<u8>> {
    let salt_len = salt.len();
    let tag_len = options.hmac_hash().digest_len();
    let padded_ct_len = (plaintext.len() / IV_LEN)
        .checked_add(1)
        .and_then(|blocks| blocks.checked_mul(IV_LEN))
        .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "ciphertext size overflow"))?;

    let salt_size_i16 = i16::try_from(salt_len)
        .map_err(|_| Error::new(ErrorCode::LimitExceeded, "salt size overflows i16"))?;
    let iterations_i32 = i32::try_from(options.iterations())
        .map_err(|_| Error::new(ErrorCode::LimitExceeded, "iterations overflow i32"))?;
    let metadata_size_i32 = i32::try_from(metadata.len())
        .map_err(|_| Error::new(ErrorCode::LimitExceeded, "metadata size overflows i32"))?;

    let iv_offset = HEADER_LEN
        .checked_add(salt_len)
        .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "envelope size overflow"))?;
    let metadata_offset = iv_offset
        .checked_add(IV_LEN)
        .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "envelope size overflow"))?;
    let hmac_offset = metadata_offset
        .checked_add(metadata.len())
        .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "envelope size overflow"))?;
    let ciphertext_offset = hmac_offset
        .checked_add(tag_len)
        .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "envelope size overflow"))?;
    let total_len = ciphertext_offset
        .checked_add(padded_ct_len)
        .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "envelope size overflow"))?;

    let mut out = vec![0u8; total_len];
    out[0..2].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    out[2..4].copy_from_slice(&salt_size_i16.to_le_bytes());
    out[4..6].copy_from_slice(&options.key_size().wire_value().to_le_bytes());
    out[6..8].copy_from_slice(&options.kdf_hash().id().to_le_bytes());
    out[8..10].copy_from_slice(&options.hmac_hash().id().to_le_bytes());
    out[10..14].copy_from_slice(&iterations_i32.to_le_bytes());
    out[14..18].copy_from_slice(&metadata_size_i32.to_le_bytes());

    out[HEADER_LEN..iv_offset].copy_from_slice(salt);
    out[iv_offset..metadata_offset].copy_from_slice(iv_bytes);
    out[metadata_offset..hmac_offset].copy_from_slice(metadata);

    let (head, ct_buf) = out.split_at_mut(ciphertext_offset);
    let tag_buf = &mut head[hmac_offset..ciphertext_offset];

    let result = match options.key_size() {
        KeySize::Aes128 => {
            let mut key = Zeroizing::new([0u8; 16]);
            derive_key(
                password,
                salt,
                options.iterations(),
                options.kdf_hash(),
                key.as_mut(),
            );
            encrypt_cbc_and_hmac::<Aes128>(
                (&*key).into(),
                key.as_ref(),
                iv_bytes,
                plaintext,
                metadata,
                options.hmac_hash(),
                padded_ct_len,
                ct_buf,
                tag_buf,
            )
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
            encrypt_cbc_and_hmac::<Aes256>(
                (&*key).into(),
                key.as_ref(),
                iv_bytes,
                plaintext,
                metadata,
                options.hmac_hash(),
                padded_ct_len,
                ct_buf,
                tag_buf,
            )
        }
    };

    if let Err(err) = result {
        out.zeroize();
        return Err(err);
    }

    Ok(out)
}

#[expect(clippy::too_many_arguments)]
fn encrypt_cbc_and_hmac<C>(
    cipher_key: &cbc::cipher::Key<cbc::Encryptor<C>>,
    hmac_key: &[u8],
    iv_bytes: &[u8; IV_LEN],
    plaintext: &[u8],
    metadata: &[u8],
    hmac_hash: HashAlgorithm,
    padded_ct_len: usize,
    ct_buf: &mut [u8],
    tag_buf: &mut [u8],
) -> Result<()>
where
    C: cbc::cipher::BlockCipherEncrypt
        + cbc::cipher::KeyInit
        + cbc::cipher::BlockSizeUser<BlockSize = aes::cipher::consts::U16>,
{
    let ct_len = cbc::Encryptor::<C>::new(cipher_key, iv_bytes.into())
        .encrypt_padded_b2b::<Pkcs7>(plaintext, ct_buf)
        .map_err(|_| Error::new(ErrorCode::LimitExceeded, "AES-CBC padding overflow"))?
        .len();
    if ct_len != padded_ct_len {
        return Err(Error::new(
            ErrorCode::LimitExceeded,
            "AES-CBC padded length mismatch",
        ));
    }
    compute_hmac_into(hmac_key, hmac_hash, iv_bytes, metadata, ct_buf, tag_buf)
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

fn compute_hmac_into(
    key: &[u8],
    hmac_hash: HashAlgorithm,
    iv: &[u8; IV_LEN],
    metadata: &[u8],
    ciphertext: &[u8],
    out_tag: &mut [u8],
) -> Result<()> {
    let meta_len_u32 = u32::try_from(metadata.len())
        .map_err(|_| Error::new(ErrorCode::LimitExceeded, "metadata length overflows u32"))?;
    let meta_len_be = meta_len_u32.to_be_bytes();

    match hmac_hash {
        HashAlgorithm::Sha256 => {
            let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
                .map_err(|_| Error::new(ErrorCode::InvalidHeader, "invalid HMAC key"))?;
            mac.update(&meta_len_be);
            mac.update(iv);
            mac.update(metadata);
            mac.update(ciphertext);
            let tag = mac.finalize().into_bytes();
            out_tag.copy_from_slice(tag.as_slice());
        }
        HashAlgorithm::Sha384 => {
            let mut mac = <Hmac<Sha384> as KeyInit>::new_from_slice(key)
                .map_err(|_| Error::new(ErrorCode::InvalidHeader, "invalid HMAC key"))?;
            mac.update(&meta_len_be);
            mac.update(iv);
            mac.update(metadata);
            mac.update(ciphertext);
            let tag = mac.finalize().into_bytes();
            out_tag.copy_from_slice(tag.as_slice());
        }
        HashAlgorithm::Sha512 => {
            let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(key)
                .map_err(|_| Error::new(ErrorCode::InvalidHeader, "invalid HMAC key"))?;
            mac.update(&meta_len_be);
            mac.update(iv);
            mac.update(metadata);
            mac.update(ciphertext);
            let tag = mac.finalize().into_bytes();
            out_tag.copy_from_slice(tag.as_slice());
        }
    }
    Ok(())
}

fn verify_hmac(
    key: &[u8],
    hmac_hash: HashAlgorithm,
    iv: &[u8; IV_LEN],
    metadata: &[u8],
    ciphertext: &[u8],
    expected_tag: &[u8],
) -> Result<()> {
    let mut computed = Zeroizing::new(vec![0u8; hmac_hash.digest_len()]);
    compute_hmac_into(
        key,
        hmac_hash,
        iv,
        metadata,
        ciphertext,
        computed.as_mut_slice(),
    )?;
    if !bool::from(computed.as_slice().ct_eq(expected_tag)) {
        return Err(Error::new(
            ErrorCode::AuthFailed,
            "HMAC authentication tag mismatch",
        ));
    }
    Ok(())
}

fn decrypt_cbc<C>(
    key: &cbc::cipher::Key<cbc::Decryptor<C>>,
    iv: &[u8; IV_LEN],
    ciphertext: &[u8],
) -> Result<SecretBytes>
where
    C: cbc::cipher::BlockCipherDecrypt
        + cbc::cipher::KeyInit
        + cbc::cipher::BlockSizeUser<BlockSize = aes::cipher::consts::U16>,
{
    let mut buf = Zeroizing::new(vec![0u8; ciphertext.len()]);
    let unpadded_len = cbc::Decryptor::<C>::new(key, iv.into())
        .decrypt_padded_b2b::<Pkcs7>(ciphertext, buf.as_mut_slice())
        .map_err(|_| Error::new(ErrorCode::AuthFailed, "invalid PKCS#7 padding"))?
        .len();
    buf[unpadded_len..].zeroize();
    buf.truncate(unpadded_len);
    Ok(SecretBytes::from_zeroizing(buf))
}

/// Deterministic test-only entry point for verifying canonical polyglot test vectors.
/// Never exposed outside `#[cfg(test)]`.
#[cfg(test)]
pub(crate) fn encrypt_deterministic_for_test(
    password: &[u8],
    plaintext: &[u8],
    metadata: &[u8],
    options: &EncryptOptions,
    salt: &[u8],
    iv: &[u8; IV_LEN],
) -> Result<Vec<u8>> {
    if password.is_empty() {
        return Err(Error::new(
            ErrorCode::EmptyPassword,
            "password must not be empty",
        ));
    }
    options.validate(plaintext.len(), metadata.len())?;
    if salt.len() != options.salt_size() {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "test salt length mismatch",
        ));
    }
    encrypt_with_salt_and_iv_inner(password, plaintext, metadata, options, salt, iv)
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
            let iv_vec = decode_hex(&extract_json_string_field(block, "iv_hex"));
            let iv: [u8; IV_LEN] = iv_vec.try_into().expect("16B IV");
            let metadata = decode_hex(&extract_json_string_field(block, "metadata_hex"));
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
            let hmac_hash = HashAlgorithm::from_id(
                i16::try_from(extract_json_int_field(block, "hmac_hash_id")).unwrap(),
            )
            .unwrap();
            let iterations = u32::try_from(extract_json_int_field(block, "iterations")).unwrap();

            let opts = EncryptOptions::dotnet_compat()
                .with_salt_size(salt_size)
                .with_key_size(key_size)
                .with_kdf_hash(kdf_hash)
                .with_hmac_hash(hmac_hash)
                .with_iterations(iterations);

            let produced = encrypt_deterministic_for_test(
                password.as_bytes(),
                &plaintext,
                &metadata,
                &opts,
                &salt,
                &iv,
            )
            .expect("deterministic encrypt succeeds");
            assert_eq!(produced, expected_envelope);
            count += 1;
        }
        assert!(count >= 8);
    }
}
