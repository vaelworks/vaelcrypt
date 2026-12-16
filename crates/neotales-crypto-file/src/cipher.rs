//! AEAD cipher dispatch (pure-Rust runtime SIMD dispatch).

use std::fmt;

use aes_gcm::{
    Aes256Gcm, Nonce as AesNonce,
    aead::{AeadInOut, KeyInit},
};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};

use crate::{
    error::{Error, ErrorCode, Result},
    types::KeyBytes,
};

/// Wire identifier for the AEAD cipher used in `.vcrypt` v1 (`cipher_id: u8`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum CipherId {
    /// ChaCha20-Poly1305 (RFC 8439), `cipher_id = 1`.
    ChaCha20Poly1305 = 1,
    /// AES-256-GCM (NIST SP 800-38D), `cipher_id = 2`.
    Aes256Gcm = 2,
}

impl CipherId {
    /// Parses a raw `.vcrypt` v1 wire `cipher_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::UnsupportedCipher`] for unknown cipher IDs.
    pub const fn from_u8(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::ChaCha20Poly1305),
            2 => Ok(Self::Aes256Gcm),
            _ => Err(Error::new(
                ErrorCode::UnsupportedCipher,
                "unsupported .vcrypt cipher_id",
            )),
        }
    }

    /// Returns the canonical wire byte (`1` or `2`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the human-readable cipher name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::Aes256Gcm => "aes-256-gcm",
        }
    }
}

impl fmt::Display for CipherId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Caller preference for selecting the `.vcrypt` v1 encryption cipher.
///
/// Decryption is always strictly header-driven and ignores [`CipherPreference`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum CipherPreference {
    /// Adaptive runtime selection: `AES-256-GCM` on CPUs with hardware AES+CLMUL/PMULL
    /// (`x86`/`x86_64` AES-NI+PCLMULQDQ, Unix `aarch64` AES-CE+PMULL), else `ChaCha20-Poly1305`.
    #[default]
    Auto,
    /// Explicitly select `AES-256-GCM`.
    Aes256Gcm,
    /// Explicitly select `ChaCha20-Poly1305`.
    ChaCha20Poly1305,
}

/// Resolves the concrete [`CipherId`] to use for sealing.
///
/// # Errors
///
/// Reserved for future profile validation; currently always succeeds.
#[allow(
    clippy::unnecessary_wraps,
    reason = "preserves Result signature for future profile policy checks"
)]
pub fn resolve_seal_cipher(pref: CipherPreference) -> Result<CipherId> {
    Ok(match pref {
        CipherPreference::Auto => auto_detect_cipher(),
        CipherPreference::Aes256Gcm => CipherId::Aes256Gcm,
        CipherPreference::ChaCha20Poly1305 => CipherId::ChaCha20Poly1305,
    })
}

fn auto_detect_cipher() -> CipherId {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
        {
            return CipherId::Aes256Gcm;
        }
        CipherId::ChaCha20Poly1305
    }
    #[cfg(all(target_arch = "aarch64", unix))]
    {
        if std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
        {
            return CipherId::Aes256Gcm;
        }
        CipherId::ChaCha20Poly1305
    }
    #[cfg(not(any(
        target_arch = "x86",
        target_arch = "x86_64",
        all(target_arch = "aarch64", unix)
    )))]
    {
        CipherId::ChaCha20Poly1305
    }
}

/// AEAD tag size in bytes (128 bits for both AES-256-GCM and ChaCha20-Poly1305).
pub(crate) const AEAD_TAG_LEN: usize = 16;

/// Pre-keyed thread-safe AEAD cipher instance for chunk and slot encryption/decryption.
pub(crate) enum AeadCipher {
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
    Aes256Gcm(Box<Aes256Gcm>),
}

impl AeadCipher {
    pub(crate) fn new(cipher_id: CipherId, key: &KeyBytes) -> Result<Self> {
        match cipher_id {
            CipherId::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(key.expose()).map_err(|_| {
                    Error::new(ErrorCode::CryptoFailure, "invalid ChaCha20-Poly1305 key")
                })?;
                Ok(Self::ChaCha20Poly1305(Box::new(cipher)))
            }
            CipherId::Aes256Gcm => {
                let cipher = Aes256Gcm::new_from_slice(key.expose())
                    .map_err(|_| Error::new(ErrorCode::CryptoFailure, "invalid AES-256-GCM key"))?;
                Ok(Self::Aes256Gcm(Box::new(cipher)))
            }
        }
    }

    pub(crate) fn seal_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<()> {
        match self {
            Self::ChaCha20Poly1305(cipher) => {
                let n = ChaChaNonce::from(*nonce);
                cipher.encrypt_in_place(&n, aad, buffer).map_err(|_| {
                    Error::new(ErrorCode::CryptoFailure, "ChaCha20-Poly1305 seal failed")
                })
            }
            Self::Aes256Gcm(cipher) => {
                let n = AesNonce::from(*nonce);
                cipher
                    .encrypt_in_place(&n, aad, buffer)
                    .map_err(|_| Error::new(ErrorCode::CryptoFailure, "AES-256-GCM seal failed"))
            }
        }
    }

    pub(crate) fn open_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<()> {
        if buffer.len() < AEAD_TAG_LEN {
            return Err(Error::new(
                ErrorCode::AuthenticationFailed,
                "ciphertext shorter than AEAD tag",
            ));
        }
        match self {
            Self::ChaCha20Poly1305(cipher) => {
                let n = ChaChaNonce::from(*nonce);
                cipher.decrypt_in_place(&n, aad, buffer).map_err(|_| {
                    Error::new(
                        ErrorCode::AuthenticationFailed,
                        "AEAD authentication failed",
                    )
                })
            }
            Self::Aes256Gcm(cipher) => {
                let n = AesNonce::from(*nonce);
                cipher.decrypt_in_place(&n, aad, buffer).map_err(|_| {
                    Error::new(
                        ErrorCode::AuthenticationFailed,
                        "AEAD authentication failed",
                    )
                })
            }
        }
    }
}
