//! Pluggable `.vcrypt` v1 key slots, KDF bounds enforcement, and hardware FIDO2 boundary.

use std::fmt;

use hkdf::Hkdf;
use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable, aead::ExportOnlyAead,
    kdf::HkdfSha256, kem::XWingRejectNonContrib,
};
use neotales_age::Stanza;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    cipher::{AEAD_TAG_LEN, AeadCipher, CipherId},
    error::{Error, ErrorCode, Result},
    keys::{Identity, Recipient, RecipientKind},
    types::{CancelFlag, KeyBytes, OpenLimits, RecoveryKey, SecretBytes},
};

const SLOT_AAD_PREFIX: &[u8] = b"vcrypt:v1:slot\0";
const XWING_HPKE_INFO: &[u8] = b"vcrypt:v1:mlkem768x25519";
const XWING_EXPORTER_CTX: &[u8] = b"vcrypt:v1:slot-kek";
const AGE_STANZA_INFO: &[u8] = b"vcrypt:v1:age-stanza";
const FIDO2_INFO: &[u8] = b"vcrypt:v1:fido2-hmac-secret";
const RECOVERY_INFO: &[u8] = b"vcrypt:v1:recovery-v1";

const XWING_ENC_LEN: usize = 1120;
const WRAPPED_DEK_LEN: usize = 32 + AEAD_TAG_LEN; // 48 bytes
const XWING_SLOT_BODY_LEN: usize = 4 + XWING_ENC_LEN + WRAPPED_DEK_LEN; // 1172 bytes
const ARGON2_SLOT_BODY_LEN: usize = 4 + 4 + 4 + 16 + WRAPPED_DEK_LEN; // 76 bytes
const SCRYPT_SLOT_BODY_LEN: usize = 1 + 4 + 4 + 16 + WRAPPED_DEK_LEN; // 73 bytes
const PBKDF2_SLOT_BODY_LEN: usize = 4 + 16 + WRAPPED_DEK_LEN; // 68 bytes
const RECOVERY_SLOT_BODY_LEN: usize = 8 + WRAPPED_DEK_LEN; // 56 bytes

/// `.vcrypt` v1 key-slot type identifier (`u16` on wire).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum SlotKind {
    /// `0x0001`: Post-quantum hybrid ML-KEM-768 + X25519 (`age1pq1...`).
    AgeMlKem768X25519,
    /// `0x0002`: Classical native age X25519 (`age1...`).
    AgeX25519,
    /// `0x0003`: Classical OpenSSH Ed25519 (`ssh-ed25519`).
    SshEd25519,
    /// `0x0004`: Classical OpenSSH RSA (`ssh-rsa`).
    SshRsa,
    /// `0x0005`: Passphrase protected via Argon2id v0x13 (non-FIPS).
    PassphraseArgon2id,
    /// `0x0006`: Passphrase protected via scrypt (non-FIPS).
    PassphraseScrypt,
    /// `0x0007`: Passphrase protected via PBKDF2-HMAC-SHA-256 (FIPS-approved).
    PassphrasePbkdf2Sha256,
    /// `0x0008`: Device-bound FIDO2 CTAP2 `hmac-secret` (with optional PIN Argon2id factor).
    Fido2HmacSecret,
    /// `0x0009`: `YubiKey` PIV `TagV2` or external age plugin stanza.
    YubiKeyPivTagV2,
    /// `0x000A`: 256-bit `VCR1` Bech32m recovery key.
    RecoveryKeyV1,
    /// Unrecognized future slot type (skipped during unlock while authenticated in `H_hdr`).
    Unknown(u16),
}

impl SlotKind {
    /// Decodes a wire `u16` slot type.
    #[must_use]
    pub const fn from_u16(raw: u16) -> Self {
        match raw {
            0x0001 => Self::AgeMlKem768X25519,
            0x0002 => Self::AgeX25519,
            0x0003 => Self::SshEd25519,
            0x0004 => Self::SshRsa,
            0x0005 => Self::PassphraseArgon2id,
            0x0006 => Self::PassphraseScrypt,
            0x0007 => Self::PassphrasePbkdf2Sha256,
            0x0008 => Self::Fido2HmacSecret,
            0x0009 => Self::YubiKeyPivTagV2,
            0x000A => Self::RecoveryKeyV1,
            other => Self::Unknown(other),
        }
    }

    /// Encodes this slot type as its wire `u16`.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::AgeMlKem768X25519 => 0x0001,
            Self::AgeX25519 => 0x0002,
            Self::SshEd25519 => 0x0003,
            Self::SshRsa => 0x0004,
            Self::PassphraseArgon2id => 0x0005,
            Self::PassphraseScrypt => 0x0006,
            Self::PassphrasePbkdf2Sha256 => 0x0007,
            Self::Fido2HmacSecret => 0x0008,
            Self::YubiKeyPivTagV2 => 0x0009,
            Self::RecoveryKeyV1 => 0x000A,
            Self::Unknown(raw) => raw,
        }
    }

    /// Returns a canonical human-readable slot kind name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgeMlKem768X25519 => "mlkem768x25519",
            Self::AgeX25519 => "age-x25519",
            Self::SshEd25519 => "ssh-ed25519",
            Self::SshRsa => "ssh-rsa",
            Self::PassphraseArgon2id => "passphrase-argon2id",
            Self::PassphraseScrypt => "passphrase-scrypt",
            Self::PassphrasePbkdf2Sha256 => "passphrase-pbkdf2-sha256",
            Self::Fido2HmacSecret => "fido2-hmac-secret",
            Self::YubiKeyPivTagV2 => "tagv2-or-plugin",
            Self::RecoveryKeyV1 => "recovery-v1",
            Self::Unknown(_) => "unknown",
        }
    }
}

impl fmt::Display for SlotKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(raw) => write!(f, "unknown(0x{raw:04x})"),
            _ => f.write_str(self.as_str()),
        }
    }
}

/// Argon2id parameters for passphrase slot `0x0005` or optional FIDO2 PIN strengthening.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Argon2Params {
    /// Memory size in KiB (default: `65_536` = 64 MiB).
    pub m_kib: u32,
    /// Iteration / time cost `t` (default: `3`).
    pub t_cost: u32,
    /// Parallelism / lanes `p` (default: `4`).
    pub p_cost: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            m_kib: 65_536,
            t_cost: 3,
            p_cost: 4,
        }
    }
}

/// Scrypt parameters for passphrase slot `0x0006`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScryptParams {
    /// Base-2 logarithm of `N` (default: `18`).
    pub log_n: u8,
    /// Block size `r` (default: `8`).
    pub r: u32,
    /// Parallelism `p` (default: `1`).
    pub p: u32,
}

impl Default for ScryptParams {
    fn default() -> Self {
        Self {
            log_n: 18,
            r: 8,
            p: 1,
        }
    }
}

/// PBKDF2-HMAC-SHA-256 parameters for passphrase slot `0x0007`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pbkdf2Params {
    /// Iteration count (minimum `600_000`, default `600_000`).
    pub iterations: u32,
}

impl Default for Pbkdf2Params {
    fn default() -> Self {
        Self {
            iterations: 600_000,
        }
    }
}

/// Symmetric passphrase KDF selection for `.vcrypt` v1 encryption.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PassphraseKdf {
    /// Argon2id v0x13 (default in non-FIPS builds).
    Argon2id(Argon2Params),
    /// Scrypt (compatibility / non-FIPS).
    Scrypt(ScryptParams),
    /// PBKDF2-HMAC-SHA-256 (default and mandatory in `--features fips` builds).
    Pbkdf2Sha256(Pbkdf2Params),
}

impl Default for PassphraseKdf {
    fn default() -> Self {
        #[cfg(feature = "fips")]
        {
            Self::Pbkdf2Sha256(Pbkdf2Params::default())
        }
        #[cfg(not(feature = "fips"))]
        {
            Self::Argon2id(Argon2Params::default())
        }
    }
}

/// Descriptor returned when provisioning a FIDO2 CTAP2 `hmac-secret` credential.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Fido2CredentialDescriptor {
    /// Relying party identifier (e.g., `"vaelcrypt.local"`).
    pub rp_id: String,
    /// Raw credential ID bytes.
    pub credential_id: Vec<u8>,
}

/// Hardware FIDO2 CTAP2 `hmac-secret` boundary implemented by hardware/OS drivers or test mocks.
///
/// Keeping this as a trait keeps `neotales-crypto-file` 100% pure-Rust and `#![forbid(unsafe_code)]`.
pub trait HmacSecretDevice: Send + Sync {
    /// Provisions a non-discoverable or resident credential supporting `hmac-secret`.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on device communication failure, user cancellation, or unsupported token.
    fn make_credential(&self, rp_id: &str, user_hint: &str) -> Result<Fido2CredentialDescriptor>;

    /// Evaluates CTAP2 `hmac-secret` (`getAssertion` with 32-byte `salt`) to produce a 256-bit
    /// symmetric PRF output.
    ///
    /// Returns [`ErrorCode::NoMatchingCredential`] if `credential_id` is not recognized by this
    /// authenticator so multi-slot unlock can continue trying other credentials.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on device error or cancellation.
    fn evaluate_hmac_secret(
        &self,
        rp_id: &str,
        credential_id: &[u8],
        salt: &[u8; 32],
    ) -> Result<KeyBytes>;
}

/// Context passed to [`SlotTarget::wrap_dek`].
#[derive(Debug)]
pub struct SlotWrapContext<'a> {
    /// Per-file 16-byte random identifier from the `.vcrypt` v1 header.
    pub file_id: &'a [u8; 16],
    /// Selected container AEAD cipher.
    pub cipher: CipherId,
    /// Optional cooperative cancellation flag.
    pub cancel: Option<&'a CancelFlag>,
    /// Optional deterministic salt override for canonical test vector reproduction.
    #[cfg(test)]
    pub(crate) fixed_salt_override: Option<&'a [u8]>,
}

impl SlotWrapContext<'_> {
    /// Builds the 33-byte `.vcrypt` v1 slot AAD:
    /// `b"vcrypt:v1:slot\0" || file_id[16] || slot_type_be[2]` (omits `slot_index`).
    #[must_use]
    pub fn slot_aad(&self, kind: SlotKind) -> [u8; 33] {
        build_slot_aad(self.file_id, kind.to_u16())
    }

    /// Seals the 32-byte `dek` with `slot_kek` using the container's AEAD cipher, zero nonce,
    /// and canonical `slot_aad`, returning the 48-byte `wrapped_dek`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::CryptoFailure`] if AEAD sealing fails.
    pub fn wrap_with_kek(
        &self,
        slot_kek: &KeyBytes,
        kind: SlotKind,
        dek: &KeyBytes,
    ) -> Result<[u8; WRAPPED_DEK_LEN]> {
        wrap_dek_with_kek(self.cipher, self.file_id, kind.to_u16(), slot_kek, dek)
    }

    #[allow(
        clippy::unused_self,
        reason = "uses self under cfg(test) for deterministic vectors"
    )]
    fn random_16(&self) -> Result<[u8; 16]> {
        #[cfg(test)]
        if let Some(fixed) = self.fixed_salt_override
            && fixed.len() >= 16
        {
            let mut out = [0u8; 16];
            out.copy_from_slice(&fixed[..16]);
            return Ok(out);
        }
        let mut buf = [0u8; 16];
        getrandom::fill(&mut buf)
            .map_err(|_| Error::new(ErrorCode::RandomUnavailable, "OS entropy unavailable"))?;
        Ok(buf)
    }

    #[allow(
        clippy::unused_self,
        reason = "uses self under cfg(test) for deterministic vectors"
    )]
    fn random_32(&self) -> Result<[u8; 32]> {
        #[cfg(test)]
        if let Some(fixed) = self.fixed_salt_override
            && fixed.len() >= 32
        {
            let mut out = [0u8; 32];
            out.copy_from_slice(&fixed[..32]);
            return Ok(out);
        }
        let mut buf = [0u8; 32];
        getrandom::fill(&mut buf)
            .map_err(|_| Error::new(ErrorCode::RandomUnavailable, "OS entropy unavailable"))?;
        Ok(buf)
    }
}

/// Context passed to [`SlotCredential::unwrap_dek`].
#[derive(Debug)]
pub struct SlotUnwrapContext<'a> {
    /// Per-file 16-byte random identifier from the `.vcrypt` v1 header.
    pub file_id: &'a [u8; 16],
    /// Header-declared AEAD cipher.
    pub cipher: CipherId,
    /// Slot kind being attempted.
    pub slot_kind: SlotKind,
    /// Enforced resource and KDF bounds.
    pub limits: &'a OpenLimits,
    /// Optional cooperative cancellation flag.
    pub cancel: Option<&'a CancelFlag>,
}

impl SlotUnwrapContext<'_> {
    /// Builds the 33-byte `.vcrypt` v1 slot AAD for `self.slot_kind`.
    #[must_use]
    pub fn slot_aad(&self) -> [u8; 33] {
        build_slot_aad(self.file_id, self.slot_kind.to_u16())
    }

    /// Opens a 48-byte `wrapped_dek` with `slot_kek`.
    ///
    /// Returns `Ok(None)` when authentication fails (wrong credential), or `Ok(Some(dek))`.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::UnsupportedCipher`] if the cipher is disallowed by the active profile.
    pub fn unwrap_with_kek(
        &self,
        slot_kek: &KeyBytes,
        wrapped_dek: &[u8],
    ) -> Result<Option<KeyBytes>> {
        unwrap_dek_with_kek(
            self.cipher,
            self.file_id,
            self.slot_kind.to_u16(),
            slot_kek,
            wrapped_dek,
        )
    }
}

/// Extension point for wrapping a `.vcrypt` v1 DEK into a custom slot body.
pub trait SlotTarget {
    /// Wire slot kind produced by this target.
    fn slot_kind(&self) -> SlotKind;

    /// Whether this target provides post-quantum (or 256-bit symmetric) confidentiality.
    fn is_post_quantum(&self) -> bool;

    /// Wraps `dek` into the serialized `slot_body` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on cryptographic or input errors.
    fn wrap_dek(&self, ctx: &SlotWrapContext<'_>, dek: &KeyBytes) -> Result<Vec<u8>>;
}

/// Extension point for unwrapping a `.vcrypt` v1 DEK from a slot body.
pub trait SlotCredential {
    /// Returns `true` if this credential can attempt slots of `kind`.
    fn matches_slot(&self, kind: SlotKind) -> bool;

    /// Attempts to unwrap `slot_body`, returning `Ok(None)` if this credential does not match.
    ///
    /// # Errors
    ///
    /// Returns [`Error`] on policy, resource-limit, or structural slot errors.
    fn unwrap_dek(&self, ctx: &SlotUnwrapContext<'_>, slot_body: &[u8])
    -> Result<Option<KeyBytes>>;
}

/// Heterogeneous encryption target accepted by [`crate::seal_stream`] and
/// [`crate::export_to_age_stream`].
pub enum SealTarget<'a> {
    /// Asymmetric recipient (`age1pq1...`, `age1...`, `ssh-*`, `age1tag*`, plugin).
    Recipient(&'a Recipient),
    /// Symmetric passphrase with explicit KDF selection.
    Passphrase {
        /// Non-empty UTF-8 or raw passphrase bytes.
        passphrase: &'a SecretBytes,
        /// Key derivation function parameters.
        kdf: PassphraseKdf,
    },
    /// Device-bound FIDO2 CTAP2 `hmac-secret` target (`0x0008`).
    Fido2HmacSecret {
        /// Hardware/mock CTAP2 device boundary.
        device: &'a dyn HmacSecretDevice,
        /// Relying party identifier.
        rp_id: &'a str,
        /// Registered credential ID.
        credential_id: &'a [u8],
        /// Optional user PIN strengthened via Argon2id.
        pin: Option<(&'a SecretBytes, Argon2Params)>,
    },
    /// 256-bit `VCR1` recovery key (`0x000A`).
    RecoveryKey(&'a RecoveryKey),
    /// Caller-provided custom [`SlotTarget`].
    Custom(&'a dyn SlotTarget),
}

impl fmt::Debug for SealTarget<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Recipient(rec) => f.debug_tuple("Recipient").field(rec).finish(),
            Self::Passphrase { kdf, .. } => f.debug_struct("Passphrase").field("kdf", kdf).finish(),
            Self::Fido2HmacSecret { rp_id, .. } => f
                .debug_struct("Fido2HmacSecret")
                .field("rp_id", rp_id)
                .finish_non_exhaustive(),
            Self::RecoveryKey(rk) => f.debug_tuple("RecoveryKey").field(rk).finish(),
            Self::Custom(target) => f
                .debug_struct("Custom")
                .field("slot_kind", &target.slot_kind())
                .finish(),
        }
    }
}

impl SealTarget<'_> {
    /// Returns `true` if this target provides post-quantum (or 256-bit symmetric) security.
    #[must_use]
    pub fn is_post_quantum(&self) -> bool {
        match self {
            Self::Recipient(rec) => rec.is_post_quantum(),
            Self::Passphrase { .. } | Self::Fido2HmacSecret { .. } | Self::RecoveryKey(_) => true,
            Self::Custom(target) => target.is_post_quantum(),
        }
    }

    pub(crate) fn classical_kind_label(&self) -> Option<&'static str> {
        if self.is_post_quantum() {
            return None;
        }
        Some(match self {
            Self::Recipient(rec) => rec.kind().as_str(),
            Self::Custom(target) => target.slot_kind().as_str(),
            _ => "classical",
        })
    }

    pub(crate) fn is_kdf_target(&self) -> bool {
        matches!(
            self,
            Self::Passphrase { .. } | Self::Fido2HmacSecret { pin: Some(_), .. }
        )
    }

    pub(crate) fn slot_kind(&self) -> SlotKind {
        match self {
            Self::Recipient(rec) => match rec.kind() {
                RecipientKind::AgeMlKem768X25519 => SlotKind::AgeMlKem768X25519,
                RecipientKind::AgeX25519 => SlotKind::AgeX25519,
                RecipientKind::SshEd25519 => SlotKind::SshEd25519,
                RecipientKind::SshRsa => SlotKind::SshRsa,
                RecipientKind::AgeTagV2Classic
                | RecipientKind::AgeTagV2Hybrid
                | RecipientKind::Plugin => SlotKind::YubiKeyPivTagV2,
            },
            Self::Passphrase { kdf, .. } => match kdf {
                PassphraseKdf::Argon2id(_) => SlotKind::PassphraseArgon2id,
                PassphraseKdf::Scrypt(_) => SlotKind::PassphraseScrypt,
                PassphraseKdf::Pbkdf2Sha256(_) => SlotKind::PassphrasePbkdf2Sha256,
            },
            Self::Fido2HmacSecret { .. } => SlotKind::Fido2HmacSecret,
            Self::RecoveryKey(_) => SlotKind::RecoveryKeyV1,
            Self::Custom(target) => target.slot_kind(),
        }
    }

    pub(crate) fn wrap_vcrypt_slot(
        &self,
        ctx: &SlotWrapContext<'_>,
        dek: &KeyBytes,
        limits: &OpenLimits,
    ) -> Result<(SlotKind, u16, Vec<u8>)> {
        if let Some(flag) = ctx.cancel {
            flag.check()?;
        }
        let kind = self.slot_kind();
        let slot_flags = u16::from(self.is_post_quantum());
        let body = match self {
            Self::Recipient(rec) => wrap_recipient_slot(ctx, rec, dek)?,
            Self::Passphrase { passphrase, kdf } => {
                wrap_passphrase_slot(ctx, passphrase, *kdf, dek, limits)?
            }
            Self::Fido2HmacSecret {
                device,
                rp_id,
                credential_id,
                pin,
            } => wrap_fido2_slot(ctx, *device, rp_id, credential_id, *pin, dek, limits)?,
            Self::RecoveryKey(rk) => wrap_recovery_slot(ctx, rk, dek)?,
            Self::Custom(target) => target.wrap_dek(ctx, dek)?,
        };
        Ok((kind, slot_flags, body))
    }
}

/// Heterogeneous decryption credential accepted by [`crate::open_stream`] and
/// [`crate::export_to_age_stream`].
pub enum UnlockCredential<'a> {
    /// Private key identity (`AGE-SECRET-KEY-*`, SSH PEM, or plugin).
    Identity(&'a Identity),
    /// Passphrase for Argon2id, scrypt, or PBKDF2 slots (and `.age` scrypt stanzas).
    Passphrase(&'a SecretBytes),
    /// Hardware/mock FIDO2 CTAP2 `hmac-secret` device (with optional PIN).
    Fido2HmacSecret {
        /// Hardware/mock CTAP2 device boundary.
        device: &'a dyn HmacSecretDevice,
        /// Optional PIN when slot has `pin_factor_flag == 1`.
        pin: Option<&'a SecretBytes>,
    },
    /// 256-bit `VCR1` recovery key (`0x000A`).
    RecoveryKey(&'a RecoveryKey),
    /// Caller-provided custom [`SlotCredential`].
    Custom(&'a dyn SlotCredential),
}

impl fmt::Debug for UnlockCredential<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(id) => f.debug_tuple("Identity").field(id).finish(),
            Self::Passphrase(_) => f.write_str("Passphrase([REDACTED])"),
            Self::Fido2HmacSecret { pin, .. } => f
                .debug_struct("Fido2HmacSecret")
                .field("has_pin", &pin.is_some())
                .finish_non_exhaustive(),
            Self::RecoveryKey(rk) => f.debug_tuple("RecoveryKey").field(rk).finish(),
            Self::Custom(_) => f.write_str("Custom(<SlotCredential>)"),
        }
    }
}

impl UnlockCredential<'_> {
    pub(crate) fn matches_slot(&self, kind: SlotKind) -> bool {
        match self {
            Self::Identity(id) => matches!(
                (id.kind(), kind),
                (
                    RecipientKind::AgeMlKem768X25519,
                    SlotKind::AgeMlKem768X25519
                ) | (RecipientKind::AgeX25519, SlotKind::AgeX25519)
                    | (RecipientKind::SshEd25519, SlotKind::SshEd25519)
                    | (RecipientKind::SshRsa, SlotKind::SshRsa)
                    | (
                        RecipientKind::AgeTagV2Classic
                            | RecipientKind::AgeTagV2Hybrid
                            | RecipientKind::Plugin,
                        SlotKind::YubiKeyPivTagV2,
                    )
            ),
            Self::Passphrase(_) => matches!(
                kind,
                SlotKind::PassphraseArgon2id
                    | SlotKind::PassphraseScrypt
                    | SlotKind::PassphrasePbkdf2Sha256
            ),
            Self::Fido2HmacSecret { .. } => kind == SlotKind::Fido2HmacSecret,
            Self::RecoveryKey(_) => kind == SlotKind::RecoveryKeyV1,
            Self::Custom(cred) => cred.matches_slot(kind),
        }
    }

    pub(crate) fn unwrap_vcrypt_slot(
        &self,
        ctx: &SlotUnwrapContext<'_>,
        slot_body: &[u8],
    ) -> Result<Option<KeyBytes>> {
        if let Some(flag) = ctx.cancel {
            flag.check()?;
        }
        match self {
            Self::Identity(id) => unwrap_identity_slot(ctx, id, slot_body),
            Self::Passphrase(pass) => unwrap_passphrase_slot(ctx, pass, slot_body),
            Self::Fido2HmacSecret { device, pin } => {
                unwrap_fido2_slot(ctx, *device, *pin, slot_body)
            }
            Self::RecoveryKey(rk) => unwrap_recovery_slot(ctx, rk, slot_body),
            Self::Custom(cred) => cred.unwrap_dek(ctx, slot_body),
        }
    }
}

// --- Slot AAD & DEK AEAD wrap/unwrap helpers ---

#[must_use]
pub(crate) fn build_slot_aad(file_id: &[u8; 16], slot_type: u16) -> [u8; 33] {
    let mut aad = [0u8; 33];
    aad[..15].copy_from_slice(SLOT_AAD_PREFIX);
    aad[15..31].copy_from_slice(file_id);
    aad[31..33].copy_from_slice(&slot_type.to_be_bytes());
    aad
}

fn wrap_dek_with_kek(
    cipher_id: CipherId,
    file_id: &[u8; 16],
    slot_type: u16,
    slot_kek: &KeyBytes,
    dek: &KeyBytes,
) -> Result<[u8; WRAPPED_DEK_LEN]> {
    let cipher = AeadCipher::new(cipher_id, slot_kek)?;
    let aad = build_slot_aad(file_id, slot_type);
    let mut buf = Zeroizing::new(Vec::with_capacity(WRAPPED_DEK_LEN));
    buf.extend_from_slice(dek.expose());
    cipher.seal_in_place(&[0u8; 12], &aad, &mut buf)?;
    let out: [u8; WRAPPED_DEK_LEN] = buf.as_slice().try_into().map_err(|_| {
        Error::new(
            ErrorCode::CryptoFailure,
            "wrapped DEK produced unexpected length",
        )
    })?;
    Ok(out)
}

fn unwrap_dek_with_kek(
    cipher_id: CipherId,
    file_id: &[u8; 16],
    slot_type: u16,
    slot_kek: &KeyBytes,
    wrapped_dek: &[u8],
) -> Result<Option<KeyBytes>> {
    if wrapped_dek.len() != WRAPPED_DEK_LEN {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "invalid wrapped DEK length in slot",
        ));
    }
    let cipher = AeadCipher::new(cipher_id, slot_kek)?;
    let aad = build_slot_aad(file_id, slot_type);
    let mut buf = Zeroizing::new(wrapped_dek.to_vec());
    if cipher.open_in_place(&[0u8; 12], &aad, &mut buf).is_err() {
        return Ok(None);
    }
    let dek_bytes: [u8; 32] = buf
        .as_slice()
        .try_into()
        .map_err(|_| Error::new(ErrorCode::CryptoFailure, "unwrapped DEK length mismatch"))?;
    Ok(Some(KeyBytes::new(dek_bytes)))
}

// --- 0x0001 AgeMlKem768X25519 & 0x0002..0x0004, 0x0009 Age Stanza Slots ---

fn wrap_recipient_slot(
    ctx: &SlotWrapContext<'_>,
    recipient: &Recipient,
    dek: &KeyBytes,
) -> Result<Vec<u8>> {
    if recipient.kind() == RecipientKind::AgeMlKem768X25519 {
        let pk_bytes = recipient.hybrid_public_key_bytes()?;
        let pk = <XWingRejectNonContrib as KemTrait>::PublicKey::from_bytes(&pk_bytes)
            .map_err(|_| Error::new(ErrorCode::InvalidInput, "invalid XWing public key bytes"))?;
        let (enc, sender_ctx) = hpke::setup_sender::<
            ExportOnlyAead,
            HkdfSha256,
            XWingRejectNonContrib,
        >(&OpModeS::Base, &pk, XWING_HPKE_INFO)
        .map_err(|_| Error::new(ErrorCode::CryptoFailure, "HPKE setup_sender failed"))?;

        let mut slot_kek = KeyBytes::new([0u8; 32]);
        sender_ctx
            .export(XWING_EXPORTER_CTX, slot_kek.expose_mut())
            .map_err(|_| Error::new(ErrorCode::CryptoFailure, "HPKE export failed"))?;

        let tag = Sha256::digest(&pk_bytes);
        let enc_bytes = enc.to_bytes();
        let wrapped = ctx.wrap_with_kek(&slot_kek, SlotKind::AgeMlKem768X25519, dek)?;

        let mut body = Vec::with_capacity(XWING_SLOT_BODY_LEN);
        body.extend_from_slice(&tag[..4]);
        body.extend_from_slice(enc_bytes.as_slice());
        body.extend_from_slice(&wrapped);
        return Ok(body);
    }

    let stanza_secret = Zeroizing::new(ctx.random_16()?);
    let stanzas = recipient.wrap_stanza(&*stanza_secret)?;
    let stanza = stanzas
        .into_iter()
        .next()
        .ok_or_else(|| Error::new(ErrorCode::CryptoFailure, "recipient produced zero stanzas"))?;

    let slot_kek = derive_age_stanza_kek(ctx.file_id, &*stanza_secret)?;
    let slot_kind = match recipient.kind() {
        RecipientKind::AgeX25519 => SlotKind::AgeX25519,
        RecipientKind::SshEd25519 => SlotKind::SshEd25519,
        RecipientKind::SshRsa => SlotKind::SshRsa,
        RecipientKind::AgeTagV2Classic | RecipientKind::AgeTagV2Hybrid | RecipientKind::Plugin => {
            SlotKind::YubiKeyPivTagV2
        }
        RecipientKind::AgeMlKem768X25519 => unreachable!(),
    };
    let wrapped = ctx.wrap_with_kek(&slot_kek, slot_kind, dek)?;
    encode_age_stanza_slot(&stanza, &wrapped)
}

fn unwrap_identity_slot(
    ctx: &SlotUnwrapContext<'_>,
    identity: &Identity,
    slot_body: &[u8],
) -> Result<Option<KeyBytes>> {
    if ctx.slot_kind == SlotKind::AgeMlKem768X25519 {
        if slot_body.len() != XWING_SLOT_BODY_LEN {
            return Err(Error::new(
                ErrorCode::InvalidHeader,
                "invalid mlkem768x25519 slot body length",
            ));
        }
        let sk_bytes = identity.xwing_private_key_bytes()?;
        let sk = <XWingRejectNonContrib as KemTrait>::PrivateKey::from_bytes(&*sk_bytes)
            .map_err(|_| Error::new(ErrorCode::InvalidInput, "invalid XWing private key"))?;
        let pk = XWingRejectNonContrib::sk_to_pk(&sk);
        let pk_bytes = pk.to_bytes();
        let expected_tag = Sha256::digest(pk_bytes.as_slice());
        if !bool::from(slot_body[..4].ct_eq(&expected_tag[..4])) {
            return Ok(None);
        }
        let enc = <XWingRejectNonContrib as KemTrait>::EncappedKey::from_bytes(
            &slot_body[4..4 + XWING_ENC_LEN],
        )
        .map_err(|_| Error::new(ErrorCode::InvalidHeader, "invalid XWing encapsulated key"))?;
        let receiver_ctx =
            hpke::setup_receiver::<ExportOnlyAead, HkdfSha256, XWingRejectNonContrib>(
                &OpModeR::Base,
                &sk,
                &enc,
                XWING_HPKE_INFO,
            )
            .map_err(|_| Error::new(ErrorCode::InvalidHeader, "HPKE setup_receiver failed"))?;
        let mut slot_kek = KeyBytes::new([0u8; 32]);
        receiver_ctx
            .export(XWING_EXPORTER_CTX, slot_kek.expose_mut())
            .map_err(|_| Error::new(ErrorCode::CryptoFailure, "HPKE export failed"))?;
        return ctx.unwrap_with_kek(&slot_kek, &slot_body[4 + XWING_ENC_LEN..]);
    }

    let (stanza, wrapped) = decode_age_stanza_slot(slot_body)?;
    let Some(stanza_secret) = identity.unwrap_stanzas(&[stanza])? else {
        return Ok(None);
    };
    if stanza_secret.len() != 16 {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "age stanza did not yield 16-byte secret",
        ));
    }
    let slot_kek = derive_age_stanza_kek(ctx.file_id, &stanza_secret)?;
    ctx.unwrap_with_kek(&slot_kek, wrapped)
}

fn derive_age_stanza_kek(file_id: &[u8; 16], stanza_secret: &[u8]) -> Result<KeyBytes> {
    let hkdf = Hkdf::<Sha256>::new(Some(file_id), stanza_secret);
    let mut kek = KeyBytes::new([0u8; 32]);
    hkdf.expand(AGE_STANZA_INFO, kek.expose_mut())
        .map_err(|_| Error::new(ErrorCode::CryptoFailure, "HKDF failed for age stanza slot"))?;
    Ok(kek)
}

fn encode_age_stanza_slot(stanza: &Stanza, wrapped: &[u8; WRAPPED_DEK_LEN]) -> Result<Vec<u8>> {
    let type_bytes = stanza.r#type.as_bytes();
    let type_len = u8::try_from(type_bytes.len())
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| Error::new(ErrorCode::InvalidInput, "invalid age stanza type length"))?;
    let arg_count = u8::try_from(stanza.args.len())
        .map_err(|_| Error::new(ErrorCode::InvalidInput, "too many age stanza args"))?;

    let mut out = Vec::with_capacity(64 + stanza.body.len() + WRAPPED_DEK_LEN);
    out.push(type_len);
    out.extend_from_slice(type_bytes);
    out.push(arg_count);
    for arg in &stanza.args {
        let arg_bytes = arg.as_bytes();
        let arg_len = u16::try_from(arg_bytes.len())
            .map_err(|_| Error::new(ErrorCode::InvalidInput, "age stanza arg too long"))?;
        out.extend_from_slice(&arg_len.to_be_bytes());
        out.extend_from_slice(arg_bytes);
    }
    let body_len = u32::try_from(stanza.body.len())
        .map_err(|_| Error::new(ErrorCode::InvalidInput, "age stanza body too large"))?;
    out.extend_from_slice(&body_len.to_be_bytes());
    out.extend_from_slice(&stanza.body);
    out.extend_from_slice(wrapped);
    Ok(out)
}

fn decode_age_stanza_slot(bytes: &[u8]) -> Result<(Stanza, &[u8])> {
    let mut cur = SlotCursor::new(bytes);
    let type_len = usize::from(cur.read_u8()?);
    if type_len == 0 {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "empty stanza type in slot",
        ));
    }
    let stanza_type = std::str::from_utf8(cur.read_exact(type_len)?)
        .map_err(|_| Error::new(ErrorCode::InvalidHeader, "non-UTF-8 stanza type in slot"))?
        .to_owned();
    let arg_count = usize::from(cur.read_u8()?);
    if arg_count > 128 {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "too many stanza args in slot",
        ));
    }
    let mut args = Vec::with_capacity(arg_count);
    for _ in 0..arg_count {
        let arg_len = usize::from(cur.read_u16()?);
        let arg = std::str::from_utf8(cur.read_exact(arg_len)?)
            .map_err(|_| Error::new(ErrorCode::InvalidHeader, "non-UTF-8 stanza arg in slot"))?
            .to_owned();
        args.push(arg);
    }
    let body_len = usize::try_from(cur.read_u32()?)
        .map_err(|_| Error::new(ErrorCode::InvalidHeader, "stanza body length overflow"))?;
    let stanza_body = cur.read_exact(body_len)?.to_vec();
    let wrapped = cur.read_exact(WRAPPED_DEK_LEN)?;
    if !cur.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "trailing bytes in stanza slot",
        ));
    }
    Ok((Stanza::new(stanza_type, args, stanza_body), wrapped))
}

// --- 0x0005 Argon2id, 0x0006 Scrypt, 0x0007 PBKDF2-SHA256 Passphrase Slots ---

fn wrap_passphrase_slot(
    ctx: &SlotWrapContext<'_>,
    passphrase: &SecretBytes,
    kdf: PassphraseKdf,
    dek: &KeyBytes,
    limits: &OpenLimits,
) -> Result<Vec<u8>> {
    if passphrase.is_empty() {
        return Err(Error::new(
            ErrorCode::EmptyPassphrase,
            "passphrase must not be empty",
        ));
    }
    let salt = ctx.random_16()?;
    match kdf {
        PassphraseKdf::Argon2id(params) => {
            #[cfg(feature = "fips")]
            {
                let _ = params;
                Err(Error::new(
                    ErrorCode::KdfParametersRejected,
                    "Argon2id is forbidden in FIPS mode",
                ))
            }
            #[cfg(not(feature = "fips"))]
            {
                validate_argon2_params(params, limits)?;
                let _permit = limits.kdf_budget.acquire(ctx.cancel)?;
                let kek = derive_argon2id_kek(passphrase.expose(), &salt, params)?;
                let wrapped = ctx.wrap_with_kek(&kek, SlotKind::PassphraseArgon2id, dek)?;
                let mut body = Vec::with_capacity(ARGON2_SLOT_BODY_LEN);
                body.extend_from_slice(&params.m_kib.to_be_bytes());
                body.extend_from_slice(&params.t_cost.to_be_bytes());
                body.extend_from_slice(&params.p_cost.to_be_bytes());
                body.extend_from_slice(&salt);
                body.extend_from_slice(&wrapped);
                Ok(body)
            }
        }
        PassphraseKdf::Scrypt(params) => {
            #[cfg(feature = "fips")]
            {
                let _ = params;
                Err(Error::new(
                    ErrorCode::KdfParametersRejected,
                    "scrypt is forbidden in FIPS mode",
                ))
            }
            #[cfg(not(feature = "fips"))]
            {
                validate_scrypt_params(params, limits)?;
                let _permit = limits.kdf_budget.acquire(ctx.cancel)?;
                let kek = derive_scrypt_kek(passphrase.expose(), &salt, params)?;
                let wrapped = ctx.wrap_with_kek(&kek, SlotKind::PassphraseScrypt, dek)?;
                let mut body = Vec::with_capacity(SCRYPT_SLOT_BODY_LEN);
                body.push(params.log_n);
                body.extend_from_slice(&params.r.to_be_bytes());
                body.extend_from_slice(&params.p.to_be_bytes());
                body.extend_from_slice(&salt);
                body.extend_from_slice(&wrapped);
                Ok(body)
            }
        }
        PassphraseKdf::Pbkdf2Sha256(params) => {
            validate_pbkdf2_params(params, limits)?;
            let _permit = limits.kdf_budget.acquire(ctx.cancel)?;
            let kek = derive_pbkdf2_kek(passphrase.expose(), &salt, params.iterations)?;
            let wrapped = ctx.wrap_with_kek(&kek, SlotKind::PassphrasePbkdf2Sha256, dek)?;
            let mut body = Vec::with_capacity(PBKDF2_SLOT_BODY_LEN);
            body.extend_from_slice(&params.iterations.to_be_bytes());
            body.extend_from_slice(&salt);
            body.extend_from_slice(&wrapped);
            Ok(body)
        }
    }
}

fn unwrap_passphrase_slot(
    ctx: &SlotUnwrapContext<'_>,
    passphrase: &SecretBytes,
    slot_body: &[u8],
) -> Result<Option<KeyBytes>> {
    if passphrase.is_empty() {
        return Err(Error::new(
            ErrorCode::EmptyPassphrase,
            "passphrase must not be empty",
        ));
    }
    match ctx.slot_kind {
        SlotKind::PassphraseArgon2id => {
            #[cfg(feature = "fips")]
            {
                let _ = slot_body;
                Err(Error::new(
                    ErrorCode::KdfParametersRejected,
                    "Argon2id slots are forbidden in FIPS mode",
                ))
            }
            #[cfg(not(feature = "fips"))]
            {
                if slot_body.len() != ARGON2_SLOT_BODY_LEN {
                    return Err(Error::new(
                        ErrorCode::InvalidHeader,
                        "invalid Argon2id slot body length",
                    ));
                }
                let params = Argon2Params {
                    m_kib: u32::from_be_bytes([
                        slot_body[0],
                        slot_body[1],
                        slot_body[2],
                        slot_body[3],
                    ]),
                    t_cost: u32::from_be_bytes([
                        slot_body[4],
                        slot_body[5],
                        slot_body[6],
                        slot_body[7],
                    ]),
                    p_cost: u32::from_be_bytes([
                        slot_body[8],
                        slot_body[9],
                        slot_body[10],
                        slot_body[11],
                    ]),
                };
                validate_argon2_params(params, ctx.limits)?;
                let salt = &slot_body[12..28];
                let wrapped = &slot_body[28..];
                let _permit = ctx.limits.kdf_budget.acquire(ctx.cancel)?;
                let kek = derive_argon2id_kek(passphrase.expose(), salt, params)?;
                ctx.unwrap_with_kek(&kek, wrapped)
            }
        }
        SlotKind::PassphraseScrypt => {
            #[cfg(feature = "fips")]
            {
                let _ = slot_body;
                Err(Error::new(
                    ErrorCode::KdfParametersRejected,
                    "scrypt slots are forbidden in FIPS mode",
                ))
            }
            #[cfg(not(feature = "fips"))]
            {
                if slot_body.len() != SCRYPT_SLOT_BODY_LEN {
                    return Err(Error::new(
                        ErrorCode::InvalidHeader,
                        "invalid scrypt slot body length",
                    ));
                }
                let params = ScryptParams {
                    log_n: slot_body[0],
                    r: u32::from_be_bytes([slot_body[1], slot_body[2], slot_body[3], slot_body[4]]),
                    p: u32::from_be_bytes([slot_body[5], slot_body[6], slot_body[7], slot_body[8]]),
                };
                validate_scrypt_params(params, ctx.limits)?;
                let salt = &slot_body[9..25];
                let wrapped = &slot_body[25..];
                let _permit = ctx.limits.kdf_budget.acquire(ctx.cancel)?;
                let kek = derive_scrypt_kek(passphrase.expose(), salt, params)?;
                ctx.unwrap_with_kek(&kek, wrapped)
            }
        }
        SlotKind::PassphrasePbkdf2Sha256 => {
            if slot_body.len() != PBKDF2_SLOT_BODY_LEN {
                return Err(Error::new(
                    ErrorCode::InvalidHeader,
                    "invalid PBKDF2 slot body length",
                ));
            }
            let iterations =
                u32::from_be_bytes([slot_body[0], slot_body[1], slot_body[2], slot_body[3]]);
            validate_pbkdf2_params(Pbkdf2Params { iterations }, ctx.limits)?;
            let salt = &slot_body[4..20];
            let wrapped = &slot_body[20..];
            let _permit = ctx.limits.kdf_budget.acquire(ctx.cancel)?;
            let kek = derive_pbkdf2_kek(passphrase.expose(), salt, iterations)?;
            ctx.unwrap_with_kek(&kek, wrapped)
        }
        _ => Ok(None),
    }
}

#[cfg(not(feature = "fips"))]
fn validate_argon2_params(params: Argon2Params, limits: &OpenLimits) -> Result<()> {
    if params.m_kib < limits.min_argon2_m_kib
        || params.m_kib > limits.max_argon2_m_kib
        || params.t_cost == 0
        || params.t_cost > limits.max_argon2_t
        || params.p_cost == 0
        || params.p_cost > limits.max_argon2_p
        || params.m_kib < params.p_cost.saturating_mul(8)
    {
        return Err(Error::new(
            ErrorCode::KdfParametersRejected,
            "Argon2id parameters violate OpenLimits bounds",
        ));
    }
    Ok(())
}

#[cfg(not(feature = "fips"))]
fn derive_argon2id_kek(passphrase: &[u8], salt: &[u8], params: Argon2Params) -> Result<KeyBytes> {
    let argon_params = argon2::Params::new(params.m_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| Error::new(ErrorCode::KdfParametersRejected, "invalid Argon2id params"))?;
    let ctx = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon_params,
    );
    let mut kek = KeyBytes::new([0u8; 32]);
    ctx.hash_password_into(passphrase, salt, kek.expose_mut())
        .map_err(|_| Error::new(ErrorCode::CryptoFailure, "Argon2id key derivation failed"))?;
    Ok(kek)
}

#[cfg(not(feature = "fips"))]
fn validate_scrypt_params(params: ScryptParams, limits: &OpenLimits) -> Result<()> {
    if params.log_n == 0
        || u32::from(params.log_n) > limits.max_scrypt_log_n
        || params.log_n > 30
        || params.r == 0
        || params.r > 32
        || params.p == 0
        || params.p > 16
    {
        return Err(Error::new(
            ErrorCode::KdfParametersRejected,
            "scrypt parameters violate OpenLimits bounds",
        ));
    }
    Ok(())
}

#[cfg(not(feature = "fips"))]
fn derive_scrypt_kek(passphrase: &[u8], salt: &[u8], params: ScryptParams) -> Result<KeyBytes> {
    let scrypt_params = scrypt::Params::new(params.log_n, params.r, params.p)
        .map_err(|_| Error::new(ErrorCode::KdfParametersRejected, "invalid scrypt params"))?;
    let mut kek = KeyBytes::new([0u8; 32]);
    scrypt::scrypt(passphrase, salt, &scrypt_params, kek.expose_mut())
        .map_err(|_| Error::new(ErrorCode::CryptoFailure, "scrypt key derivation failed"))?;
    Ok(kek)
}

fn validate_pbkdf2_params(params: Pbkdf2Params, limits: &OpenLimits) -> Result<()> {
    if params.iterations < 600_000
        || params.iterations < limits.min_pbkdf2_iterations
        || params.iterations > limits.max_pbkdf2_iterations
    {
        return Err(Error::new(
            ErrorCode::KdfParametersRejected,
            "PBKDF2 iteration count violates policy/OpenLimits bounds",
        ));
    }
    Ok(())
}

#[allow(
    clippy::unnecessary_wraps,
    reason = "returns Result under --features fips"
)]
fn derive_pbkdf2_kek(passphrase: &[u8], salt: &[u8], iterations: u32) -> Result<KeyBytes> {
    let mut kek = KeyBytes::new([0u8; 32]);
    #[cfg(feature = "fips")]
    {
        let iters = std::num::NonZeroU32::new(iterations).ok_or_else(|| {
            Error::new(
                ErrorCode::KdfParametersRejected,
                "PBKDF2 iterations must be > 0",
            )
        })?;
        aws_lc_rs::pbkdf2::derive(
            aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256,
            iters,
            salt,
            passphrase,
            kek.expose_mut(),
        );
    }
    #[cfg(not(feature = "fips"))]
    {
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(passphrase, salt, iterations, kek.expose_mut());
    }
    let _ = iterations;
    Ok(kek)
}

// --- 0x0008 FIDO2 CTAP2 hmac-secret ---

fn wrap_fido2_slot(
    ctx: &SlotWrapContext<'_>,
    device: &dyn HmacSecretDevice,
    rp_id: &str,
    credential_id: &[u8],
    pin: Option<(&SecretBytes, Argon2Params)>,
    dek: &KeyBytes,
    limits: &OpenLimits,
) -> Result<Vec<u8>> {
    let rp_bytes = rp_id.as_bytes();
    let rp_len = u8::try_from(rp_bytes.len())
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| Error::new(ErrorCode::InvalidInput, "invalid FIDO2 rp_id length"))?;
    let cred_len = u16::try_from(credential_id.len())
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidInput,
                "invalid FIDO2 credential_id length",
            )
        })?;

    let hmac_salt = ctx.random_32()?;
    let prf_out = device.evaluate_hmac_secret(rp_id, credential_id, &hmac_salt)?;

    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(prf_out.expose());

    let pin_material: Option<(Argon2Params, [u8; 16])> = if let Some((pin_secret, params)) = pin {
        #[cfg(feature = "fips")]
        {
            let _ = (pin_secret, params, limits);
            return Err(Error::new(
                ErrorCode::KdfParametersRejected,
                "FIDO2 Argon2id PIN factor is forbidden in FIPS mode",
            ));
        }
        #[cfg(not(feature = "fips"))]
        {
            if pin_secret.is_empty() {
                return Err(Error::new(
                    ErrorCode::EmptyPassphrase,
                    "FIDO2 PIN must not be empty",
                ));
            }
            validate_argon2_params(params, limits)?;
            let _permit = limits.kdf_budget.acquire(ctx.cancel)?;
            let pin_salt = ctx.random_16()?;
            let pin_key = derive_argon2id_kek(pin_secret.expose(), &pin_salt, params)?;
            ikm.extend_from_slice(pin_key.expose());
            Some((params, pin_salt))
        }
    } else {
        None
    };

    let hkdf = Hkdf::<Sha256>::new(Some(ctx.file_id), &ikm);
    let mut slot_kek = KeyBytes::new([0u8; 32]);
    hkdf.expand(FIDO2_INFO, slot_kek.expose_mut())
        .map_err(|_| Error::new(ErrorCode::CryptoFailure, "HKDF failed for FIDO2 slot"))?;

    let wrapped = ctx.wrap_with_kek(&slot_kek, SlotKind::Fido2HmacSecret, dek)?;

    let mut out = Vec::with_capacity(128 + credential_id.len());
    out.push(rp_len);
    out.extend_from_slice(rp_bytes);
    out.extend_from_slice(&cred_len.to_be_bytes());
    out.extend_from_slice(credential_id);
    out.extend_from_slice(&hmac_salt);
    if let Some((params, pin_salt)) = pin_material {
        out.push(1);
        out.extend_from_slice(&params.m_kib.to_be_bytes());
        out.extend_from_slice(&params.t_cost.to_be_bytes());
        out.extend_from_slice(&params.p_cost.to_be_bytes());
        out.extend_from_slice(&pin_salt);
    } else {
        out.push(0);
    }
    out.extend_from_slice(&wrapped);
    Ok(out)
}

fn unwrap_fido2_slot(
    ctx: &SlotUnwrapContext<'_>,
    device: &dyn HmacSecretDevice,
    pin: Option<&SecretBytes>,
    slot_body: &[u8],
) -> Result<Option<KeyBytes>> {
    let mut cur = SlotCursor::new(slot_body);
    let rp_len = usize::from(cur.read_u8()?);
    if rp_len == 0 {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "empty FIDO2 rp_id in slot",
        ));
    }
    let rp_id = std::str::from_utf8(cur.read_exact(rp_len)?)
        .map_err(|_| Error::new(ErrorCode::InvalidHeader, "non-UTF-8 FIDO2 rp_id"))?;
    let cred_len = usize::from(cur.read_u16()?);
    if cred_len == 0 {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "empty FIDO2 credential_id in slot",
        ));
    }
    let credential_id = cur.read_exact(cred_len)?;
    let hmac_salt_slice = cur.read_exact(32)?;
    let mut hmac_salt = [0u8; 32];
    hmac_salt.copy_from_slice(hmac_salt_slice);

    let pin_flag = cur.read_u8()?;
    let pin_kdf = match pin_flag {
        0 => None,
        1 => {
            #[cfg(feature = "fips")]
            {
                return Err(Error::new(
                    ErrorCode::KdfParametersRejected,
                    "FIDO2 Argon2id PIN factor is forbidden in FIPS mode",
                ));
            }
            #[cfg(not(feature = "fips"))]
            {
                let m_kib = cur.read_u32()?;
                let t_cost = cur.read_u32()?;
                let p_cost = cur.read_u32()?;
                let pin_salt = cur.read_exact(16)?;
                let params = Argon2Params {
                    m_kib,
                    t_cost,
                    p_cost,
                };
                validate_argon2_params(params, ctx.limits)?;
                Some((params, pin_salt))
            }
        }
        _ => {
            return Err(Error::new(
                ErrorCode::InvalidHeader,
                "invalid FIDO2 pin_factor_flag in slot",
            ));
        }
    };
    let wrapped = cur.read_exact(WRAPPED_DEK_LEN)?;
    if !cur.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "trailing bytes in FIDO2 slot",
        ));
    }

    let prf_out = match device.evaluate_hmac_secret(rp_id, credential_id, &hmac_salt) {
        Ok(out) => out,
        Err(err) if err.code() == ErrorCode::NoMatchingCredential => return Ok(None),
        Err(err) => return Err(err),
    };

    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(prf_out.expose());

    #[cfg(not(feature = "fips"))]
    if let Some((params, pin_salt)) = pin_kdf {
        let Some(pin_secret) = pin else {
            return Err(Error::new(
                ErrorCode::PassphraseMissing,
                "FIDO2 slot requires a PIN",
            ));
        };
        if pin_secret.is_empty() {
            return Err(Error::new(
                ErrorCode::EmptyPassphrase,
                "FIDO2 PIN must not be empty",
            ));
        }
        let _permit = ctx.limits.kdf_budget.acquire(ctx.cancel)?;
        let pin_key = derive_argon2id_kek(pin_secret.expose(), pin_salt, params)?;
        ikm.extend_from_slice(pin_key.expose());
    }
    #[cfg(feature = "fips")]
    let _ = (pin_kdf, pin);

    let hkdf = Hkdf::<Sha256>::new(Some(ctx.file_id), &ikm);
    let mut slot_kek = KeyBytes::new([0u8; 32]);
    hkdf.expand(FIDO2_INFO, slot_kek.expose_mut())
        .map_err(|_| Error::new(ErrorCode::CryptoFailure, "HKDF failed for FIDO2 slot"))?;

    ctx.unwrap_with_kek(&slot_kek, wrapped)
}

// --- 0x000A RecoveryKeyV1 ---

fn wrap_recovery_slot(
    ctx: &SlotWrapContext<'_>,
    recovery_key: &RecoveryKey,
    dek: &KeyBytes,
) -> Result<Vec<u8>> {
    let key_id = recovery_key.key_id();
    let slot_kek = derive_recovery_kek(ctx.file_id, key_id, recovery_key)?;
    let wrapped = ctx.wrap_with_kek(&slot_kek, SlotKind::RecoveryKeyV1, dek)?;
    let mut out = Vec::with_capacity(RECOVERY_SLOT_BODY_LEN);
    out.extend_from_slice(&key_id);
    out.extend_from_slice(&wrapped);
    Ok(out)
}

fn unwrap_recovery_slot(
    ctx: &SlotUnwrapContext<'_>,
    recovery_key: &RecoveryKey,
    slot_body: &[u8],
) -> Result<Option<KeyBytes>> {
    if slot_body.len() != RECOVERY_SLOT_BODY_LEN {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "invalid recovery key slot body length",
        ));
    }
    let slot_key_id = &slot_body[..8];
    let expected_key_id = recovery_key.key_id();
    if !bool::from(slot_key_id.ct_eq(&expected_key_id)) {
        return Ok(None);
    }
    let slot_kek = derive_recovery_kek(ctx.file_id, expected_key_id, recovery_key)?;
    ctx.unwrap_with_kek(&slot_kek, &slot_body[8..])
}

fn derive_recovery_kek(
    file_id: &[u8; 16],
    key_id: [u8; 8],
    recovery_key: &RecoveryKey,
) -> Result<KeyBytes> {
    let mut salt = [0u8; 24];
    salt[..16].copy_from_slice(file_id);
    salt[16..24].copy_from_slice(&key_id);
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), recovery_key.expose_bytes());
    let mut kek = KeyBytes::new([0u8; 32]);
    hkdf.expand(RECOVERY_INFO, kek.expose_mut())
        .map_err(|_| Error::new(ErrorCode::CryptoFailure, "HKDF failed for recovery slot"))?;
    Ok(kek)
}

struct SlotCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SlotCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    const fn is_empty(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&e| e <= self.bytes.len())
            .ok_or_else(|| Error::new(ErrorCode::InvalidHeader, "truncated slot body"))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16> {
        let b = self.read_exact(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32> {
        let b = self.read_exact(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
}
