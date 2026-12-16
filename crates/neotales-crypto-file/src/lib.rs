//! Pure-Rust, `#![forbid(unsafe_code)]` streaming file cryptography for `.vcrypt` v1 and `.age`.
//!
//! # Features
//! - **Greenfield `.vcrypt` v1** (`format_version = 1`): 256-bit DEK, explicit `confirm_mac` key
//!   commitment, `SHA-256(header)` binding into payload keys and chunk AADs, `256 KiB` chunked
//!   AEAD STREAM (`AES-256-GCM` / `ChaCha20-Poly1305` with runtime SIMD dispatch), bounded
//!   `rayon` parallelism at `>= 1 MiB`, and pluggable heterogeneous key slots (`mlkem768x25519`,
//!   Argon2id, scrypt, PBKDF2-SHA-256, FIDO2 `hmac-secret`, `VCR1` recovery keys, X25519, SSH,
//!   and TagV2/plugin stanzas).
//! - **Standard `.age` interop** (`neotales-age 0.1.0`): binary and ASCII-armored `.age` streaming,
//!   post-quantum `age1pq1...` default, classical/SSH/scrypt/TagV2/plugin support, and direct
//!   streaming `.vcrypt` v1 -> `.age` export without plaintext disk staging.
//! - **Post-quantum policy & FFI readiness**: zero terminal I/O, zero library logging, zero
//!   process-global mutable state, cooperative [`CancelFlag`], synchronous [`ProgressEvent`]s, and
//!   stable numeric/string [`ErrorCode`]s.

#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

mod age_compat;
mod cipher;
mod error;
mod keys;
mod pqc;
mod slots;
mod types;
mod vcrypt;

use std::io::{self, Read, Write};

use age_compat::{
    AgeOpenInputs, AgeSealInputs, PrefixedReader, export_vcrypt_to_age_stream, inspect_age_stream,
    open_age_stream, seal_age_stream,
};
use vcrypt::{
    OpenInputs, SealInputs, inspect_vcrypt_stream, open_vcrypt_stream, seal_vcrypt_stream,
};

pub use cipher::{CipherId, CipherPreference, resolve_seal_cipher};
pub use error::{Error, ErrorCode, Result};
pub use keys::{
    GeneratedKey, Identity, KeyGenKind, MAX_SSH_BCRYPT_ROUNDS, PassphraseCallback, Recipient,
    RecipientKind, extract_unverified_ssh_public_key, generate_key,
};
pub use pqc::{ClassicalWarning, PqcAdvisory, PqcAssessment, PqcEnforcement, PqcPolicy};
pub use slots::{
    Argon2Params, Fido2CredentialDescriptor, HmacSecretDevice, PassphraseKdf, Pbkdf2Params,
    ScryptParams, SealTarget, SlotCredential, SlotKind, SlotTarget, SlotUnwrapContext,
    SlotWrapContext, UnlockCredential,
};
pub use types::{
    CancelFlag, Fingerprint, KdfBudget, KdfPermit, KeyBytes, MAX_CREATED_UNIX_SECS, OpenLimits,
    ProgressEvent, PublicMetadata, RecoveryKey, SecretBytes, VerifiedPublicMetadata,
};
pub use vcrypt::{DEFAULT_CHUNK_SIZE_BYTES, VCRYPT_FORMAT_VERSION, VCRYPT_MAGIC};

/// Maximum prefix bytes inspected when auto-detecting `.vcrypt` v1 vs binary/armored `.age`.
const DETECT_PROBE_BYTES: usize = 1280;
const AGE_ARMOR_BEGIN: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";
const AGE_BINARY_PREFIX: &[u8] = b"age-encryption.org/v1\n";

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Container wire format produced by [`seal_stream`] or detected by [`open_stream`] /
/// [`inspect_stream`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum ContainerFormat {
    /// Native greenfield `.vcrypt` v1 chunked 256-bit DEK format (default).
    #[default]
    VcryptV1,
    /// Standard `c2sp.org/age` v1 format (binary or ASCII-armored).
    Age,
}

/// Options controlling [`seal_stream`].
pub struct EncryptOptions<'a> {
    /// Output container format (default: [`ContainerFormat::VcryptV1`]).
    pub format: ContainerFormat,
    /// Emit strict ASCII armor (valid only when `format == ContainerFormat::Age`).
    pub armor: bool,
    /// Payload/slot AEAD cipher preference (valid for [`ContainerFormat::VcryptV1`]).
    pub cipher: CipherPreference,
    /// Plaintext chunk size in bytes for `.vcrypt` v1 (`65_536..=4_194_304` power-of-two,
    /// default: `262_144` = 256 KiB).
    pub chunk_size_bytes: u32,
    /// Optional unencrypted public metadata for `.vcrypt` v1 (`HAS_PUBLIC_METADATA`).
    pub public_metadata: Option<PublicMetadata<'a>>,
    /// Post-quantum enforcement and warning policy.
    pub pqc: PqcPolicy,
    /// Optional resource and KDF limits (uses [`OpenLimits::default`] when `None`).
    pub limits: Option<&'a OpenLimits>,
    /// Optional known plaintext byte length for progress reporting and parallel thresholding.
    pub known_total_bytes: Option<u64>,
    /// Optional cooperative cancellation flag checked between chunks/slots.
    pub cancel: Option<&'a CancelFlag>,
    /// Optional synchronous progress observer.
    pub progress: Option<&'a mut dyn FnMut(ProgressEvent)>,
}

impl Default for EncryptOptions<'_> {
    fn default() -> Self {
        Self {
            format: ContainerFormat::VcryptV1,
            armor: false,
            cipher: CipherPreference::Auto,
            chunk_size_bytes: DEFAULT_CHUNK_SIZE_BYTES,
            public_metadata: None,
            pqc: PqcPolicy::default(),
            limits: None,
            known_total_bytes: None,
            cancel: None,
            progress: None,
        }
    }
}

impl std::fmt::Debug for EncryptOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptOptions")
            .field("format", &self.format)
            .field("armor", &self.armor)
            .field("cipher", &self.cipher)
            .field("chunk_size_bytes", &self.chunk_size_bytes)
            .field("public_metadata", &self.public_metadata)
            .field("pqc", &self.pqc)
            .field("has_limits", &self.limits.is_some())
            .field("known_total_bytes", &self.known_total_bytes)
            .field("has_cancel", &self.cancel.is_some())
            .field("has_progress", &self.progress.is_some())
            .finish()
    }
}

/// Options controlling [`open_stream`].
#[derive(Default)]
pub struct DecryptOptions<'a> {
    /// Resource and KDF bounds enforced prior to allocation/KDF execution.
    pub limits: OpenLimits,
    /// Post-quantum enforcement and advisory policy.
    pub pqc: PqcPolicy,
    /// Optional known total ciphertext byte length for progress reporting and parallel thresholding.
    pub known_ciphertext_bytes: Option<u64>,
    /// Optional cooperative cancellation flag.
    pub cancel: Option<&'a CancelFlag>,
    /// Optional synchronous progress observer.
    pub progress: Option<&'a mut dyn FnMut(ProgressEvent)>,
}

impl std::fmt::Debug for DecryptOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptOptions")
            .field("limits", &self.limits)
            .field("pqc", &self.pqc)
            .field("known_ciphertext_bytes", &self.known_ciphertext_bytes)
            .field("has_cancel", &self.cancel.is_some())
            .field("has_progress", &self.progress.is_some())
            .finish()
    }
}

/// Options controlling [`export_to_age_stream`].
#[derive(Default)]
pub struct ExportToAgeOptions<'a> {
    /// Options used to open the `.vcrypt` v1 source stream.
    pub decrypt: DecryptOptions<'a>,
    /// Whether the exported `.age` stream should be ASCII-armored.
    pub armor: bool,
    /// Post-quantum enforcement policy applied to the export recipients.
    pub pqc: PqcPolicy,
}

impl std::fmt::Debug for ExportToAgeOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportToAgeOptions")
            .field("decrypt", &self.decrypt)
            .field("armor", &self.armor)
            .field("pqc", &self.pqc)
            .finish()
    }
}

/// Outcome returned by [`seal_stream`] and [`export_to_age_stream`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SealReport {
    /// Container format written.
    pub format: ContainerFormat,
    /// AEAD cipher used for `.vcrypt` v1 (`None` for `.age`).
    pub cipher: Option<CipherId>,
    /// Chunk size in bytes for `.vcrypt` v1 (`None` for `.age`).
    pub chunk_size_bytes: Option<u32>,
    /// Classical-recipient warning when `PqcEnforcement::WarnClassical` allowed non-PQ targets.
    pub classical_warning: Option<ClassicalWarning>,
}

/// Outcome returned by [`open_stream`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct OpenReport {
    /// Auto-detected container format opened.
    pub format: ContainerFormat,
    /// Header-declared AEAD cipher for `.vcrypt` v1 (`None` for `.age`).
    pub cipher: Option<CipherId>,
    /// Chunk plaintext size in bytes (`65_536` for `.age`).
    pub chunk_size_bytes: Option<u32>,
    /// Authenticated public metadata from `.vcrypt` v1 (if present).
    pub public_metadata: Option<VerifiedPublicMetadata>,
    /// Post-quantum assessment and optional advisory note.
    pub pqc: PqcAdvisory,
}

/// Non-secret summary of a single key slot or `.age` stanza returned by [`inspect_stream`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SlotSummary {
    /// Slot kind or mapped stanza kind.
    pub slot_kind: SlotKind,
    /// Non-normative advisory PQ flag from `.vcrypt` v1 slot flags or `.age` stanza classification.
    pub advisory_pq_safe: bool,
    /// Serialized slot body byte length (`0` for `.age` stanzas).
    pub body_len: usize,
    /// Embedded age stanza type when applicable (`0x0002..=0x0004`, `0x0009`, or `.age`).
    pub stanza_type: Option<String>,
    /// 8-byte public key ID for `RecoveryKeyV1` slots (`0x000A`).
    pub key_id: Option<[u8; 8]>,
    /// Optional informational note (e.g., TagV2/plugin 128-bit stanza key caveat).
    pub note: Option<&'static str>,
}

/// Container header inspection result returned by [`inspect_stream`].
///
/// **Security note:** Header fields and slot summaries returned by `inspect_stream` are
/// unauthenticated until a credential unlocks the container in [`open_stream`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct HeaderInspection {
    /// Detected container format.
    pub format: ContainerFormat,
    /// `true` if the `.age` input used ASCII armor.
    pub armored: bool,
    /// Declared `.vcrypt` v1 cipher (`None` for `.age`).
    pub cipher: Option<CipherId>,
    /// Declared chunk plaintext size in bytes (`65_536` for `.age`).
    pub chunk_size_bytes: Option<u32>,
    /// Per-file 16-byte ID for `.vcrypt` v1 (`None` for `.age`).
    pub file_id: Option<[u8; 16]>,
    /// Unauthenticated public metadata from `.vcrypt` v1 (if present).
    pub public_metadata: Option<VerifiedPublicMetadata>,
    /// Slot or stanza summaries in header order.
    pub slots: Vec<SlotSummary>,
    /// Syntactic post-quantum assessment of the header slots/stanzas.
    pub pqc_assessment: PqcAssessment,
}

/// Encrypts `input` to `output` using either `.vcrypt` v1 (default) or `.age`.
///
/// # Errors
///
/// Returns [`ErrorCode::NoRecipients`] if `targets` is empty,
/// [`ErrorCode::PqcPolicyRejected`] if [`PqcPolicy`] rejects a classical target,
/// [`ErrorCode::InvalidInput`] for incompatible options (such as `armor = true` on `.vcrypt`),
/// or cryptographic/I/O errors.
pub fn seal_stream<R: Read, W: Write>(
    input: R,
    output: W,
    targets: &[SealTarget<'_>],
    opts: EncryptOptions<'_>,
) -> Result<SealReport> {
    match opts.format {
        ContainerFormat::VcryptV1 => {
            if opts.armor {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "ASCII armor is only supported for ContainerFormat::Age",
                ));
            }
            seal_vcrypt_stream(
                input,
                output,
                targets,
                SealInputs {
                    cipher: opts.cipher,
                    chunk_size_bytes: opts.chunk_size_bytes,
                    public_metadata: opts.public_metadata,
                    pqc: opts.pqc,
                    limits: opts.limits,
                    known_total_bytes: opts.known_total_bytes,
                    cancel: opts.cancel,
                    progress: opts.progress,
                },
            )
        }
        ContainerFormat::Age => {
            if opts.public_metadata.is_some() {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "public_metadata is only supported for ContainerFormat::VcryptV1",
                ));
            }
            seal_age_stream(
                input,
                output,
                targets,
                AgeSealInputs {
                    armor: opts.armor,
                    pqc: opts.pqc,
                    known_total_bytes: opts.known_total_bytes,
                    cancel: opts.cancel,
                    progress: opts.progress,
                },
            )
        }
    }
}

/// Auto-detects `.vcrypt` v1, binary `.age`, or armored `.age` and decrypts `input` to `output`.
///
/// # Streaming Semantics
///
/// To maintain bounded memory on arbitrarily large streams, `open_stream` writes
/// AEAD-authenticated plaintext chunks incrementally to `output` as batches complete.
/// Every emitted chunk is already authenticated against the container header and chunk index,
/// and any mid-batch framing/truncation error fails before emitting that batch; however, if a
/// stream spanning multiple batches is truncated or corrupted at a later batch, prefix
/// chunks from earlier authenticated batches will already have been written to `output`.
/// File-based callers requiring all-or-nothing durability should stage output into a
/// private temporary file and discard it on error (as `vaelcrypt::decrypt_file` does).
///
/// # Errors
///
/// Returns [`ErrorCode::UnsupportedFormat`] for unknown formats, [`ErrorCode::PqcPolicyRejected`]
/// under [`PqcEnforcement::StrictAll`] on non-post-quantum inputs, [`ErrorCode::KeyCommitmentMismatch`]
/// on tampered `.vcrypt` headers, [`ErrorCode::AuthenticationFailed`] on tampered payloads,
/// [`ErrorCode::NoMatchingCredential`] if no credential unlocks any slot, or I/O/limit errors.
pub fn open_stream<R: Read, W: Write>(
    input: R,
    output: W,
    credentials: &[UnlockCredential<'_>],
    opts: DecryptOptions<'_>,
) -> Result<OpenReport> {
    opts.limits.validate()?;
    let (detected, replayed) = detect_container(input)?;
    match detected {
        DetectedContainer::VcryptV1 => open_vcrypt_stream(
            replayed,
            output,
            credentials,
            OpenInputs {
                limits: &opts.limits,
                pqc: opts.pqc,
                known_ciphertext_bytes: opts.known_ciphertext_bytes,
                cancel: opts.cancel,
                progress: opts.progress,
            },
        ),
        DetectedContainer::Age { armored } => open_age_stream(
            replayed,
            output,
            credentials,
            AgeOpenInputs {
                armored,
                limits: &opts.limits,
                pqc: opts.pqc,
                known_ciphertext_bytes: opts.known_ciphertext_bytes,
                cancel: opts.cancel,
                progress: opts.progress,
            },
        ),
    }
}

/// Auto-detects and inspects a `.vcrypt` v1 or `.age` container header without decrypting the
/// payload.
///
/// # Errors
///
/// Returns [`ErrorCode::UnsupportedFormat`], [`ErrorCode::HeaderTooLarge`],
/// [`ErrorCode::InvalidHeader`], [`ErrorCode::LimitExceeded`], or [`ErrorCode::Truncated`].
pub fn inspect_stream<R: Read>(input: R, limits: &OpenLimits) -> Result<HeaderInspection> {
    limits.validate()?;
    let (detected, replayed) = detect_container(input)?;
    match detected {
        DetectedContainer::VcryptV1 => inspect_vcrypt_stream(replayed, limits),
        DetectedContainer::Age { armored } => inspect_age_stream(replayed, armored, limits),
    }
}

/// Streams a `.vcrypt` v1 container directly into a standard `.age` container without plaintext
/// disk staging.
///
/// # Errors
///
/// Returns [`ErrorCode::UnsupportedFormat`] if `input` is not `.vcrypt` v1,
/// or any unlock/seal/PQC/I/O error.
pub fn export_to_age_stream<R: Read, W: Write>(
    input: R,
    output: W,
    unlock_credentials: &[UnlockCredential<'_>],
    export_targets: &[SealTarget<'_>],
    opts: ExportToAgeOptions<'_>,
) -> Result<SealReport> {
    opts.decrypt.limits.validate()?;
    let (detected, replayed) = detect_container(input)?;
    if !matches!(detected, DetectedContainer::VcryptV1) {
        return Err(Error::new(
            ErrorCode::UnsupportedFormat,
            "export_to_age_stream requires a .vcrypt v1 input stream",
        ));
    }
    export_vcrypt_to_age_stream(replayed, output, unlock_credentials, export_targets, opts)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DetectedContainer {
    VcryptV1,
    Age { armored: bool },
}

fn detect_container<R: Read>(mut input: R) -> Result<(DetectedContainer, PrefixedReader<R>)> {
    let mut probe = Vec::with_capacity(DETECT_PROBE_BYTES);
    let mut tmp = [0u8; 256];
    while probe.len() < DETECT_PROBE_BYTES {
        let want = (DETECT_PROBE_BYTES - probe.len()).min(tmp.len());
        match input.read(&mut tmp[..want]) {
            Ok(0) => break,
            Ok(n) => {
                probe.extend_from_slice(&tmp[..n]);
                if probe.starts_with(VCRYPT_MAGIC) || probe.starts_with(AGE_BINARY_PREFIX) {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }

    if probe.is_empty() {
        return Err(Error::new(ErrorCode::Truncated, "empty input stream"));
    }

    let detected = if probe.starts_with(VCRYPT_MAGIC) {
        DetectedContainer::VcryptV1
    } else if probe.starts_with(AGE_BINARY_PREFIX) {
        DetectedContainer::Age { armored: false }
    } else if starts_with_age_armor_begin(&probe) {
        DetectedContainer::Age { armored: true }
    } else {
        return Err(Error::new(
            ErrorCode::UnsupportedFormat,
            "unrecognized container header (expected .vcrypt v1 or .age)",
        ));
    };

    Ok((detected, PrefixedReader::new(probe, input)))
}

fn starts_with_age_armor_begin(bytes: &[u8]) -> bool {
    let mut pos = 0usize;
    let mut whitespace = 0usize;
    while pos < bytes.len() && whitespace <= 1024 {
        let line_end = bytes[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(bytes.len(), |rel| pos + rel);
        let mut trimmed_end = line_end;
        if trimmed_end > pos && bytes[trimmed_end - 1] == b'\r' {
            trimmed_end -= 1;
        }
        let line = &bytes[pos..trimmed_end];
        if line == AGE_ARMOR_BEGIN {
            return true;
        }
        if !line
            .iter()
            .all(|&b| b == b' ' || (b'\t'..=b'\r').contains(&b))
        {
            return false;
        }
        whitespace = whitespace.saturating_add(line.len()).saturating_add(1);
        if line_end == bytes.len() {
            break;
        }
        pos = line_end + 1;
    }
    false
}
