//! Greenfield `.vcrypt` v1 chunked 256-bit DEK wire format, key schedule, and bounded `rayon` AEAD stream.

use std::io::{self, Read, Write};

use hkdf::HkdfExtract;
use hmac::{Hmac, KeyInit, Mac};
#[cfg(feature = "parallel")]
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    ContainerFormat, HeaderInspection, OpenReport, SealReport, SlotSummary,
    cipher::{AEAD_TAG_LEN, AeadCipher, CipherId, CipherPreference, resolve_seal_cipher},
    error::{Error, ErrorCode, Result},
    pqc::{PqcAssessment, evaluate_open_policy, evaluate_seal_policy},
    slots::{
        SealTarget, SlotKind, SlotUnwrapContext, SlotWrapContext, UnlockCredential,
        decode_age_stanza_slot,
    },
    types::{
        CancelFlag, KeyBytes, MAX_CREATED_UNIX_SECS, OpenLimits, ProgressEvent, PublicMetadata,
        VerifiedPublicMetadata, validate_mime_type,
    },
};

/// Canonical `.vcrypt` v1 10-byte magic prefix.
pub const VCRYPT_MAGIC: &[u8; 10] = b"vaelcrypt:";
/// Current `.vcrypt` container format version (`1`).
pub const VCRYPT_FORMAT_VERSION: u8 = 1;
/// Header flag bit 0: `HAS_PUBLIC_METADATA`.
pub const FLAG_HAS_PUBLIC_METADATA: u16 = 0x0001;
/// Minimum allowed `chunk_size_exp` (`2^16 = 64 KiB`).
pub const MIN_CHUNK_SIZE_EXP: u8 = 16;
/// Maximum allowed `chunk_size_exp` (`2^22 = 4 MiB`).
pub const MAX_CHUNK_SIZE_EXP: u8 = 22;
/// Default `chunk_size_exp` (`2^18 = 256 KiB`).
pub const DEFAULT_CHUNK_SIZE_EXP: u8 = 18;
/// Default chunk plaintext size in bytes (`256 KiB`).
pub const DEFAULT_CHUNK_SIZE_BYTES: u32 = 1 << DEFAULT_CHUNK_SIZE_EXP;
/// Hard protocol cap on header slot count.
pub const HARD_MAX_SLOTS: usize = 1024;
/// Payload threshold above which bounded `rayon` parallel chunking engages (`1 MiB`).
pub const PARALLEL_THRESHOLD_BYTES: u64 = 1_048_576;
/// Minimum chunk count in a batch before waking `rayon` workers.
#[cfg(feature = "parallel")]
const PARALLEL_MIN_CHUNKS: usize = 4;

const CONFIRM_KEY_INFO: &[u8] = b"vcrypt:v1:confirm-key";
const PAYLOAD_KEY_PREFIX: &[u8] = b"vcrypt:v1:payload-key\0";

#[derive(Clone, Debug)]
pub(crate) struct ParsedSlot {
    pub(crate) kind: SlotKind,
    pub(crate) flags: u16,
    pub(crate) body: Vec<u8>,
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedHeader {
    pub(crate) cipher: CipherId,
    pub(crate) chunk_size_exp: u8,
    pub(crate) chunk_size: usize,
    pub(crate) file_id: [u8; 16],
    pub(crate) public_metadata: Option<VerifiedPublicMetadata>,
    pub(crate) slots: Vec<ParsedSlot>,
    pub(crate) header_hash: [u8; 32],
    pub(crate) confirm_mac: [u8; 32],
}

pub(crate) struct SealInputs<'a> {
    pub(crate) cipher: CipherPreference,
    pub(crate) chunk_size_bytes: u32,
    pub(crate) public_metadata: Option<PublicMetadata<'a>>,
    pub(crate) pqc: crate::pqc::PqcPolicy,
    pub(crate) limits: Option<&'a OpenLimits>,
    pub(crate) known_total_bytes: Option<u64>,
    pub(crate) cancel: Option<&'a CancelFlag>,
    pub(crate) progress: Option<&'a mut dyn FnMut(ProgressEvent)>,
}

pub(crate) struct OpenInputs<'a, 'b> {
    pub(crate) limits: &'b OpenLimits,
    pub(crate) pqc: crate::pqc::PqcPolicy,
    pub(crate) known_ciphertext_bytes: Option<u64>,
    pub(crate) cancel: Option<&'a CancelFlag>,
    pub(crate) progress: Option<&'a mut dyn FnMut(ProgressEvent)>,
}

/// Optional deterministic sealing material used exclusively in tests/vector verification.
#[cfg(test)]
pub(crate) struct DeterministicSealSeed<'a> {
    pub(crate) dek: KeyBytes,
    pub(crate) file_id: [u8; 16],
    pub(crate) slot_salt: &'a [u8],
}

pub(crate) fn chunk_size_to_exp(chunk_size_bytes: u32) -> Result<u8> {
    if !chunk_size_bytes.is_power_of_two() {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "chunk_size_bytes must be a power of two",
        ));
    }
    let exp = u8::try_from(chunk_size_bytes.trailing_zeros()).unwrap_or(0);
    if !(MIN_CHUNK_SIZE_EXP..=MAX_CHUNK_SIZE_EXP).contains(&exp) {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "chunk_size_bytes must be between 64 KiB and 4 MiB",
        ));
    }
    Ok(exp)
}

pub(crate) fn derive_subkeys(
    dek: &KeyBytes,
    file_id: &[u8; 16],
    header_hash: &[u8; 32],
) -> Result<(KeyBytes, KeyBytes)> {
    let mut extract = HkdfExtract::<Sha256>::new(Some(file_id));
    extract.input_ikm(dek.expose());
    let (_, hkdf) = extract.finalize();

    let mut confirm_key = KeyBytes::new([0u8; 32]);
    hkdf.expand(CONFIRM_KEY_INFO, confirm_key.expose_mut())
        .map_err(|_| Error::new(ErrorCode::CryptoFailure, "HKDF confirm-key failed"))?;

    let mut payload_info = [0u8; PAYLOAD_KEY_PREFIX.len() + 32];
    payload_info[..PAYLOAD_KEY_PREFIX.len()].copy_from_slice(PAYLOAD_KEY_PREFIX);
    payload_info[PAYLOAD_KEY_PREFIX.len()..].copy_from_slice(header_hash);

    let mut payload_key = KeyBytes::new([0u8; 32]);
    hkdf.expand(&payload_info, payload_key.expose_mut())
        .map_err(|_| Error::new(ErrorCode::CryptoFailure, "HKDF payload-key failed"))?;

    Ok((confirm_key, payload_key))
}

pub(crate) fn compute_confirm_mac(
    confirm_key: &KeyBytes,
    header_hash: &[u8; 32],
) -> Result<[u8; 32]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(confirm_key.expose())
        .map_err(|_| Error::new(ErrorCode::CryptoFailure, "HMAC init failed"))?;
    mac.update(header_hash);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes.as_slice());
    Ok(out)
}

#[must_use]
pub(crate) fn build_chunk_nonce(chunk_index: u64, is_final: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&chunk_index.to_be_bytes());
    nonce[8] = u8::from(is_final);
    nonce
}

#[must_use]
pub(crate) fn build_chunk_aad(
    header_hash: &[u8; 32],
    chunk_index: u64,
    is_final: bool,
) -> [u8; 41] {
    let mut aad = [0u8; 41];
    aad[..32].copy_from_slice(header_hash);
    aad[32..40].copy_from_slice(&chunk_index.to_be_bytes());
    aad[40] = u8::from(is_final);
    aad
}

pub(crate) fn seal_vcrypt_stream<R: Read, W: Write>(
    input: R,
    output: W,
    targets: &[SealTarget<'_>],
    opts: SealInputs<'_>,
) -> Result<SealReport> {
    seal_vcrypt_stream_inner(
        input,
        output,
        targets,
        opts,
        #[cfg(test)]
        None,
    )
}

pub(crate) fn seal_vcrypt_stream_inner<R: Read, W: Write>(
    mut input: R,
    mut output: W,
    targets: &[SealTarget<'_>],
    mut opts: SealInputs<'_>,
    #[cfg(test)] deterministic: Option<DeterministicSealSeed<'_>>,
) -> Result<SealReport> {
    emit_progress(&mut opts.progress, ProgressEvent::Preparing);
    check_cancel(opts.cancel)?;

    if targets.is_empty() {
        return Err(Error::new(
            ErrorCode::NoRecipients,
            "at least one encryption target is required",
        ));
    }
    if targets.len() > HARD_MAX_SLOTS {
        return Err(Error::new(
            ErrorCode::LimitExceeded,
            "target count exceeds maximum of 1024 slots",
        ));
    }

    let warning = evaluate_seal_policy(
        opts.pqc,
        targets.iter().filter_map(SealTarget::classical_kind_label),
    )?;

    let cipher_id = resolve_seal_cipher(opts.cipher)?;
    let chunk_size_exp = chunk_size_to_exp(opts.chunk_size_bytes)?;
    let chunk_size = 1usize << chunk_size_exp;

    if let Some(meta) = opts.public_metadata {
        meta.validate()?;
    }

    #[cfg(test)]
    let (dek, file_id, fixed_salt_override) = match deterministic {
        Some(seed) => (seed.dek, seed.file_id, Some(seed.slot_salt)),
        None => (KeyBytes::generate()?, random_file_id()?, None),
    };
    #[cfg(not(test))]
    let (dek, file_id) = (KeyBytes::generate()?, random_file_id()?);

    if targets.iter().any(SealTarget::is_kdf_target) {
        emit_progress(&mut opts.progress, ProgressEvent::DerivingKey);
    }

    let default_limits;
    let limits = if let Some(l) = opts.limits {
        l.validate()?;
        l
    } else {
        default_limits = OpenLimits::default();
        &default_limits
    };
    let wrap_ctx = SlotWrapContext {
        file_id: &file_id,
        cipher: cipher_id,
        cancel: opts.cancel,
        #[cfg(test)]
        fixed_salt_override,
    };

    let encoded_slots = wrap_slots_for_seal(targets, &wrap_ctx, &dek, limits)?;

    let header_prefix = serialize_header_prefix(
        cipher_id,
        chunk_size_exp,
        &file_id,
        opts.public_metadata,
        &encoded_slots,
    )?;

    if header_prefix.len() + 32 > limits.max_header_bytes {
        return Err(Error::new(
            ErrorCode::HeaderTooLarge,
            "serialized .vcrypt header exceeds max_header_bytes",
        ));
    }

    let header_hash: [u8; 32] = Sha256::digest(&header_prefix).into();
    let (confirm_key, payload_key) = derive_subkeys(&dek, &file_id, &header_hash)?;
    let confirm_mac = compute_confirm_mac(&confirm_key, &header_hash)?;

    drop(dek);
    drop(confirm_key);

    output.write_all(&header_prefix)?;
    output.write_all(&confirm_mac)?;

    if let Some(total) = opts.known_total_bytes {
        emit_progress(&mut opts.progress, ProgressEvent::TotalBytes(total));
    }

    let aead = AeadCipher::new(cipher_id, &payload_key)?;
    drop(payload_key);

    seal_chunks(
        &mut input,
        &mut output,
        &aead,
        &header_hash,
        chunk_size,
        opts.known_total_bytes,
        limits,
        opts.cancel,
        &mut opts.progress,
    )?;

    emit_progress(&mut opts.progress, ProgressEvent::Finalizing);
    output.flush()?;

    Ok(SealReport {
        format: ContainerFormat::VcryptV1,
        cipher: Some(cipher_id),
        chunk_size_bytes: Some(opts.chunk_size_bytes),
        classical_warning: warning,
    })
}

fn wrap_slots_for_seal(
    targets: &[SealTarget<'_>],
    wrap_ctx: &SlotWrapContext<'_>,
    dek: &KeyBytes,
    limits: &OpenLimits,
) -> Result<Vec<(SlotKind, u16, Vec<u8>)>> {
    let mut encoded_slots = Vec::with_capacity(targets.len());
    for target in targets {
        check_cancel(wrap_ctx.cancel)?;
        let (kind, slot_flags, body) = target.wrap_vcrypt_slot(wrap_ctx, dek, limits)?;
        if body.len() > limits.max_slot_body_bytes {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "wrapped slot body exceeds max_slot_body_bytes",
            ));
        }
        encoded_slots.push((kind, slot_flags, body));
    }
    Ok(encoded_slots)
}

fn serialize_header_prefix(
    cipher_id: CipherId,
    chunk_size_exp: u8,
    file_id: &[u8; 16],
    public_metadata: Option<PublicMetadata<'_>>,
    slots: &[(SlotKind, u16, Vec<u8>)],
) -> Result<Vec<u8>> {
    let flags = if public_metadata.is_some() {
        FLAG_HAS_PUBLIC_METADATA
    } else {
        0
    };
    let created_unix_secs = public_metadata
        .and_then(|m| m.created_unix_secs)
        .unwrap_or(0);
    let mime_bytes = public_metadata
        .and_then(|m| m.mime_type)
        .map_or(&[][..], str::as_bytes);
    let mime_len = u8::try_from(mime_bytes.len())
        .map_err(|_| Error::new(ErrorCode::InvalidInput, "MIME type exceeds 255 bytes"))?;
    let slot_count = u16::try_from(slots.len())
        .map_err(|_| Error::new(ErrorCode::LimitExceeded, "slot_count overflows u16"))?;

    let approx_len =
        42 + usize::from(mime_len) + slots.iter().map(|(_, _, b)| 8 + b.len()).sum::<usize>();
    let mut buf = Vec::with_capacity(approx_len);
    buf.extend_from_slice(VCRYPT_MAGIC);
    buf.push(VCRYPT_FORMAT_VERSION);
    buf.extend_from_slice(&flags.to_be_bytes());
    buf.push(cipher_id.as_u8());
    buf.push(chunk_size_exp);
    buf.extend_from_slice(file_id);
    buf.extend_from_slice(&created_unix_secs.to_be_bytes());
    buf.push(mime_len);
    buf.extend_from_slice(mime_bytes);
    buf.extend_from_slice(&slot_count.to_be_bytes());
    for (kind, slot_flags, body) in slots {
        let body_len = u32::try_from(body.len())
            .map_err(|_| Error::new(ErrorCode::LimitExceeded, "slot body exceeds u32"))?;
        buf.extend_from_slice(&kind.to_u16().to_be_bytes());
        buf.extend_from_slice(&slot_flags.to_be_bytes());
        buf.extend_from_slice(&body_len.to_be_bytes());
        buf.extend_from_slice(body);
    }
    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
fn seal_chunks<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    aead: &AeadCipher,
    header_hash: &[u8; 32],
    chunk_size: usize,
    known_total_bytes: Option<u64>,
    limits: &OpenLimits,
    cancel: Option<&CancelFlag>,
    progress: &mut Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<()> {
    let threads = limits.effective_threads();
    let allow_parallel = cfg!(feature = "parallel")
        && known_total_bytes.is_none_or(|n| n >= PARALLEL_THRESHOLD_BYTES)
        && threads > 1;
    let max_batch_chunks = if allow_parallel {
        let per_chunk = chunk_size + AEAD_TAG_LEN;
        (limits.max_in_flight_bytes / per_chunk).clamp(1, threads.saturating_mul(4))
    } else {
        1
    };
    #[cfg(feature = "parallel")]
    let min_parallel_chunks = if chunk_size >= 1_048_576 {
        2
    } else {
        PARALLEL_MIN_CHUNKS
    };

    let mut pending_byte: Option<u8> = None;
    let mut chunk_index: u64 = 0;
    let mut total_written: u64 = 0;

    let mut free_pool: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(max_batch_chunks);
    let mut batch: Vec<(u64, bool, Zeroizing<Vec<u8>>)> = Vec::with_capacity(max_batch_chunks);

    loop {
        check_cancel(cancel)?;
        let mut reached_eof = false;

        while batch.len() < max_batch_chunks {
            let mut buf = free_pool
                .pop()
                .unwrap_or_else(|| Zeroizing::new(vec![0u8; chunk_size + AEAD_TAG_LEN]));
            if buf.len() <= chunk_size {
                buf.resize(chunk_size + 1, 0);
            }
            let mut offset = 0usize;
            if let Some(b) = pending_byte.take() {
                buf[0] = b;
                offset = 1;
            }
            let read = read_up_to(input, &mut buf[offset..=chunk_size])?;
            let total_read = offset + read;

            let is_final = if total_read > chunk_size {
                pending_byte = Some(buf[chunk_size]);
                buf.truncate(chunk_size);
                false
            } else {
                buf.truncate(total_read);
                true
            };

            let idx = chunk_index;
            chunk_index = chunk_index
                .checked_add(1)
                .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "chunk index overflow"))?;
            batch.push((idx, is_final, buf));

            if is_final {
                reached_eof = true;
                break;
            }
        }

        let seal_one = |(idx, is_final, buf): &mut (u64, bool, Zeroizing<Vec<u8>>)| -> Result<()> {
            let nonce = build_chunk_nonce(*idx, *is_final);
            let chunk_aad = build_chunk_aad(header_hash, *idx, *is_final);
            aead.seal_in_place(&nonce, &chunk_aad, buf)
        };

        #[cfg(feature = "parallel")]
        if allow_parallel && batch.len() >= min_parallel_chunks {
            batch.par_iter_mut().try_for_each(seal_one)?;
        } else {
            batch.iter_mut().try_for_each(seal_one)?;
        }
        #[cfg(not(feature = "parallel"))]
        {
            batch.iter_mut().try_for_each(seal_one)?;
        }

        for (_, _, buf) in batch.drain(..) {
            let pt_len = u64::try_from(buf.len().saturating_sub(AEAD_TAG_LEN)).unwrap_or(0);
            output.write_all(&buf)?;
            if pt_len > 0 {
                total_written = total_written.saturating_add(pt_len);
                emit_progress(progress, ProgressEvent::Bytes(total_written));
            }
            free_pool.push(buf);
        }

        if reached_eof {
            break;
        }
    }

    Ok(())
}

pub(crate) fn parse_vcrypt_header<R: Read>(
    input: &mut R,
    limits: &OpenLimits,
) -> Result<ParsedHeader> {
    limits.validate()?;
    let mut header_prefix = Vec::with_capacity(2048);

    let mut fixed = [0u8; 40];
    read_exact_checked(
        input,
        &mut fixed,
        ErrorCode::Truncated,
        "truncated .vcrypt header",
    )?;
    header_prefix.extend_from_slice(&fixed);

    if &fixed[..10] != VCRYPT_MAGIC {
        return Err(Error::new(
            ErrorCode::UnsupportedFormat,
            "not a .vcrypt container",
        ));
    }
    if fixed[10] != VCRYPT_FORMAT_VERSION {
        return Err(Error::new(
            ErrorCode::UnsupportedFormat,
            "unsupported .vcrypt format version",
        ));
    }
    let flags = u16::from_be_bytes([fixed[11], fixed[12]]);
    if (flags & !FLAG_HAS_PUBLIC_METADATA) != 0 {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "unsupported reserved header flags in .vcrypt v1",
        ));
    }
    let has_metadata = (flags & FLAG_HAS_PUBLIC_METADATA) != 0;

    let cipher = CipherId::from_u8(fixed[13])?;
    let chunk_size_exp = fixed[14];
    if !(MIN_CHUNK_SIZE_EXP..=MAX_CHUNK_SIZE_EXP).contains(&chunk_size_exp) {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "invalid .vcrypt chunk_size_exp",
        ));
    }
    let chunk_size = 1usize << chunk_size_exp;

    let mut file_id = [0u8; 16];
    file_id.copy_from_slice(&fixed[15..31]);

    let created_unix_secs = u64::from_be_bytes([
        fixed[31], fixed[32], fixed[33], fixed[34], fixed[35], fixed[36], fixed[37], fixed[38],
    ]);
    let mime_len = usize::from(fixed[39]);
    let public_metadata = read_public_metadata(
        input,
        &mut header_prefix,
        has_metadata,
        created_unix_secs,
        mime_len,
        limits,
    )?;

    check_header_budget(header_prefix.len(), 2 + 32, limits)?;
    let mut slot_count_buf = [0u8; 2];
    read_exact_checked(
        input,
        &mut slot_count_buf,
        ErrorCode::Truncated,
        "truncated slot_count",
    )?;
    header_prefix.extend_from_slice(&slot_count_buf);
    let slot_count = usize::from(u16::from_be_bytes(slot_count_buf));

    if slot_count == 0 {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            ".vcrypt header must contain at least one key slot",
        ));
    }
    if slot_count > limits.max_slots || slot_count > HARD_MAX_SLOTS {
        return Err(Error::new(
            ErrorCode::LimitExceeded,
            "slot_count exceeds OpenLimits::max_slots",
        ));
    }

    let mut slots = Vec::with_capacity(slot_count.min(64));
    for _ in 0..slot_count {
        slots.push(read_one_vcrypt_slot(input, &mut header_prefix, limits)?);
    }

    let mut confirm_mac = [0u8; 32];
    read_exact_checked(
        input,
        &mut confirm_mac,
        ErrorCode::Truncated,
        "truncated confirm_mac",
    )?;

    let header_hash: [u8; 32] = Sha256::digest(&header_prefix).into();

    Ok(ParsedHeader {
        cipher,
        chunk_size_exp,
        chunk_size,
        file_id,
        public_metadata,
        slots,
        header_hash,
        confirm_mac,
    })
}

fn read_public_metadata<R: Read>(
    input: &mut R,
    header_prefix: &mut Vec<u8>,
    has_metadata: bool,
    created_unix_secs: u64,
    mime_len: usize,
    limits: &OpenLimits,
) -> Result<Option<VerifiedPublicMetadata>> {
    if !has_metadata {
        if created_unix_secs != 0 || mime_len != 0 {
            return Err(Error::new(
                ErrorCode::InvalidHeader,
                "public metadata fields must be zero when HAS_PUBLIC_METADATA is unset",
            ));
        }
        return Ok(None);
    }
    if created_unix_secs > MAX_CREATED_UNIX_SECS {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "created_unix_secs exceeds supported bound",
        ));
    }
    let mut mime_type = None;
    if mime_len > 0 {
        check_header_budget(header_prefix.len(), mime_len + 2 + 32, limits)?;
        let mut mime_buf = vec![0u8; mime_len];
        read_exact_checked(
            input,
            &mut mime_buf,
            ErrorCode::Truncated,
            "truncated MIME metadata",
        )?;
        header_prefix.extend_from_slice(&mime_buf);
        let mime_str = std::str::from_utf8(&mime_buf)
            .map_err(|_| Error::new(ErrorCode::InvalidHeader, "MIME metadata is not UTF-8"))?;
        validate_mime_type(mime_str).map_err(|_| {
            Error::new(
                ErrorCode::InvalidHeader,
                "invalid MIME type in .vcrypt header",
            )
        })?;
        mime_type = Some(mime_str.to_owned());
    }
    Ok(Some(VerifiedPublicMetadata {
        created_unix_secs: (created_unix_secs != 0).then_some(created_unix_secs),
        mime_type,
    }))
}

fn read_one_vcrypt_slot<R: Read>(
    input: &mut R,
    header_prefix: &mut Vec<u8>,
    limits: &OpenLimits,
) -> Result<ParsedSlot> {
    check_header_budget(header_prefix.len(), 8 + 32, limits)?;
    let mut slot_hdr = [0u8; 8];
    read_exact_checked(
        input,
        &mut slot_hdr,
        ErrorCode::Truncated,
        "truncated slot header",
    )?;
    header_prefix.extend_from_slice(&slot_hdr);

    let raw_type = u16::from_be_bytes([slot_hdr[0], slot_hdr[1]]);
    let slot_flags = u16::from_be_bytes([slot_hdr[2], slot_hdr[3]]);
    if (slot_flags & !0x0001) != 0 {
        return Err(Error::new(
            ErrorCode::InvalidHeader,
            "unsupported reserved slot_flags in .vcrypt v1",
        ));
    }
    let body_len = usize::try_from(u32::from_be_bytes([
        slot_hdr[4],
        slot_hdr[5],
        slot_hdr[6],
        slot_hdr[7],
    ]))
    .map_err(|_| Error::new(ErrorCode::LimitExceeded, "slot body_len overflow"))?;

    if body_len > limits.max_slot_body_bytes {
        return Err(Error::new(
            ErrorCode::LimitExceeded,
            "slot body_len exceeds OpenLimits::max_slot_body_bytes",
        ));
    }
    check_header_budget(header_prefix.len(), body_len + 32, limits)?;

    let mut body = vec![0u8; body_len];
    read_exact_checked(
        input,
        &mut body,
        ErrorCode::Truncated,
        "truncated slot body",
    )?;
    header_prefix.extend_from_slice(&body);

    Ok(ParsedSlot {
        kind: SlotKind::from_u16(raw_type),
        flags: slot_flags,
        body,
    })
}

fn check_header_budget(current: usize, needed: usize, limits: &OpenLimits) -> Result<()> {
    let total = current
        .checked_add(needed)
        .ok_or_else(|| Error::new(ErrorCode::HeaderTooLarge, "header size overflow"))?;
    if total > limits.max_header_bytes {
        return Err(Error::new(
            ErrorCode::HeaderTooLarge,
            "header exceeds OpenLimits::max_header_bytes",
        ));
    }
    Ok(())
}

pub(crate) fn inspect_vcrypt_stream<R: Read>(
    mut input: R,
    limits: &OpenLimits,
) -> Result<HeaderInspection> {
    let header = parse_vcrypt_header(&mut input, limits)?;
    let (assessment, _classical, summaries) = assess_slots(&header.slots);
    let chunk_size_bytes = 1u32 << header.chunk_size_exp;

    Ok(HeaderInspection {
        format: ContainerFormat::VcryptV1,
        armored: false,
        cipher: Some(header.cipher),
        chunk_size_bytes: Some(chunk_size_bytes),
        file_id: Some(header.file_id),
        public_metadata: header.public_metadata,
        slots: summaries,
        pqc_assessment: assessment,
    })
}

pub(crate) fn open_vcrypt_stream<R: Read, W: Write>(
    mut input: R,
    mut output: W,
    credentials: &[UnlockCredential<'_>],
    mut opts: OpenInputs<'_, '_>,
) -> Result<OpenReport> {
    emit_progress(&mut opts.progress, ProgressEvent::Preparing);
    check_cancel(opts.cancel)?;

    let header = parse_vcrypt_header(&mut input, opts.limits)?;
    let (assessment, classical_kinds, _) = assess_slots(&header.slots);
    let pqc_advisory = evaluate_open_policy(opts.pqc, assessment, &classical_kinds)?;

    if credentials.is_empty() {
        return Err(Error::new(
            ErrorCode::NoMatchingCredential,
            "no unlock credentials supplied",
        ));
    }

    emit_progress(&mut opts.progress, ProgressEvent::Unlocking);
    let dek = unlock_slots(&header, credentials, opts.limits, opts.cancel)?;

    let (confirm_key, payload_key) = derive_subkeys(&dek, &header.file_id, &header.header_hash)?;
    let expected_mac = compute_confirm_mac(&confirm_key, &header.header_hash)?;
    drop(dek);
    drop(confirm_key);

    if !bool::from(expected_mac.ct_eq(&header.confirm_mac)) {
        return Err(Error::new(
            ErrorCode::KeyCommitmentMismatch,
            "header confirm_mac verification failed (header tampered or key commitment mismatch)",
        ));
    }

    if let Some(total) = opts.known_ciphertext_bytes {
        emit_progress(&mut opts.progress, ProgressEvent::TotalBytes(total));
    }

    let aead = AeadCipher::new(header.cipher, &payload_key)?;
    drop(payload_key);

    open_chunks(
        &mut input,
        &mut output,
        &aead,
        &header.header_hash,
        header.chunk_size,
        opts.known_ciphertext_bytes,
        opts.limits,
        opts.cancel,
        &mut opts.progress,
    )?;

    emit_progress(&mut opts.progress, ProgressEvent::Finalizing);
    output.flush()?;

    Ok(OpenReport {
        format: ContainerFormat::VcryptV1,
        cipher: Some(header.cipher),
        chunk_size_bytes: Some(1u32 << header.chunk_size_exp),
        public_metadata: header.public_metadata,
        pqc: pqc_advisory,
    })
}

fn unlock_slots(
    header: &ParsedHeader,
    credentials: &[UnlockCredential<'_>],
    limits: &OpenLimits,
    cancel: Option<&CancelFlag>,
) -> Result<KeyBytes> {
    let mut deferred_error: Option<Error> = None;

    for cred in credentials {
        check_cancel(cancel)?;
        for slot in &header.slots {
            check_cancel(cancel)?;
            if !cred.matches_slot(slot.kind) {
                continue;
            }
            let ctx = SlotUnwrapContext {
                file_id: &header.file_id,
                cipher: header.cipher,
                slot_kind: slot.kind,
                limits,
                cancel,
            };
            match cred.unwrap_vcrypt_slot(&ctx, &slot.body) {
                Ok(Some(dek)) => return Ok(dek),
                Ok(None) => {}
                Err(err) => {
                    if matches!(
                        err.code(),
                        ErrorCode::Cancelled
                            | ErrorCode::KdfParametersRejected
                            | ErrorCode::SshWorkFactorExceeded
                            | ErrorCode::UnsupportedCipher
                            | ErrorCode::FipsModeUnavailable
                    ) {
                        return Err(err);
                    }
                    if deferred_error.is_none() {
                        deferred_error = Some(err);
                    }
                }
            }
        }
    }

    Err(deferred_error.unwrap_or_else(|| {
        Error::new(
            ErrorCode::NoMatchingCredential,
            "no supplied credential matched any key slot",
        )
    }))
}

#[allow(clippy::too_many_arguments)]
fn open_chunks<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    aead: &AeadCipher,
    header_hash: &[u8; 32],
    chunk_size: usize,
    known_ciphertext_bytes: Option<u64>,
    limits: &OpenLimits,
    cancel: Option<&CancelFlag>,
    progress: &mut Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<()> {
    let enc_chunk_cap = chunk_size + AEAD_TAG_LEN;
    let threads = limits.effective_threads();
    let allow_parallel = cfg!(feature = "parallel")
        && known_ciphertext_bytes.is_none_or(|n| n >= PARALLEL_THRESHOLD_BYTES)
        && threads > 1;
    let max_batch_chunks = if allow_parallel {
        (limits.max_in_flight_bytes / enc_chunk_cap).clamp(1, threads.saturating_mul(4))
    } else {
        1
    };
    let min_parallel_chunks = if chunk_size >= 1_048_576 {
        2
    } else {
        PARALLEL_MIN_CHUNKS
    };

    let mut pending_byte: Option<u8> = None;
    let mut chunk_index: u64 = 0;
    let mut total_plaintext: u64 = 0;
    let mut free_pool: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(max_batch_chunks);
    let mut batch: Vec<(u64, bool, Zeroizing<Vec<u8>>)> = Vec::with_capacity(max_batch_chunks);

    loop {
        check_cancel(cancel)?;
        let (reached_eof, pending_err) = read_encrypted_chunk_batch(
            input,
            &mut batch,
            &mut free_pool,
            max_batch_chunks,
            enc_chunk_cap,
            &mut pending_byte,
            &mut chunk_index,
            &mut total_plaintext,
            limits,
        )?;

        if let Some(err) = pending_err {
            if err.code() != ErrorCode::TrailingData
                && let Some((last_idx, last_is_final, last_buf)) = batch.last_mut()
                && !*last_is_final
            {
                let final_nonce = build_chunk_nonce(*last_idx, true);
                let final_aad = build_chunk_aad(header_hash, *last_idx, true);
                if aead
                    .open_in_place(&final_nonce, &final_aad, last_buf)
                    .is_ok()
                {
                    zeroize_batch(&mut batch);
                    return Err(Error::new(
                        ErrorCode::TrailingData,
                        "trailing data after authenticated final chunk",
                    ));
                }
            }
            zeroize_batch(&mut batch);
            return Err(err);
        }

        if batch.is_empty() && reached_eof {
            break;
        }

        decrypt_and_write_batch(
            &mut batch,
            &mut free_pool,
            output,
            aead,
            header_hash,
            allow_parallel,
            min_parallel_chunks,
            total_plaintext,
            progress,
        )?;

        if reached_eof {
            break;
        }
    }

    Ok(())
}

fn zeroize_batch(batch: &mut Vec<(u64, bool, Zeroizing<Vec<u8>>)>) {
    for (_, _, buf) in batch.iter_mut() {
        buf.zeroize();
    }
    batch.clear();
}

#[allow(clippy::too_many_arguments)]
fn read_encrypted_chunk_batch<R: Read>(
    input: &mut R,
    batch: &mut Vec<(u64, bool, Zeroizing<Vec<u8>>)>,
    free_pool: &mut Vec<Zeroizing<Vec<u8>>>,
    max_batch_chunks: usize,
    enc_chunk_cap: usize,
    pending_byte: &mut Option<u8>,
    chunk_index: &mut u64,
    total_plaintext: &mut u64,
    limits: &OpenLimits,
) -> Result<(bool, Option<Error>)> {
    batch.clear();
    while batch.len() < max_batch_chunks {
        let mut buf = free_pool
            .pop()
            .unwrap_or_else(|| Zeroizing::new(vec![0u8; enc_chunk_cap + 1]));
        if buf.len() <= enc_chunk_cap {
            buf.resize(enc_chunk_cap + 1, 0);
        }
        let mut offset = 0usize;
        if let Some(b) = pending_byte.take() {
            buf[0] = b;
            offset = 1;
        }
        let read = read_up_to(input, &mut buf[offset..=enc_chunk_cap])?;
        let total_read = offset + read;

        if total_read == 0 {
            if *chunk_index == 0 {
                return Err(Error::new(
                    ErrorCode::Truncated,
                    "empty ciphertext stream (missing chunk 0)",
                ));
            }
            return Ok((true, None));
        }
        if total_read < AEAD_TAG_LEN {
            let err = Error::new(
                ErrorCode::Truncated,
                "truncated AEAD chunk shorter than 16-byte tag",
            );
            return if batch.is_empty() {
                Err(err)
            } else {
                Ok((true, Some(err)))
            };
        }

        let effective_len = total_read.min(enc_chunk_cap);
        let pt_len = effective_len - AEAD_TAG_LEN;
        if *chunk_index > 0 && pt_len == 0 {
            let err = Error::new(
                ErrorCode::InvalidHeader,
                "spurious 0-byte final chunk after chunk 0",
            );
            return if batch.is_empty() {
                Err(err)
            } else {
                Ok((true, Some(err)))
            };
        }
        *total_plaintext = total_plaintext
            .checked_add(u64::try_from(pt_len).unwrap_or(u64::MAX))
            .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "payload size overflow"))?;
        if *total_plaintext > limits.max_payload_bytes {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "decrypted payload exceeds OpenLimits::max_payload_bytes",
            ));
        }

        let is_final = if total_read > enc_chunk_cap {
            *pending_byte = Some(buf[enc_chunk_cap]);
            buf.truncate(enc_chunk_cap);
            false
        } else {
            buf.truncate(total_read);
            true
        };

        let idx = *chunk_index;
        *chunk_index = chunk_index
            .checked_add(1)
            .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "chunk index overflow"))?;
        batch.push((idx, is_final, buf));

        if is_final {
            return Ok((true, None));
        }
    }
    Ok((false, None))
}

#[allow(clippy::too_many_arguments)]
fn decrypt_and_write_batch<W: Write>(
    batch: &mut Vec<(u64, bool, Zeroizing<Vec<u8>>)>,
    free_pool: &mut Vec<Zeroizing<Vec<u8>>>,
    output: &mut W,
    aead: &AeadCipher,
    header_hash: &[u8; 32],
    allow_parallel: bool,
    min_parallel_chunks: usize,
    total_plaintext: u64,
    progress: &mut Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<()> {
    let open_one = |(idx, is_final, buf): &mut (u64, bool, Zeroizing<Vec<u8>>)| -> Result<()> {
        let nonce = build_chunk_nonce(*idx, *is_final);
        let chunk_aad = build_chunk_aad(header_hash, *idx, *is_final);
        match aead.open_in_place(&nonce, &chunk_aad, buf) {
            Ok(()) => Ok(()),
            Err(err) => {
                if !*is_final {
                    let final_nonce = build_chunk_nonce(*idx, true);
                    let final_aad = build_chunk_aad(header_hash, *idx, true);
                    if aead.open_in_place(&final_nonce, &final_aad, buf).is_ok() {
                        return Err(Error::new(
                            ErrorCode::TrailingData,
                            "trailing data after authenticated final chunk",
                        ));
                    }
                }
                Err(err)
            }
        }
    };

    let status = {
        #[cfg(feature = "parallel")]
        if allow_parallel && batch.len() >= min_parallel_chunks {
            batch.par_iter_mut().try_for_each(open_one)
        } else {
            batch.iter_mut().try_for_each(open_one)
        }
        #[cfg(not(feature = "parallel"))]
        {
            let _ = (allow_parallel, min_parallel_chunks);
            batch.iter_mut().try_for_each(open_one)
        }
    };

    if let Err(err) = status {
        zeroize_batch(batch);
        return Err(err);
    }

    let mut written_so_far: u64 = total_plaintext
        - batch
            .iter()
            .map(|(_, _, b)| u64::try_from(b.len()).unwrap_or(0))
            .sum::<u64>();
    for (_, _, mut buf) in batch.drain(..) {
        output.write_all(&buf)?;
        let len = u64::try_from(buf.len()).unwrap_or(0);
        buf.zeroize();
        if len > 0 {
            written_so_far = written_so_far.saturating_add(len);
            emit_progress(progress, ProgressEvent::Bytes(written_so_far));
        }
        free_pool.push(buf);
    }
    Ok(())
}

fn assess_slots(slots: &[ParsedSlot]) -> (PqcAssessment, Vec<String>, Vec<SlotSummary>) {
    let mut saw_pq = false;
    let mut saw_classical = false;
    let mut saw_unknown = false;
    let mut classical_kinds = Vec::new();
    let mut summaries = Vec::with_capacity(slots.len());

    for slot in slots {
        let mut stanza_type = None;
        let mut key_id = None;
        let mut note = None;
        let mut advisory_pq_safe = false;

        match slot.kind {
            SlotKind::AgeMlKem768X25519
            | SlotKind::PassphraseArgon2id
            | SlotKind::PassphraseScrypt
            | SlotKind::PassphrasePbkdf2Sha256
            | SlotKind::Fido2HmacSecret => {
                saw_pq = true;
                advisory_pq_safe = (slot.flags & 0x0001) != 0;
            }
            SlotKind::RecoveryKeyV1 => {
                saw_pq = true;
                advisory_pq_safe = (slot.flags & 0x0001) != 0;
                if slot.body.len() >= 8 {
                    let mut id = [0u8; 8];
                    id.copy_from_slice(&slot.body[..8]);
                    key_id = Some(id);
                }
            }
            SlotKind::AgeX25519 | SlotKind::SshEd25519 | SlotKind::SshRsa => {
                saw_classical = true;
                classical_kinds.push(slot.kind.as_str().to_owned());
            }
            SlotKind::YubiKeyPivTagV2 => {
                note = Some("c2sp.org/age TagV2/plugin stanza wraps a 128-bit stanza key");
                if let Ok((stanza, _)) = decode_age_stanza_slot(&slot.body) {
                    let st = stanza.r#type;
                    match st.as_str() {
                        "mlkem768p256tagv2" | "mlkem768p256tag" => {
                            saw_pq = true;
                            advisory_pq_safe = (slot.flags & 0x0001) != 0;
                        }
                        "p256tagv2" | "p256tag" | "piv-p256" => {
                            saw_classical = true;
                            classical_kinds.push(st.clone());
                        }
                        _ => saw_unknown = true,
                    }
                    stanza_type = Some(st);
                } else {
                    saw_unknown = true;
                }
            }
            SlotKind::Unknown(_) => {
                saw_unknown = true;
            }
        }

        summaries.push(SlotSummary {
            slot_kind: slot.kind,
            advisory_pq_safe,
            body_len: slot.body.len(),
            stanza_type,
            key_id,
            note,
        });
    }

    let assessment = if saw_classical && saw_pq {
        PqcAssessment::MixedClassical
    } else if saw_classical {
        PqcAssessment::ClassicalOnly
    } else if saw_unknown {
        PqcAssessment::Unknown
    } else if saw_pq {
        PqcAssessment::PostQuantum
    } else {
        PqcAssessment::Unknown
    };

    (assessment, classical_kinds, summaries)
}

fn random_file_id() -> Result<[u8; 16]> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id)
        .map_err(|_| Error::new(ErrorCode::RandomUnavailable, "OS entropy unavailable"))?;
    Ok(id)
}

fn check_cancel(cancel: Option<&CancelFlag>) -> Result<()> {
    if let Some(flag) = cancel {
        flag.check()?;
    }
    Ok(())
}

fn emit_progress(observer: &mut Option<&mut dyn FnMut(ProgressEvent)>, event: ProgressEvent) {
    if let Some(cb) = observer {
        cb(event);
    }
}

fn read_exact_checked<R: Read>(
    input: &mut R,
    buf: &mut [u8],
    eof_code: ErrorCode,
    eof_msg: &'static str,
) -> Result<()> {
    let mut pos = 0usize;
    while pos < buf.len() {
        match input.read(&mut buf[pos..]) {
            Ok(0) => return Err(Error::new(eof_code, eof_msg)),
            Ok(n) => pos += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

fn read_up_to<R: Read>(input: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut pos = 0usize;
    while pos < buf.len() {
        match input.read(&mut buf[pos..]) {
            Ok(0) => break,
            Ok(n) => pos += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(pos)
}

#[cfg(test)]
mod tests {
    use std::{fs, io::Cursor, path::PathBuf};

    use super::*;
    use crate::{
        Argon2Params, Fido2CredentialDescriptor, HmacSecretDevice, Identity, KeyGenKind,
        PassphraseKdf, PqcPolicy, RecoveryKey, SecretBytes, generate_key,
    };

    struct VecFido2;
    impl HmacSecretDevice for VecFido2 {
        fn make_credential(
            &self,
            rp_id: &str,
            user_hint: &str,
        ) -> Result<Fido2CredentialDescriptor> {
            Ok(Fido2CredentialDescriptor {
                rp_id: rp_id.to_owned(),
                credential_id: user_hint.as_bytes().to_vec(),
            })
        }

        fn evaluate_hmac_secret(
            &self,
            rp_id: &str,
            credential_id: &[u8],
            salt: &[u8; 32],
        ) -> Result<KeyBytes> {
            let mut mac = Hmac::<Sha256>::new_from_slice(&[0x5Cu8; 32]).expect("hmac");
            mac.update(rp_id.as_bytes());
            mac.update(credential_id);
            mac.update(salt);
            Ok(KeyBytes::new(mac.finalize().into_bytes().into()))
        }
    }

    fn deterministic_pattern(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from((i.wrapping_mul(17).wrapping_add(i >> 8)) & 0xff).unwrap_or(0))
            .collect()
    }

    fn seal_det(
        plaintext: &[u8],
        targets: &[SealTarget<'_>],
        cipher: CipherPreference,
        chunk_size_bytes: u32,
        public_metadata: Option<PublicMetadata<'_>>,
        seed: DeterministicSealSeed<'_>,
    ) -> (Vec<u8>, ParsedHeader, KeyBytes) {
        let dek_copy = KeyBytes::new(*seed.dek.expose());
        let file_id = seed.file_id;
        let mut ct = Vec::new();
        seal_vcrypt_stream_inner(
            Cursor::new(plaintext),
            &mut ct,
            targets,
            SealInputs {
                cipher,
                chunk_size_bytes,
                public_metadata,
                pqc: PqcPolicy::default(),
                limits: None,
                known_total_bytes: Some(u64::try_from(plaintext.len()).unwrap()),
                cancel: None,
                progress: None,
            },
            Some(seed),
        )
        .expect("deterministic seal");

        let mut cur = Cursor::new(&ct);
        let parsed = parse_vcrypt_header(&mut cur, &OpenLimits::default()).expect("parse header");
        let (_, payload_key) = derive_subkeys(&dek_copy, &file_id, &parsed.header_hash).unwrap();
        (ct, parsed, payload_key)
    }

    // Unit test (case 1 & 3: exercises `#[cfg(test)]` deterministic seal helper not exposed in
    // public API to verify byte-for-byte parity with canonical multi-chunk disk fixtures).
    #[test]
    fn canonical_parallel_vectors_match_disk_bytes() {
        let rk = RecoveryKey::from_bytes([0x11u8; 32]);
        let slot_salt = [0x22u8; 32];
        let big_pt = deterministic_pattern(1_048_576 + 137);

        let (ct_big_chacha, _, _) = seal_det(
            &big_pt,
            &[SealTarget::RecoveryKey(&rk)],
            CipherPreference::ChaCha20Poly1305,
            262_144,
            None,
            DeterministicSealSeed {
                dek: KeyBytes::new([0xA4u8; 32]),
                file_id: [0xB4u8; 16],
                slot_salt: &slot_salt,
            },
        );
        let (ct_big_aes, _, _) = seal_det(
            &big_pt,
            &[SealTarget::RecoveryKey(&rk)],
            CipherPreference::Aes256Gcm,
            262_144,
            None,
            DeterministicSealSeed {
                dek: KeyBytes::new([0xA5u8; 32]),
                file_id: [0xB5u8; 16],
                slot_salt: &slot_salt,
            },
        );

        let vec_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors");
        let disk_big_cc = fs::read(vec_dir.join("multi_chunk_parallel_chacha20.vcrypt")).unwrap();
        let disk_big_aes = fs::read(vec_dir.join("multi_chunk_parallel_aes256gcm.vcrypt")).unwrap();
        assert_eq!(ct_big_chacha, disk_big_cc);
        assert_eq!(ct_big_aes, disk_big_aes);
    }

    // Unit test (case 1: exercises internal `serialize_header_prefix`, `parse_vcrypt_header`,
    // and deterministic sealing to verify slot AAD independence across slot reordering/removal).
    #[test]
    fn slot_aad_omits_slot_index_for_rekey() {
        let rk = RecoveryKey::from_bytes([0x11u8; 32]);
        let slot_salt = [0x22u8; 32];
        let pass_argon = SecretBytes::from_slice(b"vector-argon2id-pass");
        let pq = generate_key(KeyGenKind::AgePq).unwrap();
        let pq_id = Identity::parse_age(pq.private_pem_or_bech32.as_str().unwrap()).unwrap();
        let fido_cred = VecFido2
            .make_credential("vaelcrypt.test", "vec-user")
            .unwrap();

        let (ct_hetero, _, _) = seal_det(
            b"heterogeneous-slots-ok",
            &[
                SealTarget::Recipient(&pq.public),
                SealTarget::Passphrase {
                    passphrase: &pass_argon,
                    kdf: PassphraseKdf::Argon2id(Argon2Params {
                        m_kib: 16_384,
                        t_cost: 2,
                        p_cost: 1,
                    }),
                },
                SealTarget::Fido2HmacSecret {
                    device: &VecFido2,
                    rp_id: &fido_cred.rp_id,
                    credential_id: &fido_cred.credential_id,
                    pin: None,
                },
                SealTarget::RecoveryKey(&rk),
            ],
            CipherPreference::Aes256Gcm,
            262_144,
            None,
            DeterministicSealSeed {
                dek: KeyBytes::new([0xA7u8; 32]),
                file_id: [0xB7u8; 16],
                slot_salt: &slot_salt,
            },
        );

        let mut cur = Cursor::new(&ct_hetero);
        let parsed_h = parse_vcrypt_header(&mut cur, &OpenLimits::default()).unwrap();
        let mut reordered_slots: Vec<(SlotKind, u16, Vec<u8>)> = parsed_h
            .slots
            .iter()
            .rev()
            .map(|s| (s.kind, s.flags, s.body.clone()))
            .collect();
        reordered_slots.remove(1);
        let new_prefix = serialize_header_prefix(
            parsed_h.cipher,
            parsed_h.chunk_size_exp,
            &parsed_h.file_id,
            None,
            &reordered_slots,
        )
        .unwrap();
        let new_hash: [u8; 32] = Sha256::digest(&new_prefix).into();
        let (new_confirm_key, _) =
            derive_subkeys(&KeyBytes::new([0xA7u8; 32]), &parsed_h.file_id, &new_hash).unwrap();
        let _new_mac = compute_confirm_mac(&new_confirm_key, &new_hash).unwrap();
        let slot_ctx = SlotUnwrapContext {
            file_id: &parsed_h.file_id,
            cipher: parsed_h.cipher,
            slot_kind: SlotKind::AgeMlKem768X25519,
            limits: &OpenLimits::default(),
            cancel: None,
        };
        let unwrapped_dek = UnlockCredential::Identity(&pq_id)
            .unwrap_vcrypt_slot(&slot_ctx, &reordered_slots.last().unwrap().2)
            .unwrap()
            .expect("slot still unwraps at new index without rewrapping");
        assert!(unwrapped_dek.ct_eq(&KeyBytes::new([0xA7u8; 32])));
    }

    // Unit test (case 1 & 3: exercises internal framing and AEAD boundary errors via
    // deterministic sealing and internal chunk-crafting helpers).
    #[test]
    fn trailing_garbage_and_spurious_final_chunk_framing() {
        let rk = RecoveryKey::from_bytes([0x11u8; 32]);
        let slot_salt = [0x22u8; 32];
        let exact_pt = deterministic_pattern(65_536);
        let (ct_exact, hdr_exact, pk_exact) = seal_det(
            &exact_pt,
            &[SealTarget::RecoveryKey(&rk)],
            CipherPreference::Aes256Gcm,
            65_536,
            None,
            DeterministicSealSeed {
                dek: KeyBytes::new([0xA3u8; 32]),
                file_id: [0xB3u8; 16],
                slot_salt: &slot_salt,
            },
        );

        let mut neg_trailing_full = ct_exact.clone();
        neg_trailing_full.push(0xEE);
        let err_trail = open_vcrypt_stream(
            Cursor::new(&neg_trailing_full),
            &mut Vec::new(),
            &[UnlockCredential::RecoveryKey(&rk)],
            OpenInputs {
                limits: &OpenLimits::default(),
                pqc: PqcPolicy::default(),
                known_ciphertext_bytes: None,
                cancel: None,
                progress: None,
            },
        )
        .unwrap_err();
        assert_eq!(err_trail.code(), ErrorCode::TrailingData);

        let mut neg_spurious_final = ct_exact[..{
            let mut c = Cursor::new(&ct_exact);
            let _ = parse_vcrypt_header(&mut c, &OpenLimits::default()).unwrap();
            usize::try_from(c.position()).unwrap()
        }]
            .to_vec();
        let aead_exact = AeadCipher::new(CipherId::Aes256Gcm, &pk_exact).unwrap();
        let mut c0_nonfinal = exact_pt;
        aead_exact
            .seal_in_place(
                &build_chunk_nonce(0, false),
                &build_chunk_aad(&hdr_exact.header_hash, 0, false),
                &mut c0_nonfinal,
            )
            .unwrap();
        let mut c1_empty_final = Vec::new();
        aead_exact
            .seal_in_place(
                &build_chunk_nonce(1, true),
                &build_chunk_aad(&hdr_exact.header_hash, 1, true),
                &mut c1_empty_final,
            )
            .unwrap();
        neg_spurious_final.extend_from_slice(&c0_nonfinal);
        neg_spurious_final.extend_from_slice(&c1_empty_final);

        let err_spurious = open_vcrypt_stream(
            Cursor::new(&neg_spurious_final),
            &mut Vec::new(),
            &[UnlockCredential::RecoveryKey(&rk)],
            OpenInputs {
                limits: &OpenLimits::default(),
                pqc: PqcPolicy::default(),
                known_ciphertext_bytes: None,
                cancel: None,
                progress: None,
            },
        )
        .unwrap_err();
        assert_eq!(err_spurious.code(), ErrorCode::InvalidHeader);
    }
}
