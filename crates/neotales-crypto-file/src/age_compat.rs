//! Standard `.age` v1 / PQ compatibility layer via `neotales-age 0.1.0` and streaming
//! `.vcrypt` v1 -> `.age` export.

use std::io::{self, BufRead, BufReader, Read, Write};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use neotales_age::{
    AgeArmor, AgeArmorReader, AgeDecryptReader, AgeEncryptWriter, AgeFile, AgeIdentity,
    AgeReadOptions, AgeRecipient, PostQuantumStatus,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    ContainerFormat, ExportToAgeOptions, HeaderInspection, OpenReport, SealReport, SlotSummary,
    error::{Error, ErrorCode, Result},
    pqc::{PqcAssessment, evaluate_open_policy, evaluate_seal_policy},
    slots::{PassphraseKdf, SealTarget, SlotKind, UnlockCredential},
    types::{CancelFlag, OpenLimits, ProgressEvent},
    vcrypt::{OpenInputs, open_vcrypt_stream},
};

const AGE_VERSION_LINE: &[u8] = b"age-encryption.org/v1\n";
const STREAM_BUF_LEN: usize = 64 * 1024;

pub(crate) struct AgeSealInputs<'a> {
    pub(crate) armor: bool,
    pub(crate) pqc: crate::pqc::PqcPolicy,
    pub(crate) known_total_bytes: Option<u64>,
    pub(crate) cancel: Option<&'a CancelFlag>,
    pub(crate) progress: Option<&'a mut dyn FnMut(ProgressEvent)>,
}

pub(crate) struct AgeOpenInputs<'a, 'b> {
    pub(crate) armored: bool,
    pub(crate) limits: &'b OpenLimits,
    pub(crate) pqc: crate::pqc::PqcPolicy,
    pub(crate) known_ciphertext_bytes: Option<u64>,
    pub(crate) cancel: Option<&'a CancelFlag>,
    pub(crate) progress: Option<&'a mut dyn FnMut(ProgressEvent)>,
}

/// Reader combining an already-probed prefix slice with the remaining `R: Read` stream.
pub(crate) struct PrefixedReader<R> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R: Read> PrefixedReader<R> {
    pub(crate) const fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<R: Read> Read for PrefixedReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.prefix.len() {
            let count = (self.prefix.len() - self.pos).min(out.len());
            out[..count].copy_from_slice(&self.prefix[self.pos..self.pos + count]);
            self.pos += count;
            return Ok(count);
        }
        self.inner.read(out)
    }
}

/// Streaming strict ASCII-armor writer matching `neotales_age::AgeArmor::encode` byte-for-byte.
struct ArmorWriter<W: Write> {
    inner: W,
    buf: [u8; 48],
    len: usize,
    started: bool,
    finished: bool,
}

impl<W: Write> ArmorWriter<W> {
    const fn new(inner: W) -> Self {
        Self {
            inner,
            buf: [0u8; 48],
            len: 0,
            started: false,
            finished: false,
        }
    }

    fn ensure_started(&mut self) -> io::Result<()> {
        if !self.started {
            self.inner.write_all(AgeArmor::BEGIN.as_bytes())?;
            self.inner.write_all(b"\n")?;
            self.started = true;
        }
        Ok(())
    }

    fn flush_line(&mut self) -> io::Result<()> {
        if self.len == 0 {
            return Ok(());
        }
        let encoded = STANDARD.encode(&self.buf[..self.len]);
        self.inner.write_all(encoded.as_bytes())?;
        self.inner.write_all(b"\n")?;
        self.len = 0;
        Ok(())
    }

    fn finish(mut self) -> io::Result<W> {
        if !self.finished {
            self.ensure_started()?;
            self.flush_line()?;
            self.inner.write_all(AgeArmor::END.as_bytes())?;
            self.inner.write_all(b"\n")?;
            self.inner.flush()?;
            self.finished = true;
        }
        Ok(self.inner)
    }
}

impl<W: Write> Write for ArmorWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.finished {
            return Err(io::Error::other("armor writer already finished"));
        }
        self.ensure_started()?;
        let mut offset = 0usize;
        while offset < data.len() {
            let space = 48 - self.len;
            let take = space.min(data.len() - offset);
            self.buf[self.len..self.len + take].copy_from_slice(&data[offset..offset + take]);
            self.len += take;
            offset += take;
            if self.len == 48 {
                self.flush_line()?;
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Growable secret plaintext buffer that explicitly zeroizes old allocations before freeing,
/// preventing `Vec::realloc` from discarding unzeroized secret bytes.
struct ZeroizingWriteBuf {
    inner: Zeroizing<Vec<u8>>,
    max_bytes: usize,
}

impl ZeroizingWriteBuf {
    fn with_capacity(cap: usize, max_bytes: usize) -> Self {
        Self {
            inner: Zeroizing::new(Vec::with_capacity(cap.min(max_bytes))),
            max_bytes,
        }
    }
}

impl Write for ZeroizingWriteBuf {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let needed = self.inner.len().checked_add(data.len()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "buffered plaintext size overflow",
            )
        })?;
        if needed > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "buffered plaintext exceeds OpenLimits::max_payload_bytes",
            ));
        }
        if needed > self.inner.capacity() {
            let new_cap = needed
                .max(self.inner.capacity().saturating_mul(2))
                .max(64 * 1024)
                .min(self.max_bytes);
            let mut next = Zeroizing::new(Vec::with_capacity(new_cap));
            next.extend_from_slice(&self.inner);
            self.inner.zeroize();
            self.inner = next;
        }
        self.inner.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum AgeTargetPlan {
    Native(Vec<AgeRecipient>),
    Dynamic(Vec<Box<dyn neotales_age::Recipient>>),
}

fn prepare_age_targets(targets: &[SealTarget<'_>]) -> Result<(AgeTargetPlan, bool)> {
    if targets.is_empty() {
        return Err(Error::new(
            ErrorCode::NoRecipients,
            "at least one recipient or passphrase is required",
        ));
    }

    let mut has_passphrase = false;
    let mut has_plugin = false;
    let mut native = Vec::new();
    let mut dynamic = Vec::new();

    for target in targets {
        match target {
            SealTarget::Recipient(rec) => {
                if let Some(age_rec) = rec.as_native() {
                    native.push(age_rec.clone());
                } else {
                    has_plugin = true;
                }
                dynamic.push(rec.to_boxed_age_recipient());
            }
            SealTarget::Passphrase { passphrase, kdf } => {
                has_passphrase = true;
                let pass_str = passphrase.as_str()?;
                if pass_str.is_empty() {
                    return Err(Error::new(
                        ErrorCode::EmptyPassphrase,
                        "passphrase must not be empty",
                    ));
                }
                let wf = match kdf {
                    PassphraseKdf::Scrypt(params) => u32::from(params.log_n),
                    PassphraseKdf::Argon2id(_) | PassphraseKdf::Pbkdf2Sha256(_) => {
                        return Err(Error::new(
                            ErrorCode::UnsupportedFormat,
                            "standard .age passphrase wrapping supports only scrypt; use .vcrypt v1 for Argon2id or PBKDF2",
                        ));
                    }
                };
                let rec = AgeRecipient::from_passphrase(pass_str, wf)?;
                dynamic.push(Box::new(rec.clone()));
                native.push(rec);
            }
            SealTarget::Fido2HmacSecret { .. }
            | SealTarget::RecoveryKey(_)
            | SealTarget::Custom(_) => {
                return Err(Error::new(
                    ErrorCode::UnsupportedFormat,
                    "standard .age format does not support FIDO2, recovery, or custom slots",
                ));
            }
        }
    }

    if has_passphrase && targets.len() > 1 {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "age passphrase recipient cannot be mixed with other recipients",
        ));
    }
    if has_plugin {
        Ok((AgeTargetPlan::Dynamic(dynamic), has_passphrase))
    } else {
        AgeRecipient::validate_labels(&native)?;
        Ok((AgeTargetPlan::Native(native), has_passphrase))
    }
}

pub(crate) fn seal_age_stream<R: Read, W: Write>(
    mut input: R,
    mut output: W,
    targets: &[SealTarget<'_>],
    mut opts: AgeSealInputs<'_>,
) -> Result<SealReport> {
    if let Some(cb) = &mut opts.progress {
        cb(ProgressEvent::Preparing);
    }
    if let Some(flag) = opts.cancel {
        flag.check()?;
    }

    let warning = evaluate_seal_policy(
        opts.pqc,
        targets.iter().filter_map(SealTarget::classical_kind_label),
    )?;
    let (plan, has_passphrase) = prepare_age_targets(targets)?;

    if has_passphrase && let Some(cb) = &mut opts.progress {
        cb(ProgressEvent::DerivingKey);
    }
    if let Some(total) = opts.known_total_bytes
        && let Some(cb) = &mut opts.progress
    {
        cb(ProgressEvent::TotalBytes(total));
    }

    match plan {
        AgeTargetPlan::Native(recipients) => {
            if opts.armor {
                let armor_writer = ArmorWriter::new(output);
                let mut age_writer = AgeEncryptWriter::new(armor_writer, &recipients)?;
                copy_with_progress(&mut input, &mut age_writer, opts.cancel, &mut opts.progress)?;
                let armor_writer = age_writer.finish_and_get()?;
                let mut inner = armor_writer.finish()?;
                inner.flush()?;
            } else {
                let mut age_writer = AgeEncryptWriter::new(output, &recipients)?;
                copy_with_progress(&mut input, &mut age_writer, opts.cancel, &mut opts.progress)?;
                let mut inner = age_writer.finish_and_get()?;
                inner.flush()?;
            }
        }
        AgeTargetPlan::Dynamic(recipients) => {
            // Plugin recipients only expose buffered `encrypt_with_recipients` in neotales-age 0.1.0.
            let initial_cap = opts
                .known_total_bytes
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(STREAM_BUF_LEN);
            let mut plaintext = ZeroizingWriteBuf::with_capacity(initial_cap, usize::MAX);
            copy_with_progress(&mut input, &mut plaintext, opts.cancel, &mut opts.progress)?;
            let binary = AgeFile::encrypt_with_recipients(&plaintext.inner, &recipients)?;
            if opts.armor {
                let armored = AgeArmor::encode(&binary);
                output.write_all(armored.as_bytes())?;
            } else {
                output.write_all(&binary)?;
            }
            output.flush()?;
        }
    }

    if let Some(cb) = &mut opts.progress {
        cb(ProgressEvent::Finalizing);
    }

    Ok(SealReport {
        format: ContainerFormat::Age,
        cipher: None,
        chunk_size_bytes: None,
        classical_warning: warning,
    })
}

pub(crate) fn inspect_age_stream<R: Read>(
    input: R,
    armored: bool,
    limits: &OpenLimits,
) -> Result<HeaderInspection> {
    limits.validate()?;
    let age_opts = to_age_read_options(limits);

    let header_bytes = if armored {
        let armor_reader = AgeArmorReader::new_with_options(input, age_opts)?;
        let mut buf_reader = BufReader::new(armor_reader);
        read_age_header_prefix(&mut buf_reader, limits.max_header_bytes)?
    } else {
        let mut buf_reader = BufReader::new(input);
        read_age_header_prefix(&mut buf_reader, limits.max_header_bytes)?
    };

    let inspected = AgeFile::inspect_with_options(&header_bytes, age_opts)?;
    let (assessment, _classical, slots) = map_age_inspection(&inspected);

    Ok(HeaderInspection {
        format: ContainerFormat::Age,
        armored,
        cipher: None,
        chunk_size_bytes: Some(65_536),
        file_id: None,
        public_metadata: None,
        slots,
        pqc_assessment: assessment,
    })
}

pub(crate) fn open_age_stream<R: Read, W: Write>(
    input: R,
    mut output: W,
    credentials: &[UnlockCredential<'_>],
    mut opts: AgeOpenInputs<'_, '_>,
) -> Result<OpenReport> {
    if let Some(cb) = &mut opts.progress {
        cb(ProgressEvent::Preparing);
    }
    if let Some(flag) = opts.cancel {
        flag.check()?;
    }
    opts.limits.validate()?;

    let age_opts = to_age_read_options(opts.limits);

    // Read bounded header prefix first so we can enforce PQC policy & inspect before unlock,
    // then replay prefix + remaining stream via PrefixedReader.
    let mut buf_input = BufReader::new(input);
    let (header_bytes, replay_prefix) = probe_age_header_for_open(
        &mut buf_input,
        opts.armored,
        opts.limits.max_header_bytes,
        age_opts,
    )?;

    let inspected = AgeFile::inspect_with_options(&header_bytes, age_opts)?;
    let (assessment, classical_kinds, _) = map_age_inspection(&inspected);
    let pqc_advisory = evaluate_open_policy(opts.pqc, assessment, &classical_kinds)?;

    if credentials.is_empty() {
        return Err(Error::new(
            ErrorCode::NoMatchingCredential,
            "no unlock credentials supplied",
        ));
    }

    let plan = collect_age_identities(credentials, opts.limits)?;

    if let Some(cb) = &mut opts.progress {
        cb(ProgressEvent::Unlocking);
    }
    if let Some(total) = opts.known_ciphertext_bytes
        && let Some(cb) = &mut opts.progress
    {
        cb(ProgressEvent::TotalBytes(total));
    }

    let replayed = PrefixedReader::new(replay_prefix, buf_input);
    match plan {
        AgeIdentityPlan::Dynamic(dynamic_ids) => {
            let mut raw_bytes = Vec::new();
            let max_total = age_opts
                .max_header_bytes
                .saturating_add(age_opts.max_payload_bytes);
            if opts.armored {
                let mut armor_reader = AgeArmorReader::new_with_options(replayed, age_opts)?;
                read_bounded(&mut armor_reader, &mut raw_bytes, max_total)?;
            } else {
                read_bounded(
                    &mut PrefixedReader::new(Vec::new(), replayed),
                    &mut raw_bytes,
                    max_total,
                )?;
            }
            let plaintext =
                Zeroizing::new(AgeFile::decrypt_with_identities(&raw_bytes, &dynamic_ids)?);
            output.write_all(&plaintext)?;
            output.flush()?;
            if !plaintext.is_empty()
                && let Some(cb) = &mut opts.progress
            {
                cb(ProgressEvent::Bytes(
                    u64::try_from(plaintext.len()).unwrap_or(u64::MAX),
                ));
            }
        }
        AgeIdentityPlan::Native(native_ids) => {
            if opts.armored {
                let armor_reader = AgeArmorReader::new_with_options(replayed, age_opts)?;
                let mut dec =
                    AgeDecryptReader::new_with_options(armor_reader, &native_ids, age_opts)?;
                copy_with_progress(&mut dec, &mut output, opts.cancel, &mut opts.progress)?;
            } else {
                let mut dec = AgeDecryptReader::new_with_options(replayed, &native_ids, age_opts)?;
                copy_with_progress(&mut dec, &mut output, opts.cancel, &mut opts.progress)?;
            }
            output.flush()?;
        }
    }

    if let Some(cb) = &mut opts.progress {
        cb(ProgressEvent::Finalizing);
    }

    Ok(OpenReport {
        format: ContainerFormat::Age,
        cipher: None,
        chunk_size_bytes: Some(65_536),
        public_metadata: None,
        pqc: pqc_advisory,
    })
}

fn probe_age_header_for_open<R: Read>(
    buf_input: &mut BufReader<R>,
    armored: bool,
    max_header_bytes: usize,
    age_opts: AgeReadOptions,
) -> Result<(Vec<u8>, Vec<u8>)> {
    if !armored {
        let hdr = read_age_header_prefix(buf_input, max_header_bytes)?;
        let replay = hdr.clone();
        return Ok((hdr, replay));
    }
    let max_probe = max_header_bytes.saturating_mul(2).saturating_add(4096);
    let mut raw_prefix = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = buf_input.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        raw_prefix.extend_from_slice(&chunk[..n]);
        if raw_prefix.len() >= max_probe {
            break;
        }
        let probe_reader = AgeArmorReader::new_with_options(raw_prefix.as_slice(), age_opts)?;
        let mut buf_probe = BufReader::new(probe_reader);
        if let Ok(hdr) = read_age_header_prefix(&mut buf_probe, max_header_bytes)
            && !hdr.is_empty()
        {
            break;
        }
    }
    let armor_probe = AgeArmorReader::new_with_options(raw_prefix.as_slice(), age_opts)?;
    let mut buf_probe = BufReader::new(armor_probe);
    let hdr = read_age_header_prefix(&mut buf_probe, max_header_bytes)?;
    Ok((hdr, raw_prefix))
}

enum AgeIdentityPlan {
    Native(Vec<AgeIdentity>),
    Dynamic(Vec<Box<dyn neotales_age::Identity>>),
}

fn collect_age_identities(
    credentials: &[UnlockCredential<'_>],
    limits: &OpenLimits,
) -> Result<AgeIdentityPlan> {
    let mut native_ids = Vec::new();
    let mut dynamic_ids: Vec<Box<dyn neotales_age::Identity>> = Vec::new();
    let mut has_plugin = false;

    for cred in credentials {
        match cred {
            UnlockCredential::Identity(id) => {
                if let Some(native) = id.as_native() {
                    native_ids.push(native.clone());
                } else {
                    has_plugin = true;
                }
                dynamic_ids.push(id.to_boxed_age_identity());
            }
            UnlockCredential::Passphrase(pass) => {
                let pass_str = pass.as_str()?;
                if pass_str.is_empty() {
                    return Err(Error::new(
                        ErrorCode::EmptyPassphrase,
                        "passphrase must not be empty",
                    ));
                }
                let id = AgeIdentity::from_passphrase(pass_str)?
                    .with_max_scrypt_work_factor(limits.max_scrypt_log_n)?;
                dynamic_ids.push(Box::new(id.clone()));
                native_ids.push(id);
            }
            UnlockCredential::Fido2HmacSecret { .. }
            | UnlockCredential::RecoveryKey(_)
            | UnlockCredential::Custom(_) => {}
        }
    }

    if dynamic_ids.is_empty() {
        return Err(Error::new(
            ErrorCode::NoMatchingCredential,
            "no age-compatible credentials supplied",
        ));
    }
    if has_plugin {
        Ok(AgeIdentityPlan::Dynamic(dynamic_ids))
    } else {
        Ok(AgeIdentityPlan::Native(native_ids))
    }
}

pub(crate) fn export_vcrypt_to_age_stream<R: Read, W: Write>(
    input: R,
    mut output: W,
    unlock_credentials: &[UnlockCredential<'_>],
    export_targets: &[SealTarget<'_>],
    mut opts: ExportToAgeOptions<'_>,
) -> Result<SealReport> {
    let warning = evaluate_seal_policy(
        opts.pqc,
        export_targets
            .iter()
            .filter_map(SealTarget::classical_kind_label),
    )?;
    let (plan, _) = prepare_age_targets(export_targets)?;

    let max_payload = usize::try_from(opts.decrypt.limits.max_payload_bytes).unwrap_or(usize::MAX);
    let initial_cap = opts
        .decrypt
        .known_ciphertext_bytes
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(STREAM_BUF_LEN);
    let open_inputs = OpenInputs {
        limits: &opts.decrypt.limits,
        pqc: opts.decrypt.pqc,
        known_ciphertext_bytes: opts.decrypt.known_ciphertext_bytes,
        cancel: opts.decrypt.cancel,
        progress: opts.decrypt.progress.take(),
    };

    match plan {
        AgeTargetPlan::Native(recipients) => {
            if opts.armor {
                let armor_writer = ArmorWriter::new(output);
                let mut age_writer = AgeEncryptWriter::new(armor_writer, &recipients)?;
                open_vcrypt_stream(input, &mut age_writer, unlock_credentials, open_inputs)?;
                let armor_writer = age_writer.finish_and_get()?;
                let mut inner = armor_writer.finish()?;
                inner.flush()?;
            } else {
                let mut age_writer = AgeEncryptWriter::new(output, &recipients)?;
                open_vcrypt_stream(input, &mut age_writer, unlock_credentials, open_inputs)?;
                let mut inner = age_writer.finish_and_get()?;
                inner.flush()?;
            }
        }
        AgeTargetPlan::Dynamic(recipients) => {
            let mut plaintext = ZeroizingWriteBuf::with_capacity(initial_cap, max_payload);
            open_vcrypt_stream(input, &mut plaintext, unlock_credentials, open_inputs)?;
            let binary = AgeFile::encrypt_with_recipients(&plaintext.inner, &recipients)?;
            if opts.armor {
                let armored = AgeArmor::encode(&binary);
                output.write_all(armored.as_bytes())?;
            } else {
                output.write_all(&binary)?;
            }
            output.flush()?;
        }
    }

    Ok(SealReport {
        format: ContainerFormat::Age,
        cipher: None,
        chunk_size_bytes: None,
        classical_warning: warning,
    })
}

fn to_age_read_options(limits: &OpenLimits) -> AgeReadOptions {
    AgeReadOptions::new()
        .with_max_header_bytes(limits.max_header_bytes)
        .with_max_stanzas(limits.max_slots)
        .with_max_stanza_body_bytes(limits.max_slot_body_bytes)
        .with_max_payload_bytes(usize::try_from(limits.max_payload_bytes).unwrap_or(usize::MAX))
}

fn map_age_inspection(
    inspected: &neotales_age::HeaderInspection,
) -> (PqcAssessment, Vec<String>, Vec<SlotSummary>) {
    let mut classical_kinds = Vec::new();
    let mut slots = Vec::with_capacity(inspected.stanza_types.len());

    for st in &inspected.stanza_types {
        let slot_kind = match st.as_str() {
            "mlkem768x25519" => SlotKind::AgeMlKem768X25519,
            "X25519" => {
                classical_kinds.push("age-x25519".to_owned());
                SlotKind::AgeX25519
            }
            "ssh-ed25519" => {
                classical_kinds.push("ssh-ed25519".to_owned());
                SlotKind::SshEd25519
            }
            "ssh-rsa" => {
                classical_kinds.push("ssh-rsa".to_owned());
                SlotKind::SshRsa
            }
            "scrypt" => SlotKind::PassphraseScrypt,
            "p256tagv2" | "p256tag" | "piv-p256" => {
                classical_kinds.push(st.clone());
                SlotKind::YubiKeyPivTagV2
            }
            "mlkem768p256tagv2" | "mlkem768p256tag" => SlotKind::YubiKeyPivTagV2,
            _ => SlotKind::Unknown(0),
        };
        slots.push(SlotSummary {
            slot_kind,
            advisory_pq_safe: matches!(
                st.as_str(),
                "mlkem768x25519" | "mlkem768p256tagv2" | "mlkem768p256tag" | "scrypt"
            ),
            body_len: 0,
            stanza_type: Some(st.clone()),
            key_id: None,
            note: None,
        });
    }

    let assessment = match inspected.post_quantum {
        PostQuantumStatus::Yes => PqcAssessment::PostQuantum,
        PostQuantumStatus::No => PqcAssessment::ClassicalOnly,
        PostQuantumStatus::Unknown | _ => PqcAssessment::Unknown,
    };

    (assessment, classical_kinds, slots)
}

fn read_age_header_prefix<R: BufRead>(input: &mut R, max_header_bytes: usize) -> Result<Vec<u8>> {
    let mut header = Vec::with_capacity(512);
    let mut line_start = 0usize;

    loop {
        let avail = match input.fill_buf() {
            Ok([]) => {
                return Err(Error::new(
                    ErrorCode::Truncated,
                    "truncated .age header before footer",
                ));
            }
            Ok(buf) => buf,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        };

        let newline_pos = avail.iter().position(|&b| b == b'\n');
        let take = newline_pos.map_or(avail.len(), |p| p + 1);
        if header.len().saturating_add(take) > max_header_bytes {
            return Err(Error::new(
                ErrorCode::HeaderTooLarge,
                ".age header exceeds OpenLimits::max_header_bytes",
            ));
        }
        header.extend_from_slice(&avail[..take]);
        input.consume(take);

        if newline_pos.is_some() {
            let line = &header[line_start..header.len() - 1];
            if line_start == 0 && !header.starts_with(AGE_VERSION_LINE) {
                return Err(Error::new(
                    ErrorCode::InvalidHeader,
                    "invalid .age version line",
                ));
            }
            if line.starts_with(b"--- ") {
                return Ok(header);
            }
            line_start = header.len();
        }
    }
}

fn copy_with_progress<R: Read, W: Write>(
    input: &mut R,
    output: &mut W,
    cancel: Option<&CancelFlag>,
    progress: &mut Option<&mut dyn FnMut(ProgressEvent)>,
) -> Result<()> {
    let mut buf = Zeroizing::new(vec![0u8; STREAM_BUF_LEN]);
    let mut total: u64 = 0;
    loop {
        if let Some(flag) = cancel {
            flag.check()?;
        }
        let n = match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        };
        output.write_all(&buf[..n])?;
        buf[..n].zeroize();
        total = total.saturating_add(u64::try_from(n).unwrap_or(0));
        if let Some(cb) = progress {
            cb(ProgressEvent::Bytes(total));
        }
    }
    Ok(())
}

fn read_bounded<R: Read>(input: &mut R, out: &mut Vec<u8>, max_bytes: usize) -> Result<()> {
    let mut buf = vec![0u8; STREAM_BUF_LEN];
    loop {
        let n = match input.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        };
        let next = out
            .len()
            .checked_add(n)
            .ok_or_else(|| Error::new(ErrorCode::LimitExceeded, "input size overflow"))?;
        if next > max_bytes {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "input exceeds configured size limit",
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
}
