//! Encryption, decryption, inspection, export-age, archive, extract, and ZIP command handlers.

#![forbid(unsafe_code)]

use std::{
    fmt::Write as _,
    fs::File,
    io::{self, BufReader, Write as _},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use serde::Serialize;
use vaelcrypt::{
    ARCHIVE_OUTPUT_AVAILABLE, ArchiveOptions, CipherPreference, ContainerFormat, DecryptOptions,
    EncryptOptions, Error, ErrorCode, ExportToAgeOptions, HeaderInspection, Identity, OpenLimits,
    OpenReport, PassphraseKdf, PqcPolicy, ProgressEvent, PublicMetadata, RecoveryKey, ScryptParams,
    SealReport, SealTarget, SecretBytes, UnlockCredential, ZipExportOptions, ZipHandoff,
    create_archive, create_encrypted_zip,
    crypto::{
        DEFAULT_CHUNK_SIZE_BYTES, export_to_age_stream, inspect_stream, open_stream, seal_stream,
    },
    decrypt_file, encrypt_file, export_file_to_age, extract_archive, inspect_file,
    write_new_ciphertext_file, write_new_file,
};

use crate::{
    cli::{
        ArchiveArgs, CipherArg, DecryptArgs, EncryptArgs, ExportAgeArgs, ExtractArgs, FormatArg,
        InspectArgs, ZipArgs, ZipCommands,
    },
    commands::{
        CliError, CliResult, default_decrypt_output, default_encrypt_output, default_export_output,
        prompt_confirmed_secret, prompt_recovery_key, prompt_secret, read_identities,
        read_recovery_key_file, report_publication, resolve_targets,
    },
    pqc_ui::{emit_inspect_advisory, emit_open_advisory, emit_seal_warning, resolve_pqc_policy},
    progress::ProgressTracker,
    theme::TerminalStyle,
};

const fn to_container_format(arg: FormatArg) -> ContainerFormat {
    match arg {
        FormatArg::Vcrypt => ContainerFormat::VcryptV1,
        FormatArg::Age => ContainerFormat::Age,
    }
}

const fn to_cipher_pref(arg: Option<CipherArg>) -> CipherPreference {
    match arg {
        None | Some(CipherArg::Auto) => CipherPreference::Auto,
        Some(CipherArg::Aes256Gcm) => CipherPreference::Aes256Gcm,
        Some(CipherArg::ChaCha20Poly1305) => CipherPreference::ChaCha20Poly1305,
    }
}

fn default_passphrase_kdf(format: ContainerFormat) -> PassphraseKdf {
    match format {
        ContainerFormat::Age => PassphraseKdf::Scrypt(ScryptParams::default()),
        _ => PassphraseKdf::default(),
    }
}

/// Runs `vcrypt encrypt`.
#[allow(clippy::too_many_lines)]
pub(crate) fn run_encrypt(
    args: &EncryptArgs,
    db: Option<&Path>,
    style: TerminalStyle,
    quiet: bool,
    no_progress: bool,
) -> CliResult<()> {
    let format = to_container_format(args.format);
    let pqc = resolve_pqc_policy(args.pqc_only, args.no_pq_warn, quiet)?;

    validate_encrypt_options(args, format)?;

    let has_recipients = !args.to.is_empty() || !args.list.is_empty();
    let resolved = if has_recipients {
        Some(resolve_targets(db, &args.to, &args.list, args.no_self)?)
    } else {
        None
    };

    let passphrase = if args.passphrase {
        Some(prompt_confirmed_secret(
            "Passphrase: ",
            "Confirm passphrase: ",
        )?)
    } else {
        None
    };

    let generated_recovery = if args.add_recovery_key {
        Some(RecoveryKey::generate()?)
    } else {
        None
    };

    let file_recovery = args
        .recovery_key_file
        .as_ref()
        .map(|path| read_recovery_key_file(path))
        .transpose()?;

    let mut targets: Vec<SealTarget<'_>> = Vec::new();
    if let Some(res) = &resolved {
        targets.extend(res.seal_targets());
    }
    if let Some(pw) = &passphrase {
        targets.push(SealTarget::Passphrase {
            passphrase: pw,
            kdf: default_passphrase_kdf(format),
        });
    }
    if let Some(rk) = &generated_recovery {
        targets.push(SealTarget::RecoveryKey(rk));
    }
    if let Some(rk) = &file_recovery {
        targets.push(SealTarget::RecoveryKey(rk));
    }

    if targets.is_empty() {
        return Err(Error::new(
            ErrorCode::NoRecipients,
            "at least one target (-r/--to, -g/--list, -p/--passphrase, --add-recovery-key, or --recovery-key-file) is required",
        )
        .into());
    }

    let output = if let Some(path) = &args.output {
        path.clone()
    } else {
        let ext = match args.format {
            FormatArg::Vcrypt => ".vcrypt",
            FormatArg::Age => ".age",
        };
        default_encrypt_output(&args.input, ext)?
    };

    let public_metadata = if args.public_metadata {
        if !quiet {
            style.report(format_args!(
                "public metadata: declared MIME and UTC encryption time are stored unencrypted in the .vcrypt header"
            ));
        }
        Some(PublicMetadata {
            created_unix_secs: Some(PublicMetadata::now_unix_secs()),
            mime_type: Some(args.mime.as_deref().unwrap_or("application/octet-stream")),
        })
    } else {
        None
    };

    let cipher = to_cipher_pref(args.cipher);
    let chunk_size_bytes = args.chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE_BYTES);
    let mut tracker = ProgressTracker::new(style, quiet, no_progress);
    let enabled = tracker.is_enabled();
    let (seal_report, publication) = {
        let mut cb = |event: ProgressEvent| tracker.observe(event);
        let progress = enabled.then_some(&mut cb as &mut dyn FnMut(ProgressEvent));
        run_encrypt_io(
            &args.input,
            &output,
            &targets,
            EncryptOptions {
                format,
                armor: args.armor,
                cipher,
                chunk_size_bytes,
                public_metadata,
                pqc,
                limits: None,
                known_total_bytes: None,
                cancel: None,
                progress,
            },
        )?
    };
    tracker.clear();

    emit_seal_warning(style, pqc, seal_report.classical_warning.as_ref());
    if let Some(rk) = &generated_recovery {
        let encoded = rk.to_bech32m()?;
        let line = encoded.as_str()?;
        let mut stderr = io::stderr().lock();
        writeln!(stderr, "Recovery key (save securely, shown once): {line}")?;
    }
    if let Some(pub_res) = publication {
        report_publication(style, "ciphertext", pub_res);
    }
    Ok(())
}

fn validate_encrypt_options(args: &EncryptArgs, format: ContainerFormat) -> CliResult<()> {
    match format {
        ContainerFormat::VcryptV1 => {
            if args.armor {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "--armor is only valid with --format age",
                )
                .into());
            }
        }
        ContainerFormat::Age => {
            if args.public_metadata || args.mime.is_some() {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "--public-metadata and --mime are only supported with --format vcrypt",
                )
                .into());
            }
            if args.cipher.is_some() {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "--cipher is only supported with --format vcrypt",
                )
                .into());
            }
            if args.chunk_size.is_some() {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "--chunk-size is only supported with --format vcrypt",
                )
                .into());
            }
            if args.add_recovery_key || args.recovery_key_file.is_some() {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "recovery keys are only supported with --format vcrypt",
                )
                .into());
            }
            let has_recipients = !args.to.is_empty() || !args.list.is_empty();
            if has_recipients && args.passphrase {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "--format age cannot mix recipients (-r/--to, -g/--list) with --passphrase",
                )
                .into());
            }
        }
        _ => {
            return Err(
                Error::new(ErrorCode::UnsupportedFormat, "unsupported container format").into(),
            );
        }
    }
    Ok(())
}

struct OwnedUnlockCredentials {
    identities: Vec<Identity>,
    passphrase: Option<SecretBytes>,
    recovery_keys: Vec<RecoveryKey>,
    ssh_prompt_error: Arc<Mutex<Option<String>>>,
}

impl OwnedUnlockCredentials {
    fn collect(
        identity_paths: &[PathBuf],
        prompt_passphrase: bool,
        recovery_key_file: Option<&Path>,
        prompt_recovery: bool,
    ) -> CliResult<Self> {
        let (identities, ssh_prompt_error) = if identity_paths.is_empty() {
            (Vec::new(), Arc::new(Mutex::new(None)))
        } else {
            read_identities(identity_paths)?
        };
        let passphrase = if prompt_passphrase {
            Some(prompt_secret("Passphrase: ")?)
        } else {
            None
        };
        let mut recovery_keys = Vec::new();
        if let Some(path) = recovery_key_file {
            recovery_keys.push(read_recovery_key_file(path)?);
        }
        if prompt_recovery {
            recovery_keys.push(prompt_recovery_key()?);
        }
        if identities.is_empty() && passphrase.is_none() && recovery_keys.is_empty() {
            return Err(Error::new(
                ErrorCode::NoRecipients,
                "at least one unlock credential (-i/--identity, -p/--passphrase, --recovery-key, or --recovery-key-file) is required",
            )
            .into());
        }
        Ok(Self {
            identities,
            passphrase,
            recovery_keys,
            ssh_prompt_error,
        })
    }

    fn map_err(&self, err: CliError) -> CliError {
        if let Ok(mut guard) = self.ssh_prompt_error.lock()
            && let Some(msg) = guard.take()
        {
            return CliError::Message(msg);
        }
        err
    }

    fn as_credentials(&self) -> Vec<UnlockCredential<'_>> {
        let mut creds = Vec::new();
        for id in &self.identities {
            creds.push(UnlockCredential::Identity(id));
        }
        if let Some(pw) = &self.passphrase {
            creds.push(UnlockCredential::Passphrase(pw));
        }
        for rk in &self.recovery_keys {
            creds.push(UnlockCredential::RecoveryKey(rk));
        }
        creds
    }
}

/// Runs `vcrypt decrypt`.
pub(crate) fn run_decrypt(
    args: &DecryptArgs,
    style: TerminalStyle,
    quiet: bool,
    no_progress: bool,
) -> CliResult<()> {
    let pqc = resolve_pqc_policy(args.pqc_only, args.no_pq_warn, quiet)?;
    let owned = OwnedUnlockCredentials::collect(
        &args.identity,
        args.passphrase,
        args.recovery_key_file.as_deref(),
        args.recovery_key,
    )?;
    let creds = owned.as_credentials();

    let output = match &args.output {
        Some(path) => path.clone(),
        None => default_decrypt_output(&args.input)?,
    };

    let mut tracker = ProgressTracker::new(style, quiet, no_progress);
    let enabled = tracker.is_enabled();
    let result = {
        let mut cb = |event: ProgressEvent| tracker.observe(event);
        let progress = enabled.then_some(&mut cb as &mut dyn FnMut(ProgressEvent));
        run_decrypt_io(
            &args.input,
            &output,
            &creds,
            DecryptOptions {
                limits: OpenLimits::default(),
                pqc,
                known_ciphertext_bytes: None,
                cancel: None,
                progress,
            },
        )
    };
    tracker.clear();
    let open_report = result.map_err(|err| owned.map_err(err))?;

    emit_open_advisory(style, pqc, &open_report.pqc);
    Ok(())
}

#[derive(Serialize)]
struct InspectSlotJson<'a> {
    kind: String,
    advisory_pq_safe: bool,
    body_len: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    stanza_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'a str>,
}

#[derive(Serialize)]
struct InspectMetadataJson<'a> {
    unverified: bool,
    created_unix_secs: Option<u64>,
    mime_type: Option<&'a str>,
}

#[derive(Serialize)]
struct InspectJson<'a> {
    format: &'static str,
    version: u8,
    armored: bool,
    cipher: Option<&'static str>,
    chunk_size_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_id_hex: Option<String>,
    pqc_assessment: &'static str,
    slot_count: usize,
    slots: Vec<InspectSlotJson<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_metadata: Option<InspectMetadataJson<'a>>,
}

/// Runs `vcrypt inspect`.
pub(crate) fn run_inspect(args: &InspectArgs, style: TerminalStyle, quiet: bool) -> CliResult<()> {
    let policy = resolve_pqc_policy(false, false, quiet)?;
    let inspection: HeaderInspection = if args.input == Path::new("-") {
        inspect_stream(io::stdin().lock(), &OpenLimits::default())?
    } else {
        inspect_file(&args.input, &OpenLimits::default())?
    };

    emit_inspect_advisory(style, policy, inspection.pqc_assessment, &inspection.slots);

    let format_str = match inspection.format {
        ContainerFormat::VcryptV1 => "vcrypt-v1",
        ContainerFormat::Age => "age",
        _ => "unknown",
    };
    let pqc_str = match inspection.pqc_assessment {
        vaelcrypt::PqcAssessment::PostQuantum => "post-quantum",
        vaelcrypt::PqcAssessment::MixedClassical => "mixed-classical",
        vaelcrypt::PqcAssessment::ClassicalOnly => "classical-only",
        _ => "unknown",
    };

    if args.json {
        return print_inspect_json(&inspection, format_str, pqc_str);
    }
    print_inspect_text(&inspection, format_str, pqc_str)
}

fn print_inspect_json(
    inspection: &HeaderInspection,
    format_str: &'static str,
    pqc_str: &'static str,
) -> CliResult<()> {
    let mut stdout = io::stdout().lock();
    let slots: Vec<InspectSlotJson<'_>> = inspection
        .slots
        .iter()
        .map(|slot| InspectSlotJson {
            kind: slot.slot_kind.to_string(),
            advisory_pq_safe: slot.advisory_pq_safe,
            body_len: slot.body_len,
            stanza_type: slot.stanza_type.as_deref(),
            key_id_hex: slot.key_id.as_ref().map(|id| hex_encode(id)),
            note: slot.note,
        })
        .collect();
    let payload = InspectJson {
        format: format_str,
        version: 1,
        armored: inspection.armored,
        cipher: inspection.cipher.map(vaelcrypt::CipherId::as_str),
        chunk_size_bytes: inspection.chunk_size_bytes,
        file_id_hex: inspection.file_id.as_ref().map(|id| hex_encode(id)),
        pqc_assessment: pqc_str,
        slot_count: slots.len(),
        slots,
        public_metadata: inspection
            .public_metadata
            .as_ref()
            .map(|meta| InspectMetadataJson {
                unverified: true,
                created_unix_secs: meta.created_unix_secs,
                mime_type: meta.mime_type.as_deref(),
            }),
    };
    serde_json::to_writer_pretty(&mut stdout, &payload)
        .map_err(|err| CliError::Message(format!("JSON serialization failed: {err}")))?;
    writeln!(stdout)?;
    Ok(())
}

fn print_inspect_text(
    inspection: &HeaderInspection,
    format_str: &'static str,
    pqc_str: &'static str,
) -> CliResult<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "Declared / unverified (encrypted body not checked)")?;
    writeln!(
        stdout,
        "Format: {format_str} (version 1){}",
        if inspection.armored { " [armored]" } else { "" }
    )?;
    if let Some(cipher) = inspection.cipher {
        writeln!(stdout, "Cipher: {}", cipher.as_str())?;
    }
    if let Some(chunk_size) = inspection.chunk_size_bytes {
        writeln!(stdout, "Chunk size: {chunk_size} bytes")?;
    }
    if let Some(file_id) = inspection.file_id {
        writeln!(stdout, "File ID: {}", hex_encode(&file_id))?;
    }
    writeln!(stdout, "Post-quantum status: {pqc_str}")?;
    writeln!(stdout, "Key slots ({}):", inspection.slots.len())?;
    for (idx, slot) in inspection.slots.iter().enumerate() {
        let pq_tag = if slot.advisory_pq_safe {
            "post-quantum"
        } else {
            "classical"
        };
        write!(stdout, "  [{idx}] {} ({pq_tag})", slot.slot_kind)?;
        if let Some(stanza) = &slot.stanza_type {
            write!(stdout, " stanza={stanza}")?;
        }
        if let Some(key_id) = &slot.key_id {
            write!(stdout, " key_id={}", hex_encode(key_id))?;
        }
        if let Some(note) = slot.note {
            write!(stdout, " — {note}")?;
        }
        writeln!(stdout)?;
    }
    if let Some(meta) = &inspection.public_metadata {
        writeln!(stdout, "Public metadata (declared / unverified):")?;
        if let Some(mime) = &meta.mime_type {
            writeln!(stdout, "  MIME: {mime}")?;
        }
        if let Some(ts) = meta.created_unix_secs {
            writeln!(stdout, "  Created (Unix UTC): {ts}")?;
        }
    }
    Ok(())
}

/// Runs `vcrypt export-age`.
pub(crate) fn run_export_age(
    args: &ExportAgeArgs,
    db: Option<&Path>,
    style: TerminalStyle,
    quiet: bool,
    no_progress: bool,
) -> CliResult<()> {
    let pqc = resolve_pqc_policy(args.pqc_only, args.no_pq_warn, quiet)?;
    let has_recipients = !args.to.is_empty() || !args.list.is_empty();
    if has_recipients && args.export_passphrase {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "export-age cannot mix export recipients (-r/--to, -g/--list) with --export-passphrase",
        )
        .into());
    }
    if !has_recipients && !args.export_passphrase {
        return Err(Error::new(
            ErrorCode::NoRecipients,
            "export-age requires export targets (-r/--to, -g/--list) or --export-passphrase",
        )
        .into());
    }

    let owned = OwnedUnlockCredentials::collect(
        &args.identity,
        args.passphrase,
        args.recovery_key_file.as_deref(),
        args.recovery_key,
    )?;
    let creds = owned.as_credentials();

    let resolved = if has_recipients {
        Some(resolve_targets(db, &args.to, &args.list, args.no_self)?)
    } else {
        None
    };
    let export_pw = if args.export_passphrase {
        Some(prompt_confirmed_secret(
            "New export passphrase: ",
            "Confirm new export passphrase: ",
        )?)
    } else {
        None
    };

    let mut targets: Vec<SealTarget<'_>> = Vec::new();
    if let Some(res) = &resolved {
        targets.extend(res.seal_targets());
    }
    if let Some(pw) = &export_pw {
        targets.push(SealTarget::Passphrase {
            passphrase: pw,
            kdf: default_passphrase_kdf(ContainerFormat::Age),
        });
    }

    let output = match &args.output {
        Some(path) => path.clone(),
        None => default_export_output(&args.input)?,
    };
    let mut tracker = ProgressTracker::new(style, quiet, no_progress);
    let enabled = tracker.is_enabled();
    let result = {
        let mut cb = |event: ProgressEvent| tracker.observe(event);
        let progress = enabled.then_some(&mut cb as &mut dyn FnMut(ProgressEvent));
        run_export_io(
            &args.input,
            &output,
            &creds,
            &targets,
            ExportToAgeOptions {
                decrypt: DecryptOptions {
                    limits: OpenLimits::default(),
                    pqc,
                    known_ciphertext_bytes: None,
                    cancel: None,
                    progress,
                },
                armor: args.armor,
                pqc,
            },
        )
    };
    tracker.clear();
    let (seal_report, publication) = result.map_err(|err| owned.map_err(err))?;

    emit_seal_warning(style, pqc, seal_report.classical_warning.as_ref());
    if let Some(pub_res) = publication {
        report_publication(style, "exported .age file", pub_res);
    }
    Ok(())
}

/// Runs `vcrypt archive`.
pub(crate) fn run_archive(
    args: &ArchiveArgs,
    db: Option<&Path>,
    style: TerminalStyle,
    quiet: bool,
    no_progress: bool,
) -> CliResult<()> {
    let format = to_container_format(args.format);
    let pqc = resolve_pqc_policy(args.pqc_only, args.no_pq_warn, quiet)?;

    match format {
        ContainerFormat::VcryptV1 => {
            if args.armor {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "--armor is only valid with --format age",
                )
                .into());
            }
        }
        ContainerFormat::Age => {
            if args.cipher.is_some() {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "--cipher is only supported with --format vcrypt",
                )
                .into());
            }
            if args.chunk_size.is_some() {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "--chunk-size is only supported with --format vcrypt",
                )
                .into());
            }
            if (!args.to.is_empty() || !args.list.is_empty()) && args.passphrase {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "--format age cannot mix recipients (-r/--to, -g/--list) with --passphrase",
                )
                .into());
            }
        }
        _ => {
            return Err(
                Error::new(ErrorCode::UnsupportedFormat, "unsupported container format").into(),
            );
        }
    }

    let has_recipients = !args.to.is_empty() || !args.list.is_empty();
    let resolved = if has_recipients {
        Some(resolve_targets(db, &args.to, &args.list, args.no_self)?)
    } else {
        None
    };
    let passphrase = if args.passphrase {
        Some(prompt_confirmed_secret(
            "Passphrase: ",
            "Confirm passphrase: ",
        )?)
    } else {
        None
    };

    let mut targets: Vec<SealTarget<'_>> = Vec::new();
    if let Some(res) = &resolved {
        targets.extend(res.seal_targets());
    }
    if let Some(pw) = &passphrase {
        targets.push(SealTarget::Passphrase {
            passphrase: pw,
            kdf: default_passphrase_kdf(format),
        });
    }
    if targets.is_empty() {
        return Err(Error::new(
            ErrorCode::NoRecipients,
            "at least one target (-r/--to, -g/--list, or -p/--passphrase) is required",
        )
        .into());
    }

    let cipher = to_cipher_pref(args.cipher);
    let chunk_size_bytes = args.chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE_BYTES);
    let mut tracker = ProgressTracker::new(style, quiet, no_progress);
    let enabled = tracker.is_enabled();
    let archive_report = {
        let mut cb = |event: ProgressEvent| tracker.observe(event);
        let progress = enabled.then_some(&mut cb as &mut dyn FnMut(ProgressEvent));
        let opts = ArchiveOptions {
            format,
            armor: args.armor,
            flat: args.flat,
            cipher,
            chunk_size_bytes,
            pqc,
            cancel: None,
            progress,
        };
        create_archive(&args.paths, &args.output, &targets, opts)?
    };
    tracker.clear();

    emit_seal_warning(style, pqc, archive_report.seal.classical_warning.as_ref());
    report_publication(style, "archive", archive_report.publication);
    Ok(())
}

/// Runs `vcrypt extract`.
pub(crate) fn run_extract(
    args: &ExtractArgs,
    style: TerminalStyle,
    quiet: bool,
    no_progress: bool,
) -> CliResult<()> {
    if !ARCHIVE_OUTPUT_AVAILABLE {
        return Err(Error::new(
            ErrorCode::ArchiveUnsupported,
            "directory extraction is disabled in this build",
        )
        .into());
    }
    let pqc = resolve_pqc_policy(args.pqc_only, args.no_pq_warn, quiet)?;
    let owned = OwnedUnlockCredentials::collect(
        &args.identity,
        args.passphrase,
        args.recovery_key_file.as_deref(),
        args.recovery_key,
    )?;
    let creds = owned.as_credentials();

    let mut tracker = ProgressTracker::new(style, quiet, no_progress);
    let enabled = tracker.is_enabled();
    let result = {
        let mut cb = |event: ProgressEvent| tracker.observe(event);
        let progress = enabled.then_some(&mut cb as &mut dyn FnMut(ProgressEvent));
        let mut known_ciphertext_bytes = None;
        let reader: Box<dyn io::Read> = if args.input == Path::new("-") {
            Box::new(io::stdin().lock())
        } else {
            let file = File::open(&args.input)?;
            let meta = file.metadata()?;
            if !meta.is_file() {
                return Err(Error::new(
                    ErrorCode::InvalidInput,
                    "input path is not a regular file",
                )
                .into());
            }
            known_ciphertext_bytes = Some(meta.len());
            Box::new(BufReader::new(file))
        };
        let opts = DecryptOptions {
            limits: OpenLimits::default(),
            pqc,
            known_ciphertext_bytes,
            cancel: None,
            progress,
        };
        extract_archive(reader, &args.output, &creds, opts)
    };
    tracker.clear();

    let extract_report = match result {
        Ok(ok) => ok,
        Err(err) => {
            let mapped = owned.map_err(err.into());
            if let CliError::Library(ref lib_err) = mapped {
                emit_linux_extract_hints(lib_err, style);
            }
            return Err(mapped);
        }
    };

    emit_open_advisory(style, pqc, &extract_report.open.pqc);
    report_publication(style, "archive", extract_report.publication);
    Ok(())
}

fn emit_linux_extract_hints(err: &Error, style: TerminalStyle) {
    if !cfg!(target_os = "linux") {
        return;
    }
    match err.code() {
        ErrorCode::ArchiveCleanupFailed => {
            style.report(format_args!(
                "private staging may remain; check the requested output's parent once no job is running."
            ));
        }
        ErrorCode::OutputExists => {
            style.report(format_args!("choose an unused output path with -o."));
        }
        ErrorCode::UntrustedDestination => {
            style.report(format_args!(
                "choose a stable private parent (mode 0700) with -o; see 'vcrypt extract --help'."
            ));
        }
        ErrorCode::Io => {
            style.report(format_args!(
                "check parent permissions and free space, or choose another private parent with -o."
            ));
        }
        _ => {}
    }
    style.report(format_args!(
        "once no extraction is running, check the requested output's parent for owner-only .vaelcrypt-stage-* leftovers."
    ));
}

/// Runs `vcrypt zip create`.
pub(crate) fn run_zip(
    args: &ZipArgs,
    db: Option<&Path>,
    style: TerminalStyle,
    quiet: bool,
    no_progress: bool,
) -> CliResult<()> {
    let ZipCommands::Create(create) = &args.command;
    if !ARCHIVE_OUTPUT_AVAILABLE || (create.show_password && !cfg!(target_os = "linux")) {
        return Err(Error::new(
            ErrorCode::ZipError,
            "encrypted ZIP creation is unavailable on this platform or build",
        )
        .into());
    }

    let pqc = resolve_pqc_policy(create.pqc_only, create.no_pq_warn, quiet)?;
    let has_recipients = !create.to.is_empty() || !create.list.is_empty();
    if create.show_password && has_recipients {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "--show-password cannot be combined with recipients (-r/--to, -g/--list)",
        )
        .into());
    }
    if !create.show_password && !has_recipients {
        return Err(Error::new(
            ErrorCode::NoRecipients,
            "zip create requires recipients (-r/--to, -g/--list) or --show-password",
        )
        .into());
    }

    if create.show_password {
        return run_zip_show_password(create, style, quiet, no_progress, pqc);
    }

    let resolved = resolve_targets(db, &create.to, &create.list, create.no_self)?;
    let mut tracker = ProgressTracker::new(style, quiet, no_progress);
    let enabled = tracker.is_enabled();
    let report = {
        let mut cb = |event: ProgressEvent| tracker.observe(event);
        let progress = enabled.then_some(&mut cb as &mut dyn FnMut(ProgressEvent));
        let opts = ZipExportOptions {
            pqc,
            cancel: None,
            progress,
        };
        create_encrypted_zip(
            &create.files,
            &create.output,
            ZipHandoff::Recipients(&resolved.recipients),
            opts,
        )?
    };
    tracker.clear();

    if let Some(seal) = &report.seal_report {
        emit_seal_warning(style, pqc, seal.classical_warning.as_ref());
    }
    report_publication(style, "ZIP bundle", report.publication);
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_zip_show_password(
    create: &crate::cli::ZipCreateArgs,
    style: TerminalStyle,
    quiet: bool,
    no_progress: bool,
    pqc: PqcPolicy,
) -> CliResult<()> {
    use std::fs::OpenOptions;

    use crate::secure_terminal::is_foreground_tty;

    let mut tty = OpenOptions::new()
        .write(true)
        .open("/dev/tty")
        .map_err(|_| {
            CliError::Message(
                "--show-password requires a foreground controlling terminal (/dev/tty)".to_owned(),
            )
        })?;
    if !is_foreground_tty(&tty) {
        return Err(CliError::Message(
            "--show-password requires a foreground controlling terminal".to_owned(),
        ));
    }

    let mut tracker = ProgressTracker::new(style, quiet, no_progress);
    let enabled = tracker.is_enabled();
    let report = {
        let mut cb = |event: ProgressEvent| tracker.observe(event);
        let progress = enabled.then_some(&mut cb as &mut dyn FnMut(ProgressEvent));
        let opts = ZipExportOptions {
            pqc,
            cancel: None,
            progress,
        };
        create_encrypted_zip(
            &create.files,
            &create.output,
            ZipHandoff::DisplayPassword,
            opts,
        )?
    };
    tracker.clear();

    if !is_foreground_tty(&tty) {
        return Err(CliError::Message(
            "controlling terminal is no longer in the foreground; ZIP created without displaying password".to_owned(),
        ));
    }
    if let Some(password) = &report.display_password {
        let pw = password.as_str()?;
        writeln!(
            tty,
            "Anyone who can see or record this terminal can read the ZIP password."
        )?;
        writeln!(tty, "Generated ZIP password: {pw}")?;
        tty.flush()?;
    }
    report_publication(style, "ZIP bundle", report.publication);
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn run_zip_show_password(
    _create: &crate::cli::ZipCreateArgs,
    _style: TerminalStyle,
    _quiet: bool,
    _no_progress: bool,
    _pqc: PqcPolicy,
) -> CliResult<()> {
    Err(Error::new(
        ErrorCode::ZipError,
        "--show-password is only supported on Linux",
    )
    .into())
}

fn run_encrypt_io(
    input: &Path,
    output: &Path,
    targets: &[SealTarget<'_>],
    opts: EncryptOptions<'_>,
) -> CliResult<(SealReport, Option<vaelcrypt::Publication>)> {
    let stdin_input = input == Path::new("-");
    let stdout_output = output == Path::new("-");
    if !stdin_input && !stdout_output {
        let report = encrypt_file(input, output, targets, opts)?;
        return Ok((report.seal, Some(report.publication)));
    }
    if stdin_input && stdout_output {
        let report = seal_stream(io::stdin().lock(), io::stdout().lock(), targets, opts)?;
        return Ok((report, None));
    }
    if stdin_input {
        let mut seal_report: Option<SealReport> = None;
        write_new_ciphertext_file(output, |out_file| {
            seal_report = Some(
                seal_stream(io::stdin().lock(), out_file, targets, opts)
                    .map_err(vaelcrypt::archive::Error::from)?,
            );
            Ok(())
        })?;
        return Ok((seal_report.expect("seal report populated"), None));
    }
    let (in_file, known_bytes) = open_regular_file(input)?;
    let mut opts = opts;
    opts.known_total_bytes = opts.known_total_bytes.or(Some(known_bytes));
    let report = seal_stream(BufReader::new(in_file), io::stdout().lock(), targets, opts)?;
    Ok((report, None))
}

fn run_decrypt_io(
    input: &Path,
    output: &Path,
    creds: &[UnlockCredential<'_>],
    opts: DecryptOptions<'_>,
) -> CliResult<OpenReport> {
    let stdin_input = input == Path::new("-");
    let stdout_output = output == Path::new("-");
    if !stdin_input && !stdout_output {
        return Ok(decrypt_file(input, output, creds, opts)?.open);
    }
    if stdin_input && stdout_output {
        return Ok(open_stream(
            io::stdin().lock(),
            io::stdout().lock(),
            creds,
            opts,
        )?);
    }
    if stdin_input {
        let mut open_report: Option<OpenReport> = None;
        write_new_file(output, |out_file| {
            open_report = Some(
                open_stream(io::stdin().lock(), out_file, creds, opts)
                    .map_err(vaelcrypt::archive::Error::from)?,
            );
            Ok(())
        })?;
        return Ok(open_report.expect("open report populated"));
    }
    let (in_file, known_bytes) = open_regular_file(input)?;
    let mut opts = opts;
    opts.known_ciphertext_bytes = opts.known_ciphertext_bytes.or(Some(known_bytes));
    Ok(open_stream(
        BufReader::new(in_file),
        io::stdout().lock(),
        creds,
        opts,
    )?)
}

fn run_export_io(
    input: &Path,
    output: &Path,
    creds: &[UnlockCredential<'_>],
    targets: &[SealTarget<'_>],
    opts: ExportToAgeOptions<'_>,
) -> CliResult<(SealReport, Option<vaelcrypt::Publication>)> {
    let stdin_input = input == Path::new("-");
    let stdout_output = output == Path::new("-");
    if !stdin_input && !stdout_output {
        let report = export_file_to_age(input, output, creds, targets, opts)?;
        return Ok((report.seal, Some(report.publication)));
    }
    if stdin_input && stdout_output {
        let report = export_to_age_stream(
            io::stdin().lock(),
            io::stdout().lock(),
            creds,
            targets,
            opts,
        )?;
        return Ok((report, None));
    }
    if stdin_input {
        let mut seal_report: Option<SealReport> = None;
        write_new_ciphertext_file(output, |out_file| {
            seal_report = Some(
                export_to_age_stream(io::stdin().lock(), out_file, creds, targets, opts)
                    .map_err(vaelcrypt::archive::Error::from)?,
            );
            Ok(())
        })?;
        return Ok((seal_report.expect("seal report populated"), None));
    }
    let (in_file, known_bytes) = open_regular_file(input)?;
    let mut opts = opts;
    opts.decrypt.known_ciphertext_bytes = opts.decrypt.known_ciphertext_bytes.or(Some(known_bytes));
    let report = export_to_age_stream(
        BufReader::new(in_file),
        io::stdout().lock(),
        creds,
        targets,
        opts,
    )?;
    Ok((report, None))
}

fn open_regular_file(path: &Path) -> CliResult<(File, u64)> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(Error::new(ErrorCode::InvalidInput, "input path is not a regular file").into());
    }
    Ok((file, meta.len()))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}
