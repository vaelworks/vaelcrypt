//! Staging and streaming writer for `WinZip` AES-256 AE-2 export.

#![forbid(unsafe_code)]

use std::{
    collections::HashSet,
    fmt::Write as _,
    fs::File,
    io::{self, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use neotales_crypto_file::{
    CancelFlag, ContainerFormat, EncryptOptions, Error as CryptoError,
    ErrorCode as CryptoErrorCode, PqcEnforcement, PqcPolicy, ProgressEvent, Recipient, SealReport,
    SealTarget, SecretBytes, seal_stream,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
use zip::{AesMode, CompressionMethod, ZipWriter, write::SimpleFileOptions};

use super::{ZipExportOptions, ZipExportReport, ZipHandoff};
use crate::{
    error::{Error, ErrorCode, Result},
    platform::platform_tree::{self, Destination},
};

const ARCHIVE: &str = "archive.zip";
const MAX_RECIPIENTS: usize = 128;

pub(super) fn create(
    inputs: &[PathBuf],
    destination: &Path,
    handoff: ZipHandoff<'_>,
    options: ZipExportOptions<'_>,
) -> Result<ZipExportReport> {
    create_to(
        inputs,
        || {
            Destination::open(destination).map_err(|error| match error.code() {
                ErrorCode::OutputExists => error,
                ErrorCode::ArchiveUnsupported => Error::new(
                    ErrorCode::ZipUnsupported,
                    "encrypted ZIP creation is unavailable in this build or on this filesystem",
                ),
                _ => Error::new(
                    ErrorCode::ZipDestination,
                    "ZIP output needs a new portable directory name under an existing private parent and stable, link-free ancestors on a supported local filesystem",
                ),
            })
        },
        handoff,
        options,
        &|_| Ok(()),
        false,
    )
}

#[allow(clippy::too_many_lines)]
pub(super) fn create_to(
    inputs: &[PathBuf],
    destination: impl FnOnce() -> Result<Destination>,
    mut handoff: ZipHandoff<'_>,
    mut options: ZipExportOptions<'_>,
    check: &dyn Fn(&[File]) -> Result<()>,
    verified_inputs: bool,
) -> Result<ZipExportReport> {
    if let Some(cb) = &mut options.progress {
        cb(ProgressEvent::Preparing);
    }
    if let Some(flag) = options.cancel
        && flag.is_cancelled()
    {
        return Err(CryptoError::new(CryptoErrorCode::Cancelled, "operation cancelled").into());
    }

    let names = input_names(inputs)?;
    let recipients_opt = match &mut handoff {
        ZipHandoff::Recipients(recipients) => {
            validate_recipients(recipients, options.pqc)?;
            Some(*recipients)
        }
        ZipHandoff::DisplayPassword => None,
    };

    let destination = destination()?;

    let mut random = Zeroizing::new([0u8; 32]);
    getrandom::fill(random.as_mut()).map_err(|_| {
        Error::new(
            ErrorCode::RandomUnavailable,
            "could not generate a ZIP password",
        )
    })?;
    let mut encoded = Zeroizing::new([0u8; 43]);
    let len = URL_SAFE_NO_PAD
        .encode_slice(&random[..], &mut encoded[..])
        .map_err(|_| {
            Error::new(
                ErrorCode::RandomUnavailable,
                "could not encode generated ZIP password",
            )
        })?;
    drop(random);
    let password = std::str::from_utf8(&encoded[..len]).map_err(|_| {
        Error::new(
            ErrorCode::RandomUnavailable,
            "generated ZIP password is not valid UTF-8",
        )
    })?;

    let mut seal_report: Option<SealReport> = None;
    let pqc = options.pqc;
    let cancel = options.cancel;
    let mut progress = options.progress;

    let ((), publication) = destination.transaction_checked(
        check,
        |stage| {
            let digest = write_zip(
                stage.create_file(Path::new(ARCHIVE))?,
                inputs,
                &names,
                password,
                cancel,
                &mut progress,
                verified_inputs,
            )?;

            if let Some(recipients) = recipients_opt {
                let file = stage.create_file(Path::new("password.age"))?;
                seal_report = Some(write_password_age(
                    file, &digest, password, recipients, pqc, cancel,
                )?);
            }
            Ok(())
        },
        || Ok(()),
    )?;

    let display_password = if matches!(handoff, ZipHandoff::DisplayPassword) {
        Some(SecretBytes::from_slice(&encoded[..len]))
    } else {
        None
    };

    Ok(ZipExportReport {
        publication,
        seal_report,
        display_password,
    })
}

fn validate_recipients(recipients: &[Recipient], pqc: PqcPolicy) -> Result<()> {
    if recipients.is_empty() {
        return Err(CryptoError::new(
            CryptoErrorCode::NoRecipients,
            "at least one recipient is required",
        )
        .into());
    }
    if recipients.len() > MAX_RECIPIENTS {
        return Err(CryptoError::new(
            CryptoErrorCode::LimitExceeded,
            "recipient count exceeds maximum (128)",
        )
        .into());
    }
    if pqc.enforcement != PqcEnforcement::WarnClassical {
        let classical: Vec<&str> = recipients
            .iter()
            .filter(|r| !r.is_post_quantum())
            .map(|r| r.kind().as_str())
            .collect();
        if !classical.is_empty() {
            return Err(CryptoError::with_detail(
                CryptoErrorCode::PqcPolicyRejected,
                "post-quantum policy rejected classical recipient(s)",
                classical.join(", "),
            )
            .into());
        }
    }
    Ok(())
}

fn write_password_age(
    mut file: File,
    digest: &[u8; 32],
    password: &str,
    recipients: &[Recipient],
    pqc: PqcPolicy,
    cancel: Option<&CancelFlag>,
) -> Result<SealReport> {
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    let mut envelope = Zeroizing::new(Vec::with_capacity(160));
    writeln!(envelope, "vaelcrypt-zip-password-v1")?;
    writeln!(envelope, "sha256:{hex}")?;
    writeln!(envelope, "password:{password}")?;

    let targets: Vec<SealTarget<'_>> = recipients.iter().map(SealTarget::Recipient).collect();
    let report = seal_stream(
        envelope.as_slice(),
        &mut file,
        &targets,
        EncryptOptions {
            format: ContainerFormat::Age,
            armor: false,
            pqc,
            cancel,
            ..EncryptOptions::default()
        },
    )?;
    file.sync_all()?;
    Ok(report)
}

fn input_names(inputs: &[PathBuf]) -> Result<Vec<&str>> {
    let bad_input = || {
        Error::new(
            ErrorCode::ZipInput,
            "ZIP requires stable regular files with distinct portable basenames",
        )
    };
    if !(1..=1024).contains(&inputs.len()) {
        return Err(bad_input());
    }
    let mut seen = HashSet::new();
    inputs
        .iter()
        .map(|path| {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(bad_input)?;
            let stem = name
                .split('.')
                .next()
                .unwrap_or_default()
                .trim_end()
                .to_ascii_uppercase();
            let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                || stem.len() == 4
                    && (stem.starts_with("COM") || stem.starts_with("LPT"))
                    && stem.as_bytes()[3].is_ascii_digit();
            if reserved
                || name.len() > 100
                || !name
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                || name.ends_with([' ', '.'])
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b))
                || !seen.insert(name.to_ascii_lowercase())
            {
                return Err(bad_input());
            }
            Ok(name)
        })
        .collect()
}

struct HashWriter<W>(W, Sha256);

impl<W: Write> Write for HashWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.0.write(buf)?;
        self.1.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn write_zip(
    file: File,
    inputs: &[PathBuf],
    names: &[&str],
    password: &str,
    cancel: Option<&CancelFlag>,
    progress: &mut Option<&mut dyn FnMut(ProgressEvent)>,
    verified_inputs: bool,
) -> Result<[u8; 32]> {
    let output = HashWriter(BufWriter::with_capacity(128 * 1024, file), Sha256::new());
    // Seeking would let the writer switch larger entries to AE-1. This keeps AE-2,
    // zero CRCs, and records sizes in data descriptors and central records.
    let mut zip = ZipWriter::new_stream(output);
    let mut total_bytes: u64 = 0;

    for (input, &name) in inputs.iter().zip(names) {
        if let Some(flag) = cancel
            && flag.is_cancelled()
        {
            return Err(CryptoError::new(CryptoErrorCode::Cancelled, "operation cancelled").into());
        }
        let mut reader = platform_tree::open_regular(input, verified_inputs)?;
        let size = reader.metadata()?.len();
        let options = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .compression_level(Some(1))
            .last_modified_time(zip::DateTime::DEFAULT)
            .unix_permissions(0o600)
            .large_file(size >= (1 << 31))
            .with_aes_encryption(AesMode::Aes256, password);
        zip.start_file(name, options).map_err(zip_error)?;

        let mut remaining = size;
        let mut buf = vec![0u8; 64 * 1024].into_boxed_slice();
        while remaining > 0 {
            if let Some(flag) = cancel
                && flag.is_cancelled()
            {
                return Err(
                    CryptoError::new(CryptoErrorCode::Cancelled, "operation cancelled").into(),
                );
            }
            let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            let n = reader.read(&mut buf[..want])?;
            if n == 0 {
                return Err(Error::new(
                    ErrorCode::ZipInput,
                    "ZIP requires stable regular files with distinct portable basenames",
                ));
            }
            zip.write_all(&buf[..n])?;
            remaining -= n as u64;
            total_bytes = total_bytes.saturating_add(n as u64);
            if let Some(cb) = progress.as_deref_mut() {
                cb(ProgressEvent::Bytes(total_bytes));
            }
        }
        if reader.read(&mut [0u8; 1])? != 0 {
            return Err(Error::new(
                ErrorCode::ZipInput,
                "ZIP requires stable regular files with distinct portable basenames",
            ));
        }
    }

    if let Some(cb) = progress.as_deref_mut() {
        cb(ProgressEvent::Finalizing);
    }
    let HashWriter(mut buf, digest) = zip.finish().map_err(zip_error)?.into_inner();
    buf.flush()?;
    buf.get_ref().sync_all()?;
    Ok(digest.finalize().into())
}

fn zip_error(error: zip::result::ZipError) -> Error {
    match error {
        zip::result::ZipError::Io(error) => error.into(),
        _ => Error::new(ErrorCode::ZipEncoding, "ZIP encoding failed"),
    }
}
