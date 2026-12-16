//! Encrypted TAR+Zstd archive creation and bounded atomic extraction.
//!
//! Supports both `.vcrypt` v1 (default) and binary `.age` containers via
//! [`neotales_crypto_file`], plus `--flat` mode for regular files without
//! directory recursion.

#![forbid(unsafe_code)]

mod error;
#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    )
))]
mod extract;
mod pack;
pub(crate) mod path;
#[cfg(all(target_os = "linux", test))]
mod tests;

use std::{
    fmt,
    fs::File,
    io,
    path::{Path, PathBuf},
};

use neotales_crypto_file::{
    CancelFlag, CipherPreference, ContainerFormat, DEFAULT_CHUNK_SIZE_BYTES, DecryptOptions,
    EncryptOptions, OpenReport, PqcPolicy, ProgressEvent, SealReport, SealTarget, UnlockCredential,
    seal_stream,
};

use crate::{
    Publication,
    error::{Error, ErrorCode, Result},
    pipe::bounded_pipe,
    platform::private_output::publish_new_ciphertext_file,
};
use error::ArchiveError;

const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_ENTRIES: usize = 8192;
const MAX_FLAT_ENTRIES: usize = 1024;
const MAX_PATH_BYTES: usize = 1024;
const MAX_PATH_DEPTH: usize = 24;

/// Outcome returned by [`create_archive`] and [`create_archive_to`].
#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveCreateReport {
    /// Atomic no-replace publication outcome.
    pub publication: Publication,
    /// Cryptographic sealing report for the underlying container.
    pub seal: SealReport,
}

/// Outcome returned by [`extract_archive`] and [`extract_checked_archive`].
#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArchiveExtractReport {
    /// Atomic no-replace publication outcome.
    pub publication: Publication,
    /// Cryptographic decryption and verification report.
    pub open: OpenReport,
}

/// Options controlling [`create_archive`] and [`create_archive_to`].
pub struct ArchiveOptions<'a> {
    /// Output container format (default: [`ContainerFormat::VcryptV1`]).
    pub format: ContainerFormat,
    /// Emit ASCII-armored `.age` output (valid only when `format == ContainerFormat::Age`).
    pub armor: bool,
    /// Pack only regular non-symlink files by unique portable basename without directory
    /// recursion, rejecting directories, symlinks, and duplicate basenames.
    pub flat: bool,
    /// Payload/slot AEAD cipher preference (for `.vcrypt` v1).
    pub cipher: CipherPreference,
    /// Plaintext chunk size in bytes for `.vcrypt` v1 (`65_536..=4_194_304` power-of-two,
    /// default: `262_144`).
    pub chunk_size_bytes: u32,
    /// Post-quantum enforcement and warning policy.
    pub pqc: PqcPolicy,
    /// Optional cooperative cancellation flag.
    pub cancel: Option<&'a CancelFlag>,
    /// Optional synchronous progress observer.
    pub progress: Option<&'a mut dyn FnMut(ProgressEvent)>,
}

impl Default for ArchiveOptions<'_> {
    fn default() -> Self {
        Self {
            format: ContainerFormat::VcryptV1,
            armor: false,
            flat: false,
            cipher: CipherPreference::Auto,
            chunk_size_bytes: DEFAULT_CHUNK_SIZE_BYTES,
            pqc: PqcPolicy::default(),
            cancel: None,
            progress: None,
        }
    }
}

impl fmt::Debug for ArchiveOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArchiveOptions")
            .field("format", &self.format)
            .field("armor", &self.armor)
            .field("flat", &self.flat)
            .field("cipher", &self.cipher)
            .field("chunk_size_bytes", &self.chunk_size_bytes)
            .field("pqc", &self.pqc)
            .field("has_cancel", &self.cancel.is_some())
            .field("has_progress", &self.progress.is_some())
            .finish()
    }
}

/// Seals regular files and/or directory trees into an encrypted Zstandard-compressed TAR.
///
/// Defaults to `.vcrypt` v1 ([`ContainerFormat::VcryptV1`]); set `options.format = ContainerFormat::Age`
/// for standard `.age` output. When `options.flat` is `true`, only explicit regular non-symlink
/// files are accepted and stored by unique portable basename without directory recursion.
///
/// Publishes atomically without replacing any existing output file.
///
/// # Errors
///
/// Returns [`ErrorCode::OutputExists`] if `destination` already exists,
/// [`ErrorCode::InvalidInput`] for invalid options (such as `armor = true` on `.vcrypt` v1),
/// [`ErrorCode::InvalidArchiveInput`] for empty/duplicate/non-portable inputs, symlinks, or
/// directories in `flat` mode, [`ErrorCode::ArchiveDestination`] if `destination` lies inside
/// a selected directory tree, [`ErrorCode::LimitExceeded`] on budget overruns, or
/// [`ErrorCode::Crypto`] / [`ErrorCode::Io`].
#[allow(
    clippy::missing_panics_doc,
    reason = "seal_report is always set when closure returns Ok"
)]
pub fn create_archive(
    inputs: &[PathBuf],
    destination: &Path,
    targets: &[SealTarget<'_>],
    options: ArchiveOptions<'_>,
) -> Result<ArchiveCreateReport> {
    validate_create_options(&options)?;
    let max_inputs = if options.flat {
        MAX_FLAT_ENTRIES
    } else {
        MAX_ENTRIES
    };
    if inputs.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArchiveInput,
            "at least one input path is required",
        ));
    }
    if inputs.len() > max_inputs {
        return Err(Error::new(ErrorCode::LimitExceeded, "too many inputs"));
    }

    let parent = destination.parent().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidArchiveInput,
            "destination path has no parent directory",
        )
    })?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let parent = parent.canonicalize()?;
    // Strip trailing slashes or `/.` so O_NOFOLLOW still applies to the final root.
    let inputs: Vec<PathBuf> = inputs
        .iter()
        .map(|path| path.components().collect())
        .collect();

    if !options.flat {
        for input in &inputs {
            if input.symlink_metadata()?.is_dir() && parent.starts_with(input.canonicalize()?) {
                return Err(Error::new(
                    ErrorCode::ArchiveDestination,
                    "output is inside a selected tree",
                ));
            }
        }
    }

    let mut seal_report: Option<SealReport> = None;
    let publication = publish_new_ciphertext_file(destination, |output| {
        #[cfg(unix)]
        let staging = output.metadata()?;
        let checks = pack::InputChecks {
            #[cfg(unix)]
            staging: Some(&staging),
            #[cfg(unix)]
            forbidden_parent: None,
            #[cfg(all(windows, feature = "experimental-library-output"))]
            windows_exclusions: None,
            #[cfg(not(any(unix, all(windows, feature = "experimental-library-output"))))]
            _unused: None,
        };
        seal_report = Some(stream_pack_and_seal(
            output, &inputs, &checks, targets, options,
        )?);
        Ok(())
    })?;

    Ok(ArchiveCreateReport {
        publication,
        seal: seal_report.expect("seal report populated on success"),
    })
}

/// Streams an encrypted TAR+Zstd archive to an already verified [`crate::VerifiedCiphertextTarget`].
///
/// # Errors
///
/// Same as [`create_archive`], plus any retained target revalidation or cleanup errors.
#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        any(target_os = "macos", windows)
    )
))]
pub fn create_archive_to(
    inputs: &[PathBuf],
    target: crate::platform::platform_tree::VerifiedCiphertextTarget<'_>,
    targets: &[SealTarget<'_>],
    options: ArchiveOptions<'_>,
) -> Result<ArchiveCreateReport> {
    validate_create_options(&options)?;
    let max_inputs = if options.flat {
        MAX_FLAT_ENTRIES
    } else {
        MAX_ENTRIES
    };
    if inputs.is_empty() || inputs.len() > max_inputs {
        return Err(Error::new(ErrorCode::LimitExceeded, "invalid input count"));
    }

    let inputs: Vec<PathBuf> = inputs
        .iter()
        .map(|path| path.components().collect())
        .collect();
    #[cfg(unix)]
    if !options.flat {
        for path in &inputs {
            if path.symlink_metadata()?.is_dir() {
                let dir = pack::open_input_dir(path).map_err(ArchiveError::into_pack_error)?;
                if target.contains_directory(&dir.into())? {
                    return Err(Error::new(
                        ErrorCode::ArchiveDestination,
                        "output is inside a selected tree",
                    ));
                }
            }
        }
    }
    #[cfg(unix)]
    let parent = target.parent_metadata()?;
    #[cfg(windows)]
    let parent = target.parent_identity()?;

    let (publication, seal) = target.seal_with(|output| {
        #[cfg(unix)]
        let staging = output.metadata()?;
        #[cfg(windows)]
        let staging = crate::platform::platform_tree::windows_file_identity(output)?;
        let checks = pack::InputChecks {
            #[cfg(unix)]
            staging: Some(&staging),
            #[cfg(unix)]
            forbidden_parent: Some(&parent),
            #[cfg(windows)]
            windows_exclusions: Some((&staging, &parent)),
        };
        stream_pack_and_seal(output, &inputs, &checks, targets, options)
    })?;
    Ok(ArchiveCreateReport { publication, seal })
}

fn validate_create_options(options: &ArchiveOptions<'_>) -> Result<()> {
    if options.format == ContainerFormat::VcryptV1 && options.armor {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "ASCII armor is only supported for ContainerFormat::Age",
        ));
    }
    Ok(())
}

fn stream_pack_and_seal(
    output: &mut File,
    inputs: &[PathBuf],
    checks: &pack::InputChecks<'_>,
    targets: &[SealTarget<'_>],
    options: ArchiveOptions<'_>,
) -> Result<SealReport> {
    let (mut writer, reader) = bounded_pipe();
    let flat = options.flat;
    let encrypt_opts = EncryptOptions {
        format: options.format,
        armor: options.armor,
        cipher: options.cipher,
        chunk_size_bytes: options.chunk_size_bytes,
        public_metadata: None,
        pqc: options.pqc,
        known_total_bytes: None,
        limits: None,
        cancel: options.cancel,
        progress: options.progress,
    };

    let (pack_res, seal_res) = std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let res = pack::pack_checked(&mut writer, inputs, checks, flat);
            if res.is_ok() {
                writer.finish();
            } else {
                drop(writer);
            }
            res
        });
        let seal_res = seal_stream(reader, output, targets, encrypt_opts);
        let pack_res = worker.join().unwrap_or_else(|_| {
            Err(ArchiveError::Io(io::Error::other(
                "archive packer panicked",
            )))
        });
        (pack_res, seal_res)
    });

    match (seal_res, pack_res) {
        (Ok(report), Ok(_)) => Ok(report),
        (Err(seal_err), Ok(_)) => Err(seal_err.into()),
        (Ok(_), Err(pack_err)) => Err(pack_err.into_pack_error()),
        (Err(seal_err), Err(pack_err)) => {
            if seal_err.code() == neotales_crypto_file::ErrorCode::Io {
                Err(pack_err.into_pack_error())
            } else {
                Err(seal_err.into())
            }
        }
    }
}

/// Extracts `.vcrypt` v1 or binary `.age` wrapping one Zstandard-compressed TAR into
/// a nonexistent private directory.
///
/// Explicitly rejects ASCII-armored `.age`, raw TAR/Zstd, and ZIP streams.
/// No destination is published until both archive framing and encryption authenticate
/// through EOF.
///
/// # Single-flight concurrency limit
///
/// Only one archive extraction may execute concurrently within the current process
/// (enforced via a process-global non-blocking extraction lock so the ciphertext byte
/// budget and descriptor budget cannot be multiplied by concurrent calls). A second
/// overlapping call immediately fails with [`ErrorCode::LimitExceeded`].
///
/// # Errors
///
/// Returns [`ErrorCode::ArchiveUnsupported`] when disabled on this platform/build or for
/// unsupported container formats (armored `.age`, ZIP, raw TAR), [`ErrorCode::OutputExists`]
/// if `destination` already exists, [`ErrorCode::ArchiveDestination`] if the parent is not
/// private (`0700`) under link-free ancestry, [`ErrorCode::LimitExceeded`] on concurrent
/// extraction attempts or budget overruns, [`ErrorCode::CleanupFailed`] if rollback failed,
/// or [`ErrorCode::Crypto`] / [`ErrorCode::InvalidStream`].
pub fn extract_archive(
    input: impl io::Read,
    destination: &Path,
    credentials: &[UnlockCredential<'_>],
    options: DecryptOptions<'_>,
) -> Result<ArchiveExtractReport> {
    extract_checked_archive(input, destination, credentials, options, &|_| Ok(()))
}

/// Extracts with an additional ancestry check on the retained output parent descriptors
/// before staging and again before commit.
///
/// Shares the process-global single-flight extraction lock documented on
/// [`extract_archive`].
///
/// # Errors
///
/// Same as [`extract_archive`], plus any error returned by `check`.
pub fn extract_checked_archive(
    input: impl io::Read,
    destination: &Path,
    credentials: &[UnlockCredential<'_>],
    options: DecryptOptions<'_>,
    check: &dyn Fn(&[File]) -> Result<()>,
) -> Result<ArchiveExtractReport> {
    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    {
        extract::checked(input, destination, credentials, options, check)
    }
    #[cfg(not(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    )))]
    {
        let _ = (input, destination, credentials, options, check);
        Err(Error::new(
            ErrorCode::ArchiveUnsupported,
            "directory extraction is disabled in this build",
        ))
    }
}
