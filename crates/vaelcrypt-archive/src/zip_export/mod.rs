//! Creation-only `WinZip` AES-256 AE-2 interoperability, independent of native TAR+Zstd archives.

#![forbid(unsafe_code)]

use std::{
    fmt,
    path::{Path, PathBuf},
};

use neotales_crypto_file::{
    CancelFlag, PqcPolicy, ProgressEvent, Recipient, SealReport, SecretBytes,
};

use crate::Publication;
#[cfg(not(any(
    target_os = "linux",
    all(
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    )
)))]
use crate::error::Error;
#[cfg(any(
    not(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    )),
    doc
))]
use crate::error::ErrorCode;
use crate::error::Result;

#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    )
))]
mod write;

/// Password handoff mode for [`create_encrypted_zip`].
#[non_exhaustive]
pub enum ZipHandoff<'a> {
    /// Normal mode: encrypt the generated 256-bit password and whole-ZIP SHA-256 digest
    /// into `password.age` (`ContainerFormat::Age`) for 1–128 trusted recipients.
    Recipients(&'a [Recipient]),
    /// Opt-in `--show-password` mode: do not write `password.age`, and return the
    /// generated 43-character URL-safe base64 password in [`ZipExportReport::display_password`].
    DisplayPassword,
}

impl fmt::Debug for ZipHandoff<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Recipients(recipients) => f
                .debug_tuple("Recipients")
                .field(&recipients.len())
                .finish(),
            Self::DisplayPassword => f.write_str("DisplayPassword"),
        }
    }
}

/// Options controlling [`create_encrypted_zip`] and [`create_recipient_zip_to`].
#[derive(Default)]
pub struct ZipExportOptions<'a> {
    /// Post-quantum enforcement and warning policy applied to `password.age` recipients.
    pub pqc: PqcPolicy,
    /// Optional cooperative cancellation flag.
    pub cancel: Option<&'a CancelFlag>,
    /// Optional synchronous progress observer (never receives the ZIP password).
    pub progress: Option<&'a mut dyn FnMut(ProgressEvent)>,
}

impl fmt::Debug for ZipExportOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZipExportOptions")
            .field("pqc", &self.pqc)
            .field("has_cancel", &self.cancel.is_some())
            .field("has_progress", &self.progress.is_some())
            .finish()
    }
}

/// Result returned by [`create_encrypted_zip`] and [`create_recipient_zip_to`].
#[non_exhaustive]
#[derive(Debug)]
pub struct ZipExportReport {
    /// Atomic directory publication outcome.
    pub publication: Publication,
    /// Age seal report for `password.age` (`Some` in [`ZipHandoff::Recipients`] mode,
    /// `None` in [`ZipHandoff::DisplayPassword`] mode).
    pub seal_report: Option<SealReport>,
    /// Generated 43-character URL-safe base64 password (`Some` in [`ZipHandoff::DisplayPassword`]
    /// mode, `None` in [`ZipHandoff::Recipients`] mode).
    pub display_password: Option<SecretBytes>,
}

/// Publishes a complete recipient ZIP pair (`archive.zip` + `password.age`) to a retained
/// [`crate::VerifiedCiphertextTarget`].
///
/// # Errors
///
/// Same as [`create_encrypted_zip`], plus target revalidation and library boundary errors.
#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    )
))]
pub fn create_recipient_zip_to(
    inputs: &[PathBuf],
    target: crate::platform::platform_tree::VerifiedCiphertextTarget<'_>,
    recipients: &[Recipient],
    options: ZipExportOptions<'_>,
) -> Result<ZipExportReport> {
    let (destination, check) = target.into_tree();
    write::create_to(
        inputs,
        || Ok(destination),
        ZipHandoff::Recipients(recipients),
        options,
        check.as_ref(),
        true,
    )
}

/// Streams 1–1024 explicit regular files into a flat AES-256 AE-2 ZIP (`archive.zip`),
/// publishing a new directory without replacing any existing path.
///
/// In [`ZipHandoff::Recipients`] mode, also writes `password.age` (`vaelcrypt-zip-password-v1`,
/// `sha256:<hex>`, `password:<43-char-b64url>`) encrypted via `neotales-crypto-file`
/// (`ContainerFormat::Age`), supporting `age1pq1...` as well as classical recipients with
/// [`PqcPolicy`] assessment. In [`ZipHandoff::DisplayPassword`] mode, returns the password
/// inside [`ZipExportReport::display_password`] as [`SecretBytes`].
///
/// # Errors
///
/// Returns [`ErrorCode::ZipUnsupported`] when disabled on this platform/build,
/// [`ErrorCode::ZipInput`] for invalid/duplicate/non-regular/symlink inputs,
/// [`ErrorCode::ZipDestination`] for unsafe or non-portable destinations,
/// [`ErrorCode::OutputExists`] if `destination` already exists,
/// [`ErrorCode::Crypto`] if `neotales-crypto-file` rejects recipients or PQC policy, or
/// [`ErrorCode::ZipEncoding`] / [`ErrorCode::Io`].
pub fn create_encrypted_zip(
    inputs: &[PathBuf],
    destination: &Path,
    handoff: ZipHandoff<'_>,
    options: ZipExportOptions<'_>,
) -> Result<ZipExportReport> {
    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    {
        write::create(inputs, destination, handoff, options)
    }
    #[cfg(not(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    )))]
    {
        let _ = (inputs, destination, handoff, options);
        Err(Error::new(
            ErrorCode::ZipUnsupported,
            "encrypted ZIP creation is unavailable in this build or on this filesystem",
        ))
    }
}
