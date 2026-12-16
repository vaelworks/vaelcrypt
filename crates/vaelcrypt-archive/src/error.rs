//! Error types and stable numeric/string error codes for `vaelcrypt-archive`.

#![forbid(unsafe_code)]

use std::{error, fmt, io};

/// Crate-wide result type.
pub type Result<T> = std::result::Result<T, Error>;

/// Stable programmatic error classification suitable for FFI and CLI mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u32)]
#[non_exhaustive]
pub enum ErrorCode {
    /// Destination path already exists (including a dangling symlink).
    OutputExists = 1,
    /// Private output staging is not enabled or supported on this platform/build.
    PrivateOutputUnsupported = 2,
    /// Filesystem does not support unlinked private output.
    UnnamedOutputFilesystem = 3,
    /// Linux procfs is unavailable or failed descriptor verification.
    UnnamedOutputProcfs = 4,
    /// Destination parent or ancestor directory failed privacy/ownership/link checks.
    UntrustedParent = 5,
    /// macOS APFS or ACL validation failed.
    MacDestination = 6,
    /// Windows NTFS or DACL validation failed.
    WindowsDestination = 7,
    /// Reviewed output parent changed before publication.
    ReviewedOutputChanged = 8,
    /// Destination is inside an excluded library or failed library boundary checks.
    LibraryBoundary = 9,
    /// Destination filesystem is not supported for library output.
    LibraryFilesystemUnsupported = 10,
    /// Archive input, member, or collision was rejected.
    InvalidArchiveInput = 11,
    /// Archive destination path, parent, or volume check failed.
    ArchiveDestination = 12,
    /// Staging directory permissions were insufficient (must grant owner `0700`).
    DirectoryPermissions = 13,
    /// Rollback cleanup failed after a staging error; private residue may remain.
    CleanupFailed = 14,
    /// Archive operation is unsupported on this build or filesystem.
    ArchiveUnsupported = 15,
    /// Archive entry count, depth, byte budget, window log, or concurrency limit exceeded.
    LimitExceeded = 16,
    /// Archive container/compression/TAR stream was malformed, truncated, or unauthenticated.
    InvalidStream = 17,
    /// Encrypted ZIP creation is unsupported in this build or filesystem.
    ZipUnsupported = 18,
    /// Invalid ZIP input file, symlink, non-regular file, or duplicate/non-portable basename.
    ZipInput = 19,
    /// ZIP destination parent or leaf name failed privacy/portability validation.
    ZipDestination = 20,
    /// ZIP encoding failed.
    ZipEncoding = 21,
    /// OS CSPRNG failed while generating ZIP password or staging name.
    RandomUnavailable = 22,
    /// Caller supplied invalid options.
    InvalidInput = 23,
    /// Underlying cryptographic error from `neotales-crypto-file`.
    Crypto = 24,
    /// Underlying filesystem or stream I/O error.
    Io = 25,
}

impl ErrorCode {
    /// Returns the stable machine-readable `"ARCHIVE_E_*"` identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OutputExists => "ARCHIVE_E_OUTPUT_EXISTS",
            Self::PrivateOutputUnsupported => "ARCHIVE_E_PRIVATE_OUTPUT_UNSUPPORTED",
            Self::UnnamedOutputFilesystem => "ARCHIVE_E_UNNAMED_FS",
            Self::UnnamedOutputProcfs => "ARCHIVE_E_UNNAMED_PROCFS",
            Self::UntrustedParent => "ARCHIVE_E_UNTRUSTED_PARENT",
            Self::MacDestination => "ARCHIVE_E_MAC_DESTINATION",
            Self::WindowsDestination => "ARCHIVE_E_WINDOWS_DESTINATION",
            Self::ReviewedOutputChanged => "ARCHIVE_E_REVIEWED_CHANGED",
            Self::LibraryBoundary => "ARCHIVE_E_LIBRARY_BOUNDARY",
            Self::LibraryFilesystemUnsupported => "ARCHIVE_E_LIBRARY_FS_UNSUPPORTED",
            Self::InvalidArchiveInput => "ARCHIVE_E_INVALID_ARCHIVE_INPUT",
            Self::ArchiveDestination => "ARCHIVE_E_ARCHIVE_DESTINATION",
            Self::DirectoryPermissions => "ARCHIVE_E_DIRECTORY_PERMISSIONS",
            Self::CleanupFailed => "ARCHIVE_E_CLEANUP_FAILED",
            Self::ArchiveUnsupported => "ARCHIVE_E_ARCHIVE_UNSUPPORTED",
            Self::LimitExceeded => "ARCHIVE_E_LIMIT_EXCEEDED",
            Self::InvalidStream => "ARCHIVE_E_INVALID_STREAM",
            Self::ZipUnsupported => "ARCHIVE_E_ZIP_UNSUPPORTED",
            Self::ZipInput => "ARCHIVE_E_ZIP_INPUT",
            Self::ZipDestination => "ARCHIVE_E_ZIP_DESTINATION",
            Self::ZipEncoding => "ARCHIVE_E_ZIP_ENCODING",
            Self::RandomUnavailable => "ARCHIVE_E_RANDOM_UNAVAILABLE",
            Self::InvalidInput => "ARCHIVE_E_INVALID_INPUT",
            Self::Crypto => "ARCHIVE_E_CRYPTO",
            Self::Io => "ARCHIVE_E_IO",
        }
    }

    /// Alias for [`Self::as_str`] for FFI/C-ABI callers.
    #[must_use]
    pub const fn code_str(self) -> &'static str {
        self.as_str()
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Library error carrying a stable [`ErrorCode`], non-secret diagnostic text,
/// and an optional cause chain.
#[derive(Debug)]
pub struct Error {
    code: ErrorCode,
    message: &'static str,
    detail: Option<String>,
    source: Option<Box<dyn error::Error + Send + Sync>>,
    cleanup: Option<Box<io::Error>>,
}

impl Error {
    /// Creates an error with a static non-secret message.
    #[must_use]
    pub const fn new(code: ErrorCode, message: &'static str) -> Self {
        Self {
            code,
            message,
            detail: None,
            source: None,
            cleanup: None,
        }
    }

    /// Creates an error with non-secret diagnostic detail.
    #[must_use]
    pub fn with_detail(code: ErrorCode, message: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            message,
            detail: Some(detail.into()),
            source: None,
            cleanup: None,
        }
    }

    /// Creates an error preserving an underlying `source` error.
    #[must_use]
    pub fn with_source(
        code: ErrorCode,
        message: &'static str,
        source: impl error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            code,
            message,
            detail: None,
            source: Some(Box::new(source)),
            cleanup: None,
        }
    }

    /// Wraps a primary error and a cleanup I/O error into [`ErrorCode::CleanupFailed`].
    #[must_use]
    pub fn cleanup_failed(primary: Self, cleanup: io::Error) -> Self {
        Self {
            code: ErrorCode::CleanupFailed,
            message: "staging cleanup failed after primary error; private residue may remain",
            detail: Some(format!("cleanup_kind={:?}", cleanup.kind())),
            source: Some(Box::new(primary)),
            cleanup: Some(Box::new(cleanup)),
        }
    }

    /// Returns the programmatic [`ErrorCode`].
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    /// Returns the static summary message.
    #[must_use]
    pub const fn message(&self) -> &'static str {
        self.message
    }

    /// Returns optional non-secret diagnostic detail.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    /// Returns the underlying [`neotales_crypto_file::Error`] when `self.code() == ErrorCode::Crypto`
    /// or when wrapped in a cleanup failure.
    #[must_use]
    pub fn crypto_error(&self) -> Option<&neotales_crypto_file::Error> {
        let mut cur: Option<&(dyn error::Error + 'static)> = self.source.as_deref().map(|s| s as _);
        while let Some(err) = cur {
            if let Some(crypto) = err.downcast_ref::<neotales_crypto_file::Error>() {
                return Some(crypto);
            }
            cur = err.source();
        }
        None
    }

    /// Returns the underlying [`io::Error`] if `source()` is an I/O error.
    #[must_use]
    pub fn io_error(&self) -> Option<&io::Error> {
        self.source
            .as_deref()
            .and_then(|s| s.downcast_ref::<io::Error>())
    }

    /// Returns the primary error when `self.code() == ErrorCode::CleanupFailed`.
    #[must_use]
    pub fn primary_error(&self) -> Option<&Self> {
        if self.code == ErrorCode::CleanupFailed {
            self.source
                .as_deref()
                .and_then(|s| s.downcast_ref::<Self>())
        } else {
            None
        }
    }

    /// Returns the cleanup I/O error when `self.code() == ErrorCode::CleanupFailed`.
    #[must_use]
    pub fn cleanup_error(&self) -> Option<&io::Error> {
        self.cleanup.as_deref()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)?;
        if let Some(detail) = &self.detail {
            write!(f, " ({detail})")?;
        }
        Ok(())
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|src| src as &(dyn error::Error + 'static))
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::with_source(ErrorCode::Io, "I/O operation failed", err)
    }
}

impl From<neotales_crypto_file::Error> for Error {
    fn from(err: neotales_crypto_file::Error) -> Self {
        Self::with_source(
            ErrorCode::Crypto,
            "cryptographic stream operation failed",
            err,
        )
    }
}
