//! Unified error types and stable `"VCRYPT_E_*"` error codes for the `vaelcrypt` facade.

use std::{error, fmt, io};

use neotales_crypto_file::ErrorCode as CryptoCode;
use vaelcrypt_archive::ErrorCode as ArchiveCode;
use vaelcrypt_keybook::ErrorCode as KeybookCode;

/// Crate-wide result type.
pub type Result<T> = std::result::Result<T, Error>;

/// Stable programmatic error classification suitable for FFI and CLI callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u32)]
#[non_exhaustive]
pub enum ErrorCode {
    /// Caller supplied an invalid argument, option, or malformed key text.
    InvalidInput = 1,
    /// No recipient or identity was provided.
    NoRecipients = 2,
    /// A passphrase was empty.
    EmptyPassphrase = 3,
    /// Post-quantum enforcement rejected a classical recipient, identity, or file.
    PqcPolicyRejected = 4,
    /// Unrecognized or unsupported container format or version.
    UnsupportedFormat = 5,
    /// Unrecognized or disallowed cipher or KDF algorithm for the active profile.
    UnsupportedCipher = 6,
    /// Container header exceeded `OpenLimits::max_header_bytes`.
    HeaderTooLarge = 7,
    /// Malformed container header or framing violation.
    InvalidHeader = 8,
    /// Header MAC verification failed (`.age`).
    InvalidMac = 9,
    /// Header `confirm_mac` verification failed (`.vcrypt` v1 key commitment mismatch).
    KeyCommitmentMismatch = 10,
    /// Payload AEAD tag or slot authentication failed.
    AuthenticationFailed = 11,
    /// Input stream ended unexpectedly before completion.
    Truncated = 12,
    /// Unexpected bytes followed an authenticated final chunk.
    TrailingData = 13,
    /// A configured resource or archive limit was exceeded.
    LimitExceeded = 14,
    /// KDF parameters were out of bounds or disallowed by policy.
    KdfParametersRejected = 15,
    /// None of the supplied credentials unlocked any slot or stanza.
    NoMatchingCredential = 16,
    /// Encrypted OpenSSH private key exceeded the 64-round bcrypt `DoS` cap.
    SshWorkFactorExceeded = 17,
    /// A passphrase or PIN is required to unlock an identity or slot.
    PassphraseMissing = 18,
    /// Required external age plugin binary could not be executed.
    MissingPlugin = 19,
    /// Operation was aborted via [`crate::CancelFlag`].
    Cancelled = 20,
    /// Operating-system CSPRNG failed.
    RandomUnavailable = 21,
    /// Underlying cryptographic primitive rejected inputs or failed unexpectedly.
    CryptoFailure = 22,
    /// FIPS 140-3 mode was requested/compiled but could not be verified at runtime.
    FipsModeUnavailable = 23,
    /// Contact, group, or remote account identifier is malformed or reserved.
    InvalidName = 24,
    /// Requested contact, group, key, or member does not exist.
    NotFound = 25,
    /// Contact, group, or key already exists.
    AlreadyExists = 26,
    /// Cannot remove the last remaining key from a local contact.
    CannotRemoveLastKey = 27,
    /// Group membership would introduce a cycle.
    GroupCycle = 28,
    /// Selected group resolved to zero recipients.
    EmptyGroup = 29,
    /// Keybook review state changed before the checked write completed.
    StaleState = 30,
    /// Proposal was created by a different [`crate::Keybook`] instance.
    WrongKeybook = 31,
    /// Keybook directory, database, or sidecar permissions are not private.
    KeybookNotPrivate = 32,
    /// Database schema or application ID does not match a recognized Vaelcrypt keybook.
    SchemaMismatch = 33,
    /// `SQLite` database is locked or busy.
    DatabaseBusy = 34,
    /// `SQLite` operation failed.
    DatabaseFailure = 35,
    /// Remote forge HTTP request failed.
    RemoteRequest = 36,
    /// Remote forge returned an unexpected HTTP status, redirect, or oversized body.
    RemoteResponse = 37,
    /// Remote forge response was empty, non-UTF-8, or contained malformed keys.
    RemoteInvalidKeys = 38,
    /// Remote forge returned only unsupported SSH key types.
    RemoteUnsupported = 39,
    /// Sender or appearance settings read/write/validation error.
    SettingsError = 40,
    /// Destination path already exists (including a dangling symlink).
    OutputExists = 41,
    /// Private output staging is not enabled or supported on this platform/build.
    PrivateOutputUnsupported = 42,
    /// Destination parent or ancestor directory failed privacy/ownership/link checks.
    UntrustedDestination = 43,
    /// Archive input, member, or collision was rejected.
    ArchiveInvalidInput = 44,
    /// Archive operation or container format is unsupported.
    ArchiveUnsupported = 45,
    /// Archive stream was malformed, truncated, or unauthenticated.
    ArchiveInvalidStream = 46,
    /// Rollback cleanup failed after a staging error; private residue may remain.
    ArchiveCleanupFailed = 47,
    /// Encrypted ZIP export failed or is unsupported.
    ZipError = 48,
    /// Underlying filesystem or stream I/O error.
    Io = 49,
}

impl ErrorCode {
    /// Returns the stable machine-readable `"VCRYPT_E_*"` identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "VCRYPT_E_INVALID_INPUT",
            Self::NoRecipients => "VCRYPT_E_NO_RECIPIENTS",
            Self::EmptyPassphrase => "VCRYPT_E_EMPTY_PASSPHRASE",
            Self::PqcPolicyRejected => "VCRYPT_E_PQC_REQUIRED",
            Self::UnsupportedFormat => "VCRYPT_E_UNSUPPORTED_FORMAT",
            Self::UnsupportedCipher => "VCRYPT_E_UNSUPPORTED_CIPHER",
            Self::HeaderTooLarge => "VCRYPT_E_HEADER_TOO_LARGE",
            Self::InvalidHeader => "VCRYPT_E_INVALID_HEADER",
            Self::InvalidMac => "VCRYPT_E_INVALID_MAC",
            Self::KeyCommitmentMismatch => "VCRYPT_E_COMMITMENT",
            Self::AuthenticationFailed => "VCRYPT_E_AUTH_FAILED",
            Self::Truncated => "VCRYPT_E_TRUNCATED",
            Self::TrailingData => "VCRYPT_E_TRAILING_DATA",
            Self::LimitExceeded => "VCRYPT_E_LIMIT_EXCEEDED",
            Self::KdfParametersRejected => "VCRYPT_E_KDF_PARAMS",
            Self::NoMatchingCredential => "VCRYPT_E_NO_MATCHING_CREDENTIAL",
            Self::SshWorkFactorExceeded => "VCRYPT_E_SSH_WORK_FACTOR",
            Self::PassphraseMissing => "VCRYPT_E_PASSPHRASE_MISSING",
            Self::MissingPlugin => "VCRYPT_E_MISSING_PLUGIN",
            Self::Cancelled => "VCRYPT_E_CANCELLED",
            Self::RandomUnavailable => "VCRYPT_E_RANDOM_UNAVAILABLE",
            Self::CryptoFailure => "VCRYPT_E_CRYPTO_FAILURE",
            Self::FipsModeUnavailable => "VCRYPT_E_FIPS_UNAVAILABLE",
            Self::InvalidName => "VCRYPT_E_INVALID_NAME",
            Self::NotFound => "VCRYPT_E_NOT_FOUND",
            Self::AlreadyExists => "VCRYPT_E_ALREADY_EXISTS",
            Self::CannotRemoveLastKey => "VCRYPT_E_CANNOT_REMOVE_LAST_KEY",
            Self::GroupCycle => "VCRYPT_E_GROUP_CYCLE",
            Self::EmptyGroup => "VCRYPT_E_EMPTY_GROUP",
            Self::StaleState => "VCRYPT_E_STALE_STATE",
            Self::WrongKeybook => "VCRYPT_E_WRONG_KEYBOOK",
            Self::KeybookNotPrivate => "VCRYPT_E_KEYBOOK_NOT_PRIVATE",
            Self::SchemaMismatch => "VCRYPT_E_SCHEMA",
            Self::DatabaseBusy => "VCRYPT_E_DATABASE_BUSY",
            Self::DatabaseFailure => "VCRYPT_E_DATABASE",
            Self::RemoteRequest => "VCRYPT_E_REMOTE_REQUEST",
            Self::RemoteResponse => "VCRYPT_E_REMOTE_RESPONSE",
            Self::RemoteInvalidKeys => "VCRYPT_E_REMOTE_INVALID_KEYS",
            Self::RemoteUnsupported => "VCRYPT_E_REMOTE_UNSUPPORTED",
            Self::SettingsError => "VCRYPT_E_SETTINGS",
            Self::OutputExists => "VCRYPT_E_OUTPUT_EXISTS",
            Self::PrivateOutputUnsupported => "VCRYPT_E_PRIVATE_OUTPUT_UNSUPPORTED",
            Self::UntrustedDestination => "VCRYPT_E_UNTRUSTED_DESTINATION",
            Self::ArchiveInvalidInput => "VCRYPT_E_ARCHIVE_INVALID_INPUT",
            Self::ArchiveUnsupported => "VCRYPT_E_ARCHIVE_UNSUPPORTED",
            Self::ArchiveInvalidStream => "VCRYPT_E_ARCHIVE_INVALID_STREAM",
            Self::ArchiveCleanupFailed => "VCRYPT_E_ARCHIVE_CLEANUP_FAILED",
            Self::ZipError => "VCRYPT_E_ZIP",
            Self::Io => "VCRYPT_E_IO",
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

/// Unified library error carrying a stable [`ErrorCode`], non-secret diagnostic text,
/// and an optional cause chain preserving underlying subsystem errors.
#[derive(Debug)]
pub struct Error {
    code: ErrorCode,
    message: &'static str,
    detail: Option<String>,
    source: Option<Box<dyn error::Error + Send + Sync>>,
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

#[allow(
    clippy::match_same_arms,
    reason = "explicitly enumerate known variants before #[non_exhaustive] fallback"
)]
const fn map_crypto_code(code: CryptoCode) -> ErrorCode {
    match code {
        CryptoCode::InvalidInput => ErrorCode::InvalidInput,
        CryptoCode::NoRecipients => ErrorCode::NoRecipients,
        CryptoCode::EmptyPassphrase => ErrorCode::EmptyPassphrase,
        CryptoCode::PqcPolicyRejected => ErrorCode::PqcPolicyRejected,
        CryptoCode::UnsupportedFormat => ErrorCode::UnsupportedFormat,
        CryptoCode::UnsupportedCipher => ErrorCode::UnsupportedCipher,
        CryptoCode::HeaderTooLarge => ErrorCode::HeaderTooLarge,
        CryptoCode::InvalidHeader => ErrorCode::InvalidHeader,
        CryptoCode::InvalidMac => ErrorCode::InvalidMac,
        CryptoCode::KeyCommitmentMismatch => ErrorCode::KeyCommitmentMismatch,
        CryptoCode::AuthenticationFailed => ErrorCode::AuthenticationFailed,
        CryptoCode::Truncated => ErrorCode::Truncated,
        CryptoCode::TrailingData => ErrorCode::TrailingData,
        CryptoCode::LimitExceeded => ErrorCode::LimitExceeded,
        CryptoCode::KdfParametersRejected => ErrorCode::KdfParametersRejected,
        CryptoCode::NoMatchingCredential => ErrorCode::NoMatchingCredential,
        CryptoCode::SshWorkFactorExceeded => ErrorCode::SshWorkFactorExceeded,
        CryptoCode::PassphraseMissing => ErrorCode::PassphraseMissing,
        CryptoCode::MissingPlugin => ErrorCode::MissingPlugin,
        CryptoCode::Cancelled => ErrorCode::Cancelled,
        CryptoCode::RandomUnavailable => ErrorCode::RandomUnavailable,
        CryptoCode::CryptoFailure => ErrorCode::CryptoFailure,
        CryptoCode::FipsModeUnavailable => ErrorCode::FipsModeUnavailable,
        CryptoCode::Io => ErrorCode::Io,
        _ => ErrorCode::CryptoFailure,
    }
}

impl From<neotales_crypto_file::Error> for Error {
    fn from(err: neotales_crypto_file::Error) -> Self {
        let code = map_crypto_code(err.code());
        let message = err.message();
        let detail = err.detail().map(str::to_owned);
        Self {
            code,
            message,
            detail,
            source: Some(Box::new(err)),
        }
    }
}

impl From<vaelcrypt_keybook::Error> for Error {
    #[allow(
        clippy::match_same_arms,
        reason = "explicitly enumerate known variants before #[non_exhaustive] fallback"
    )]
    fn from(err: vaelcrypt_keybook::Error) -> Self {
        let code = match err.code() {
            KeybookCode::InvalidName => ErrorCode::InvalidName,
            KeybookCode::InvalidKey => ErrorCode::InvalidInput,
            KeybookCode::NotFound => ErrorCode::NotFound,
            KeybookCode::AlreadyExists => ErrorCode::AlreadyExists,
            KeybookCode::NoKeys => ErrorCode::NoRecipients,
            KeybookCode::CannotRemoveLastKey => ErrorCode::CannotRemoveLastKey,
            KeybookCode::GroupCycle => ErrorCode::GroupCycle,
            KeybookCode::EmptyGroup => ErrorCode::EmptyGroup,
            KeybookCode::LimitExceeded => ErrorCode::LimitExceeded,
            KeybookCode::StaleUpdate | KeybookCode::StaleContact | KeybookCode::StaleGroup => {
                ErrorCode::StaleState
            }
            KeybookCode::WrongKeybook => ErrorCode::WrongKeybook,
            KeybookCode::KeybookNotPrivate => ErrorCode::KeybookNotPrivate,
            KeybookCode::SchemaMismatch => ErrorCode::SchemaMismatch,
            KeybookCode::DatabaseBusy => ErrorCode::DatabaseBusy,
            KeybookCode::DatabaseFailure => ErrorCode::DatabaseFailure,
            KeybookCode::RemoteRequest => ErrorCode::RemoteRequest,
            KeybookCode::RemoteResponse => ErrorCode::RemoteResponse,
            KeybookCode::RemoteInvalidKeys => ErrorCode::RemoteInvalidKeys,
            KeybookCode::RemoteUnsupported => ErrorCode::RemoteUnsupported,
            KeybookCode::SenderSettingsRead
            | KeybookCode::SenderSettingsInvalid
            | KeybookCode::SenderSettingsWrite
            | KeybookCode::AppearanceInvalid
            | KeybookCode::AppearanceIo => ErrorCode::SettingsError,
            KeybookCode::Io => ErrorCode::Io,
            _ => ErrorCode::DatabaseFailure,
        };
        let message = err.message();
        let detail = err.detail().map(str::to_owned);
        Self {
            code,
            message,
            detail,
            source: Some(Box::new(err)),
        }
    }
}

impl From<vaelcrypt_archive::Error> for Error {
    #[allow(
        clippy::match_same_arms,
        reason = "explicitly enumerate known variants before #[non_exhaustive] fallback"
    )]
    fn from(err: vaelcrypt_archive::Error) -> Self {
        let code = match err.code() {
            ArchiveCode::OutputExists => ErrorCode::OutputExists,
            ArchiveCode::PrivateOutputUnsupported => ErrorCode::PrivateOutputUnsupported,
            ArchiveCode::UnnamedOutputFilesystem
            | ArchiveCode::UnnamedOutputProcfs
            | ArchiveCode::UntrustedParent
            | ArchiveCode::MacDestination
            | ArchiveCode::WindowsDestination
            | ArchiveCode::ReviewedOutputChanged
            | ArchiveCode::LibraryBoundary
            | ArchiveCode::LibraryFilesystemUnsupported
            | ArchiveCode::ArchiveDestination
            | ArchiveCode::DirectoryPermissions => ErrorCode::UntrustedDestination,
            ArchiveCode::InvalidArchiveInput => ErrorCode::ArchiveInvalidInput,
            ArchiveCode::CleanupFailed => ErrorCode::ArchiveCleanupFailed,
            ArchiveCode::ArchiveUnsupported => ErrorCode::ArchiveUnsupported,
            ArchiveCode::LimitExceeded => ErrorCode::LimitExceeded,
            ArchiveCode::InvalidStream => ErrorCode::ArchiveInvalidStream,
            ArchiveCode::ZipUnsupported
            | ArchiveCode::ZipInput
            | ArchiveCode::ZipDestination
            | ArchiveCode::ZipEncoding => ErrorCode::ZipError,
            ArchiveCode::RandomUnavailable => ErrorCode::RandomUnavailable,
            ArchiveCode::InvalidInput => ErrorCode::InvalidInput,
            ArchiveCode::Crypto => {
                if let Some(crypto_err) = err.crypto_error() {
                    map_crypto_code(crypto_err.code())
                } else {
                    ErrorCode::CryptoFailure
                }
            }
            ArchiveCode::Io => ErrorCode::Io,
            _ => ErrorCode::ArchiveInvalidStream,
        };
        let message = err.message();
        let detail = err.detail().map(str::to_owned);
        Self {
            code,
            message,
            detail,
            source: Some(Box::new(err)),
        }
    }
}
