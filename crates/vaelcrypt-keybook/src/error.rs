//! Error types and stable numeric/string error codes for `vaelcrypt-keybook`.

use std::{error, fmt, io};

use serde::{Deserialize, Serialize};

/// Crate-wide result type.
pub type Result<T> = std::result::Result<T, Error>;

/// Stable programmatic error classification suitable for FFI and CLI mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[repr(u32)]
#[non_exhaustive]
pub enum ErrorCode {
    /// Contact, group, or remote account identifier is malformed or reserved.
    InvalidName = 1,
    /// Public key or recipient string is malformed or unsupported.
    InvalidKey = 2,
    /// Requested contact, group, key, or member does not exist.
    NotFound = 3,
    /// Contact, group, or key already exists.
    AlreadyExists = 4,
    /// Selection yielded no recipients or input list was empty.
    NoKeys = 5,
    /// Cannot remove the last remaining key from a local contact.
    CannotRemoveLastKey = 6,
    /// Group membership would introduce a cycle.
    GroupCycle = 7,
    /// Selected group resolved to zero recipients.
    EmptyGroup = 8,
    /// Keybook, recipient graph, or batch size limit exceeded.
    LimitExceeded = 9,
    /// Forge pin update is stale because keybook state changed since preview.
    StaleUpdate = 10,
    /// Contact removal review is stale because keybook state changed.
    StaleContact = 11,
    /// Group inspection or addition review is stale because group state changed.
    StaleGroup = 12,
    /// Proposal was created by a different [`crate::Keybook`] instance.
    WrongKeybook = 13,
    /// Keybook directory, database, or sidecar permissions are not private.
    KeybookNotPrivate = 14,
    /// Database schema or application ID does not match a recognized Vaelcrypt keybook.
    SchemaMismatch = 15,
    /// `SQLite` database is locked or busy.
    DatabaseBusy = 16,
    /// `SQLite` operation failed.
    DatabaseFailure = 17,
    /// Remote forge HTTP request failed.
    RemoteRequest = 18,
    /// Remote forge returned an unexpected HTTP status, redirect, or oversized body.
    RemoteResponse = 19,
    /// Remote forge response was empty, non-UTF-8, or contained malformed keys.
    RemoteInvalidKeys = 20,
    /// Remote forge returned only unsupported SSH key types.
    RemoteUnsupported = 21,
    /// Sender settings file could not be read or opened safely.
    SenderSettingsRead = 22,
    /// Sender settings file contains malformed or non-canonical data.
    SenderSettingsInvalid = 23,
    /// Sender settings file could not be written or cleared.
    SenderSettingsWrite = 24,
    /// Appearance/theme value is invalid, non-contrasting, or violates zero-cyan policy.
    AppearanceInvalid = 25,
    /// Appearance/theme settings file I/O failed.
    AppearanceIo = 26,
    /// Underlying filesystem or system I/O error.
    Io = 27,
    /// Underlying cryptographic operation failed or was rejected by policy.
    Crypto = 28,
}

impl ErrorCode {
    /// Returns the stable machine-readable `"KEYBOOK_E_*"` identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidName => "KEYBOOK_E_INVALID_NAME",
            Self::InvalidKey => "KEYBOOK_E_INVALID_KEY",
            Self::NotFound => "KEYBOOK_E_NOT_FOUND",
            Self::AlreadyExists => "KEYBOOK_E_ALREADY_EXISTS",
            Self::NoKeys => "KEYBOOK_E_NO_KEYS",
            Self::CannotRemoveLastKey => "KEYBOOK_E_CANNOT_REMOVE_LAST_KEY",
            Self::GroupCycle => "KEYBOOK_E_GROUP_CYCLE",
            Self::EmptyGroup => "KEYBOOK_E_EMPTY_GROUP",
            Self::LimitExceeded => "KEYBOOK_E_LIMIT_EXCEEDED",
            Self::StaleUpdate => "KEYBOOK_E_STALE_UPDATE",
            Self::StaleContact => "KEYBOOK_E_STALE_CONTACT",
            Self::StaleGroup => "KEYBOOK_E_STALE_GROUP",
            Self::WrongKeybook => "KEYBOOK_E_WRONG_KEYBOOK",
            Self::KeybookNotPrivate => "KEYBOOK_E_NOT_PRIVATE",
            Self::SchemaMismatch => "KEYBOOK_E_SCHEMA",
            Self::DatabaseBusy => "KEYBOOK_E_DATABASE_BUSY",
            Self::DatabaseFailure => "KEYBOOK_E_DATABASE",
            Self::RemoteRequest => "KEYBOOK_E_REMOTE_REQUEST",
            Self::RemoteResponse => "KEYBOOK_E_REMOTE_RESPONSE",
            Self::RemoteInvalidKeys => "KEYBOOK_E_REMOTE_INVALID_KEYS",
            Self::RemoteUnsupported => "KEYBOOK_E_REMOTE_UNSUPPORTED",
            Self::SenderSettingsRead => "KEYBOOK_E_SENDER_READ",
            Self::SenderSettingsInvalid => "KEYBOOK_E_SENDER_INVALID",
            Self::SenderSettingsWrite => "KEYBOOK_E_SENDER_WRITE",
            Self::AppearanceInvalid => "KEYBOOK_E_APPEARANCE_INVALID",
            Self::AppearanceIo => "KEYBOOK_E_APPEARANCE_IO",
            Self::Io => "KEYBOOK_E_IO",
            Self::Crypto => "KEYBOOK_E_CRYPTO",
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
    skipped_count: Option<usize>,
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
            skipped_count: None,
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
            skipped_count: None,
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
            skipped_count: None,
            source: Some(Box::new(source)),
        }
    }

    pub(crate) fn remote_unsupported(skipped_count: usize) -> Self {
        Self {
            code: ErrorCode::RemoteUnsupported,
            message: "forge returned no usable keys; all SSH keys were unsupported",
            detail: Some(format!("skipped={skipped_count}")),
            skipped_count: Some(skipped_count),
            source: None,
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

    /// Returns the count of skipped unsupported SSH keys when
    /// `self.code() == ErrorCode::RemoteUnsupported`.
    #[must_use]
    pub const fn skipped_unsupported_count(&self) -> Option<usize> {
        self.skipped_count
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
        use neotales_crypto_file::ErrorCode as C;
        match err.code() {
            C::InvalidInput => Self::with_source(ErrorCode::InvalidKey, "invalid public key", err),
            C::LimitExceeded | C::HeaderTooLarge => Self::with_source(
                ErrorCode::LimitExceeded,
                "key size or count limit exceeded",
                err,
            ),
            C::Io => Self::with_source(ErrorCode::Io, "cryptographic I/O operation failed", err),
            _ => Self::with_source(ErrorCode::Crypto, "cryptographic operation failed", err),
        }
    }
}

impl From<rusqlite::Error> for Error {
    fn from(err: rusqlite::Error) -> Self {
        if let Some(sqlite_err) = err.sqlite_error() {
            let ext = i32::from(sqlite_err.extended_code);
            let code = match sqlite_err.code {
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked => {
                    ErrorCode::DatabaseBusy
                }
                _ => ErrorCode::DatabaseFailure,
            };
            let msg = if code == ErrorCode::DatabaseBusy {
                "keybook database is busy"
            } else {
                "keybook database operation failed"
            };
            return Self {
                code,
                message: msg,
                detail: Some(format!("sqlite_extended={ext}")),
                skipped_count: None,
                source: Some(Box::new(err)),
            };
        }
        Self::with_source(
            ErrorCode::DatabaseFailure,
            "keybook database operation failed",
            err,
        )
    }
}
