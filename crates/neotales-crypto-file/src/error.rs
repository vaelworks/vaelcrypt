//! Error types and stable numeric/string error codes for `neotales-crypto-file`.

use std::{error, fmt, io};

/// Crate-wide result type.
pub type Result<T> = std::result::Result<T, Error>;

/// Stable programmatic error classification suitable for FFI and CLI mapping.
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
    /// A configured resource bound (`OpenLimits`) was exceeded.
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
    /// Underlying I/O error.
    Io = 24,
}

impl ErrorCode {
    /// Returns the stable machine-readable `"CRYPTO_E_*"` identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "CRYPTO_E_INVALID_INPUT",
            Self::NoRecipients => "CRYPTO_E_NO_RECIPIENTS",
            Self::EmptyPassphrase => "CRYPTO_E_EMPTY_PASSPHRASE",
            Self::PqcPolicyRejected => "CRYPTO_E_PQC_REQUIRED",
            Self::UnsupportedFormat => "CRYPTO_E_UNSUPPORTED_FORMAT",
            Self::UnsupportedCipher => "CRYPTO_E_UNSUPPORTED_CIPHER",
            Self::HeaderTooLarge => "CRYPTO_E_HEADER_TOO_LARGE",
            Self::InvalidHeader => "CRYPTO_E_INVALID_HEADER",
            Self::InvalidMac => "CRYPTO_E_INVALID_MAC",
            Self::KeyCommitmentMismatch => "CRYPTO_E_COMMITMENT",
            Self::AuthenticationFailed => "CRYPTO_E_AUTH_FAILED",
            Self::Truncated => "CRYPTO_E_TRUNCATED",
            Self::TrailingData => "CRYPTO_E_TRAILING_DATA",
            Self::LimitExceeded => "CRYPTO_E_LIMIT_EXCEEDED",
            Self::KdfParametersRejected => "CRYPTO_E_KDF_PARAMS",
            Self::NoMatchingCredential => "CRYPTO_E_NO_MATCHING_CREDENTIAL",
            Self::SshWorkFactorExceeded => "CRYPTO_E_SSH_WORK_FACTOR",
            Self::PassphraseMissing => "CRYPTO_E_PASSPHRASE_MISSING",
            Self::MissingPlugin => "CRYPTO_E_MISSING_PLUGIN",
            Self::Cancelled => "CRYPTO_E_CANCELLED",
            Self::RandomUnavailable => "CRYPTO_E_RANDOM_UNAVAILABLE",
            Self::CryptoFailure => "CRYPTO_E_CRYPTO_FAILURE",
            Self::FipsModeUnavailable => "CRYPTO_E_FIPS_UNAVAILABLE",
            Self::Io => "CRYPTO_E_IO",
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

    /// Creates an error with non-secret contextual detail (never secrets or raw argv).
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
        let err = match err.downcast::<neotales_age::AgeError>() {
            Ok(age_err) => return Self::from(age_err),
            Err(other) => other,
        };
        let err = match err.downcast::<Self>() {
            Ok(inner) => return inner,
            Err(other) => other,
        };
        if err.kind() == io::ErrorKind::UnexpectedEof {
            return Self::with_source(ErrorCode::Truncated, "unexpected end of input", err);
        }
        Self::with_source(ErrorCode::Io, "I/O operation failed", err)
    }
}

impl From<neotales_age::AgeError> for Error {
    fn from(err: neotales_age::AgeError) -> Self {
        use neotales_age::AgeError;
        match err {
            AgeError::InvalidKey(msg) => {
                Self::with_detail(ErrorCode::InvalidInput, "invalid key", msg)
            }
            AgeError::InvalidFormat(msg) => {
                Self::with_detail(ErrorCode::InvalidHeader, "invalid age format", msg)
            }
            AgeError::Unsupported(msg) => {
                Self::with_detail(ErrorCode::UnsupportedFormat, "unsupported age feature", msg)
            }
            AgeError::Truncated => Self::new(ErrorCode::Truncated, "age input is truncated"),
            AgeError::InvalidHeader(msg) => {
                Self::with_detail(ErrorCode::InvalidHeader, "invalid age header", msg)
            }
            AgeError::InvalidMac => Self::new(ErrorCode::InvalidMac, "age header MAC is invalid"),
            AgeError::AuthenticationFailed => {
                Self::new(ErrorCode::AuthenticationFailed, "age authentication failed")
            }
            AgeError::NoMatchingIdentity => {
                Self::new(ErrorCode::NoMatchingCredential, "no matching age identity")
            }
            AgeError::LimitExceeded(msg) => {
                Self::with_detail(ErrorCode::LimitExceeded, "age limit exceeded", msg)
            }
            AgeError::MixedScrypt => Self::new(
                ErrorCode::InvalidInput,
                "age passphrase recipient cannot be mixed with other recipients",
            ),
            AgeError::InvalidWorkFactor => Self::new(
                ErrorCode::KdfParametersRejected,
                "invalid age scrypt work factor",
            ),
            AgeError::ScryptWorkFactorTooLarge(wf) => Self::with_detail(
                ErrorCode::KdfParametersRejected,
                "age scrypt work factor exceeds limit",
                format!("work_factor={wf}"),
            ),
            AgeError::Random => Self::new(ErrorCode::RandomUnavailable, "OS entropy unavailable"),
            AgeError::Crypto(msg) => {
                Self::with_detail(ErrorCode::CryptoFailure, "age cryptographic failure", msg)
            }
            AgeError::PassphraseMissing { public_key } => Self::with_detail(
                ErrorCode::PassphraseMissing,
                "SSH private key requires a passphrase",
                public_key,
            ),
            AgeError::EmptyPassphrase => {
                Self::new(ErrorCode::EmptyPassphrase, "passphrase must not be empty")
            }
            AgeError::NoSecretKeys => Self::new(ErrorCode::NoRecipients, "no secret keys found"),
            AgeError::NoRecipients => Self::new(ErrorCode::NoRecipients, "no recipients found"),
            AgeError::InvalidIdentityLine { line, .. } => Self::with_detail(
                ErrorCode::InvalidInput,
                "invalid identity line",
                format!("line {line}"),
            ),
            AgeError::MalformedRecipientLine { line } => Self::with_detail(
                ErrorCode::InvalidInput,
                "malformed recipient line",
                format!("line {line}"),
            ),
            AgeError::MissingPlugin { name, source } => Self::with_source(
                ErrorCode::MissingPlugin,
                "required age plugin executable not found",
                AgePluginNotFound { name, source },
            ),
            AgeError::Io(io_err) => Self::from(io_err),
            other => Self::with_source(ErrorCode::CryptoFailure, "age error", other),
        }
    }
}

#[derive(Debug)]
struct AgePluginNotFound {
    name: String,
    source: io::Error,
}

impl fmt::Display for AgePluginNotFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "age-plugin-{} not found", self.name)
    }
}

impl error::Error for AgePluginNotFound {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        Some(&self.source)
    }
}
