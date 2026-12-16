//! Error types for `neotales-crypto-aescbc`.

use std::fmt;

/// Convenience result alias using [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// Machine-readable error code for single-shot AES-CBC + HMAC envelope operations.
///
/// Numeric discriminants (`#[repr(u32)]`) and string codes ([`ErrorCode::as_str`])
/// are stable across releases and suitable for FFI translation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u32)]
#[non_exhaustive]
pub enum ErrorCode {
    /// Envelope header is truncated, malformed, or contains invalid lengths/alignment.
    InvalidHeader = 1,
    /// HMAC verification or PKCS#7 unpadding failed (wrong password, corruption, or tampering).
    AuthFailed = 2,
    /// Input size, metadata size, salt size, or KDF iteration count violates configured limits.
    LimitExceeded = 3,
    /// Supplied password is empty.
    EmptyPassword = 4,
    /// Envelope version, key size, KDF hash, or HMAC hash is unsupported or rejected by policy.
    UnsupportedProfile = 5,
    /// Operating system CSPRNG failed while generating salt or IV bytes.
    RngFailed = 6,
}

impl ErrorCode {
    /// Returns the stable, greppable string identifier for this error code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidHeader => "CRYPTO_CBC_E_INVALID_HEADER",
            Self::AuthFailed => "CRYPTO_CBC_E_AUTH_FAILED",
            Self::LimitExceeded => "CRYPTO_CBC_E_LIMIT_EXCEEDED",
            Self::EmptyPassword => "CRYPTO_CBC_E_EMPTY_PASSWORD",
            Self::UnsupportedProfile => "CRYPTO_CBC_E_UNSUPPORTED_PROFILE",
            Self::RngFailed => "CRYPTO_CBC_E_RNG_FAILED",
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

/// Error returned by `neotales-crypto-aescbc` operations.
///
/// Never includes secret key material, passwords, or raw envelope bytes.
#[derive(Debug)]
pub struct Error {
    code: ErrorCode,
    message: &'static str,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl Error {
    /// Creates a new error without an underlying cause.
    #[must_use]
    pub(crate) const fn new(code: ErrorCode, message: &'static str) -> Self {
        Self {
            code,
            message,
            source: None,
        }
    }

    /// Creates a new error preserving an underlying cause for [`std::error::Error::source`].
    #[must_use]
    pub(crate) fn with_source(
        code: ErrorCode,
        message: &'static str,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            code,
            message,
            source: Some(Box::new(source)),
        }
    }

    /// Returns the stable machine-readable [`ErrorCode`].
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    /// Returns a human-readable description of the failure cause.
    #[must_use]
    pub const fn message(&self) -> &'static str {
        self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}
