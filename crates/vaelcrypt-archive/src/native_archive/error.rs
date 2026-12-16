//! Internal archive error types mapped to [`crate::Error`] at the crate boundary.

#![forbid(unsafe_code)]

use std::{fmt, io, path::PathBuf};

use crate::error::{Error, ErrorCode};

#[derive(Debug)]
pub(crate) enum ArchiveError {
    Io(io::Error),
    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    DestinationIo(io::Error),
    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    Platform(Box<Error>),
    #[cfg(any(unix, all(windows, feature = "experimental-library-output")))]
    StagingInInput,
    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    UnsafePath {
        path: String,
        reason: &'static str,
    },
    UnsupportedInput {
        path: PathBuf,
        reason: &'static str,
    },
    PathConflict {
        path: String,
    },
    LimitExceeded(&'static str),
    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    UnsupportedEntry {
        path: String,
        kind: &'static str,
    },
    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    Malformed {
        path: String,
        reason: &'static str,
    },
    NoInputs,
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            #[cfg(any(
                target_os = "linux",
                all(
                    feature = "experimental-archive-output",
                    any(target_os = "macos", windows)
                )
            ))]
            Self::DestinationIo(err) => write!(f, "destination I/O error: {err}"),
            #[cfg(any(
                target_os = "linux",
                all(
                    feature = "experimental-archive-output",
                    any(target_os = "macos", windows)
                )
            ))]
            Self::Platform(err) => write!(f, "{err}"),
            #[cfg(any(unix, all(windows, feature = "experimental-library-output")))]
            Self::StagingInInput => {
                f.write_str("ciphertext staging file is reachable from an input tree")
            }
            #[cfg(any(
                target_os = "linux",
                all(
                    feature = "experimental-archive-output",
                    any(target_os = "macos", windows)
                )
            ))]
            Self::UnsafePath { path, reason } => {
                write!(f, "unsafe archive path `{path}`: {reason}")
            }
            Self::UnsupportedInput { path, reason } => {
                write!(f, "unsupported input `{}`: {reason}", path.display())
            }
            Self::PathConflict { path } => {
                write!(f, "archive path `{path}` conflicts with an earlier entry")
            }
            Self::LimitExceeded(reason) => write!(f, "archive limit exceeded: {reason}"),
            #[cfg(any(
                target_os = "linux",
                all(
                    feature = "experimental-archive-output",
                    any(target_os = "macos", windows)
                )
            ))]
            Self::UnsupportedEntry { path, kind } => {
                write!(f, "unsupported archive entry `{path}` of type {kind}")
            }
            #[cfg(any(
                target_os = "linux",
                all(
                    feature = "experimental-archive-output",
                    any(target_os = "macos", windows)
                )
            ))]
            Self::Malformed { path, reason } => {
                write!(f, "archive entry `{path}` is malformed: {reason}")
            }
            Self::NoInputs => f.write_str("at least one input path is required"),
        }
    }
}

impl std::error::Error for ArchiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            #[cfg(any(
                target_os = "linux",
                all(
                    feature = "experimental-archive-output",
                    any(target_os = "macos", windows)
                )
            ))]
            Self::DestinationIo(err) => Some(err),
            #[cfg(any(
                target_os = "linux",
                all(
                    feature = "experimental-archive-output",
                    any(target_os = "macos", windows)
                )
            ))]
            Self::Platform(err) => Some(err.as_ref()),
            _ => None,
        }
    }
}

impl From<io::Error> for ArchiveError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    )
))]
impl From<Error> for ArchiveError {
    fn from(error: Error) -> Self {
        Self::Platform(Box::new(error))
    }
}

#[cfg(unix)]
impl From<rustix::io::Errno> for ArchiveError {
    fn from(err: rustix::io::Errno) -> Self {
        Self::Io(io::Error::from(err))
    }
}

impl ArchiveError {
    #[cfg(all(test, target_os = "linux"))]
    #[must_use]
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "io",
            Self::DestinationIo(_) => "destination_io",
            Self::Platform(error) => match error.code() {
                ErrorCode::OutputExists => "output_exists",
                ErrorCode::ArchiveDestination => "unsafe_destination",
                ErrorCode::DirectoryPermissions => "directory_permissions",
                ErrorCode::ArchiveUnsupported => "unsupported_platform",
                _ => "platform",
            },
            Self::StagingInInput => "staging_in_input",
            Self::UnsafePath { .. } => "unsafe_path",
            Self::UnsupportedInput { .. } => "unsupported_input",
            Self::PathConflict { .. } => "path_conflict",
            Self::LimitExceeded(_) => "limit_exceeded",
            Self::UnsupportedEntry { .. } => "unsupported_entry",
            Self::Malformed { .. } => "malformed_entry",
            Self::NoInputs => "no_inputs",
        }
    }

    pub(crate) fn into_pack_error(self) -> Error {
        match self {
            Self::Io(error) => Error::from(error),
            #[cfg(any(unix, all(windows, feature = "experimental-library-output")))]
            Self::StagingInInput => Error::new(
                ErrorCode::ArchiveDestination,
                "ciphertext staging is reachable from a selected tree; avoid mount aliases",
            ),
            Self::LimitExceeded(reason) => {
                Error::with_detail(ErrorCode::LimitExceeded, "archive limit exceeded", reason)
            }
            Self::NoInputs => Error::new(
                ErrorCode::InvalidArchiveInput,
                "at least one input path is required",
            ),
            Self::UnsupportedInput { reason, .. } => Error::with_detail(
                ErrorCode::InvalidArchiveInput,
                "unsupported archive input",
                reason,
            ),
            Self::PathConflict { .. } => Error::new(
                ErrorCode::InvalidArchiveInput,
                "archive input names collide",
            ),
            #[cfg(any(
                target_os = "linux",
                all(
                    feature = "experimental-archive-output",
                    any(target_os = "macos", windows)
                )
            ))]
            other => Error::with_source(
                ErrorCode::InvalidArchiveInput,
                "archive contains an unsupported input, unsafe name, link, or conflicting entry",
                other,
            ),
        }
    }

    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    pub(crate) fn into_extract_error(self) -> Error {
        match self {
            Self::Io(err) => Error::with_source(
                ErrorCode::InvalidStream,
                "could not verify the archive stream",
                err,
            ),
            Self::Malformed { reason, .. } => {
                Error::with_detail(ErrorCode::InvalidStream, "malformed archive stream", reason)
            }
            Self::UnsafePath { reason, .. } => Error::with_detail(
                ErrorCode::InvalidStream,
                "archive contains an unsafe path",
                reason,
            ),
            Self::UnsupportedEntry { kind, .. } => Error::with_detail(
                ErrorCode::InvalidStream,
                "archive contains an unsupported entry type",
                kind,
            ),
            Self::PathConflict { .. } => Error::new(
                ErrorCode::InvalidStream,
                "archive contains conflicting entry paths",
            ),
            Self::DestinationIo(error) => Error::from(error),
            Self::Platform(error) => *error,
            Self::LimitExceeded(reason) => {
                Error::with_detail(ErrorCode::LimitExceeded, "archive limit exceeded", reason)
            }
            other => other.into_pack_error(),
        }
    }
}
