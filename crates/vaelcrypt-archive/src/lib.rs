//! Safe private output staging, native `.tar.zst.vcrypt` / `.tar.zst.age` archiving,
//! `WinZip` AES-256 AE-2 export, and atomic platform publication primitives for `vaelcrypt`.
//!
//! # Security invariants
//! - `#![forbid(unsafe_code)]` across all non-OS modules (`error`, `pipe`, `native_archive`, `zip_export`).
//! - `#[allow(unsafe_code)]` is restricted strictly to documented `// SAFETY:` OS syscall wrappers
//!   inside `src/platform/` (`darwin.rs`, `macos.rs`, `windows.rs`).
//! - All archive and file publication is atomic and no-replace (`O_TMPFILE` + procfs / `renameat2(RENAME_NOREPLACE)`
//!   on Linux, APFS `fclonefileat` / `renameatx_np` on macOS, NTFS `NtCreateFile` / `FileRenameInfo` on Windows).
//! - All cryptographic operations delegate to [`neotales_crypto_file`].
//! - Zero library logging and zero stdout/stderr writes.

#![doc = include_str!("../README.md")]

pub mod error;
mod native_archive;
mod pipe;
mod platform;
mod zip_export;

pub use error::{Error, ErrorCode, Result};
#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        any(target_os = "macos", windows)
    )
))]
pub use native_archive::create_archive_to;
pub use native_archive::{
    ArchiveCreateReport, ArchiveExtractReport, ArchiveOptions, create_archive, extract_archive,
    extract_checked_archive,
};
#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        any(target_os = "macos", windows)
    )
))]
pub use platform::platform_tree::VerifiedCiphertextTarget;
pub use platform::private_output::{
    write_checked_private_file, write_new_ciphertext_file, write_new_file, write_new_unnamed_file,
};
#[cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    )
))]
pub use zip_export::create_recipient_zip_to;
pub use zip_export::{ZipExportOptions, ZipExportReport, ZipHandoff, create_encrypted_zip};

/// Whether this build enables a private file publication backend.
///
/// macOS and Windows require the `experimental-private-output` feature until native
/// acceptance; the destination must still satisfy the backend's filesystem requirements.
pub const PRIVATE_OUTPUT_AVAILABLE: bool = cfg!(any(
    target_os = "linux",
    all(
        feature = "experimental-private-output",
        any(target_os = "macos", windows)
    )
));

/// Whether directory extraction and recipient ZIP export are enabled in this build.
pub const ARCHIVE_OUTPUT_AVAILABLE: bool = cfg!(any(
    target_os = "linux",
    all(
        feature = "experimental-archive-output",
        any(target_os = "macos", windows)
    )
));

/// Whether this build includes retained ciphertext targets (`VerifiedCiphertextTarget`).
pub const VERIFIED_CIPHERTEXT_OUTPUT_AVAILABLE: bool = cfg!(any(
    target_os = "linux",
    all(
        feature = "experimental-library-output",
        any(target_os = "macos", windows)
    )
));

/// The requested file or directory tree was published without replacing an existing destination.
///
/// Neither state is safe to retry as if publication had failed.
#[must_use = "inspect the committed publication for an unconfirmed durability warning"]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Publication {
    /// The destination parent was synced after publication; not a power-loss guarantee.
    Synced,
    /// Parent sync failed or was unavailable. Verify the output; do not retry.
    DurabilityUnconfirmed,
}

/// Returns whether `name` is in the publisher's reserved staging namespace.
///
/// Readers must not treat such entries as committed output or delete them by name.
#[must_use]
pub fn is_ciphertext_stage_name(name: &std::ffi::OsStr) -> bool {
    let name = name.as_encoded_bytes();
    let prefix = b".vaelcrypt-stage-";
    name.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        || (cfg!(windows)
            && name.len() == 12
            && matches!(name[0], b'0' | b'1')
            && name[1..8].iter().all(u8::is_ascii_hexdigit)
            && name[8..11].eq_ignore_ascii_case(b".VC")
            && name[11].is_ascii_hexdigit())
}

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Publishes a new ciphertext file via the atomic, parent-syncing staging backend.
///
/// Unlike [`write_new_ciphertext_file`], which discards the directory durability result,
/// this returns [`Publication`] so callers (`vaelcrypt`) can distinguish [`Publication::Synced`]
/// from [`Publication::DurabilityUnconfirmed`] without retrying an already-committed output.
///
/// # Errors
///
/// Same as [`write_new_ciphertext_file`].
pub fn publish_new_ciphertext_file(
    path: &std::path::Path,
    write: impl FnOnce(&mut std::fs::File) -> Result<()>,
) -> Result<Publication> {
    platform::private_output::publish_new_ciphertext_file(path, write)
}
