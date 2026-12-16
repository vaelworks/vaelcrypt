//! Private staging and atomic no-replace file publication.

#![deny(unsafe_code)]

use std::{fs::File, io, path::Path};

use crate::{
    Publication,
    error::{Error, ErrorCode, Result},
};

#[cfg(all(
    target_os = "macos",
    any(
        feature = "experimental-private-output",
        feature = "experimental-archive-output",
        feature = "experimental-library-output"
    )
))]
mod macos;
#[cfg(any(
    target_os = "linux",
    all(target_os = "macos", feature = "experimental-private-output")
))]
mod unix;
#[cfg(all(
    windows,
    any(
        feature = "experimental-private-output",
        feature = "experimental-archive-output",
        feature = "experimental-library-output"
    )
))]
mod windows;

#[cfg(all(target_os = "macos", feature = "experimental-archive-output"))]
pub(crate) use macos::{read_acl, require_local_apfs};
#[cfg(all(target_os = "macos", not(feature = "experimental-archive-output")))]
#[cfg(any(
    feature = "experimental-private-output",
    feature = "experimental-library-output"
))]
pub(crate) use macos::{read_acl, require_local_apfs};
#[cfg(all(
    windows,
    any(
        feature = "experimental-archive-output",
        feature = "experimental-library-output"
    )
))]
pub(crate) use windows::{
    LocalAllocation, open_relative, owner_only_descriptor, require_ntfs, trusted_installer_sid,
};

/// Stages sensitive data privately, syncs it, and publishes only after `write`
/// succeeds, without replacing any existing entry.
///
/// Use a trusted, stable output folder. This does not sync directory metadata or
/// guarantee secure deletion. `write` can write, seek, and read back its data
/// through the borrowed file. It must not change file permissions or duplicate or
/// retain the handle.
///
/// macOS and Windows require the `experimental-private-output` Cargo feature.
/// Builds without a backend return [`ErrorCode::PrivateOutputUnsupported`] before
/// invoking `write`; an occupied destination returns [`ErrorCode::OutputExists`].
///
/// # Errors
///
/// Returns [`ErrorCode::OutputExists`] if `path` exists (including a symlink),
/// [`ErrorCode::PrivateOutputUnsupported`] when unsupported on this platform/build,
/// [`ErrorCode::UntrustedParent`] / [`ErrorCode::MacDestination`] / [`ErrorCode::WindowsDestination`]
/// if ancestry/permission validation fails, or any error returned by `write`.
pub fn write_new_file(path: &Path, write: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
    write_checked_private_file(path, &|_| Ok(()), write)
}

/// Like [`write_new_file`], with an additional check on the actual opened
/// destination ancestry, ordered from filesystem root through output parent.
///
/// A rejection runs before staging and no path fallback is attempted.
///
/// # Errors
///
/// Same as [`write_new_file`], plus any error returned by `check`.
pub fn write_checked_private_file(
    path: &Path,
    check: &dyn Fn(&[File]) -> Result<()>,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    #[cfg(all(windows, feature = "experimental-private-output"))]
    {
        windows::publish(path, check, write)
    }
    #[cfg(not(all(windows, feature = "experimental-private-output")))]
    {
        write_checked_unnamed_file(path, check, write)
    }
}

/// Stages sensitive data in an unlinked mode-`0600` inode and publishes it without
/// replacement only after `write` succeeds.
///
/// Requires Linux with `O_TMPFILE` and procfs, or macOS with `experimental-private-output`
/// on local APFS supporting descriptor-based cloning (`fclonefileat`) and an
/// owner-controlled parent without an extended ACL. Windows does not support this
/// stricter unnamed variant and returns [`ErrorCode::PrivateOutputUnsupported`]
/// without invoking `write`.
///
/// # Errors
///
/// Same as [`write_new_file`], plus [`ErrorCode::UnnamedOutputFilesystem`] or
/// [`ErrorCode::UnnamedOutputProcfs`] if the filesystem/procfs cannot stage
/// unnamed inodes safely.
pub fn write_new_unnamed_file(
    path: &Path,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    write_checked_unnamed_file(path, &|_| Ok(()), write)
}

fn write_checked_unnamed_file(
    path: &Path,
    check: &dyn Fn(&[File]) -> Result<()>,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        publish_unnamed(path, check, write)
    }
    #[cfg(all(target_os = "macos", feature = "experimental-private-output"))]
    {
        macos::publish(path, check, write)
    }
    #[cfg(not(any(
        target_os = "linux",
        all(target_os = "macos", feature = "experimental-private-output")
    )))]
    {
        let _ = (path, check, write);
        Err(Error::new(
            ErrorCode::PrivateOutputUnsupported,
            "private unnamed file output is not available for this platform or staging policy in this build",
        ))
    }
}

/// Stages only ciphertext, then syncs and publishes it without replacing any
/// existing entry.
///
/// Temporary files have mode `0600` on Unix but may inherit the destination
/// directory's ACLs on Windows. Never use this for plaintext or private keys.
/// Use a trusted, stable directory; a crash can leave a temporary file behind
/// and directory metadata is not synced.
///
/// # Errors
///
/// Returns [`ErrorCode::OutputExists`] if `path` exists, [`ErrorCode::Io`] on
/// filesystem failures, or any error returned by `write`.
pub fn write_new_ciphertext_file(
    path: &Path,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    let _ = publish_file(path, write, false)?;
    Ok(())
}

/// Like [`write_new_ciphertext_file`], also attempting to sync the parent directory
/// after atomic no-replace persistence and returning [`Publication`].
pub(crate) fn publish_new_ciphertext_file(
    path: &Path,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<Publication> {
    publish_file(path, write, true)
}

fn publish_file(
    path: &Path,
    write: impl FnOnce(&mut File) -> Result<()>,
    sync_parent: bool,
) -> Result<Publication> {
    let parent = vacant_parent(path)?;
    let mut pending = tempfile::NamedTempFile::new_in(parent)?;
    write(pending.as_file_mut())?;
    pending.as_file().sync_all()?;
    pending
        .persist_noclobber(path)
        .map_err(|err| publication_error(err.error))?;
    if sync_parent {
        Ok(sync_parent_dir(parent))
    } else {
        Ok(Publication::DurabilityUnconfirmed)
    }
}

#[cfg(unix)]
fn sync_parent_dir(parent: &Path) -> Publication {
    use rustix::fs::{Mode, OFlags, open};
    match open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            if File::from(fd).sync_all().is_ok() {
                Publication::Synced
            } else {
                Publication::DurabilityUnconfirmed
            }
        }
        Err(_) => Publication::DurabilityUnconfirmed,
    }
}

#[cfg(not(unix))]
fn sync_parent_dir(_parent: &Path) -> Publication {
    Publication::DurabilityUnconfirmed
}

fn vacant_parent(path: &Path) -> Result<&Path> {
    let Some(parent) = path.parent().filter(|_| path.file_name().is_some()) else {
        return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
    };
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    match path.symlink_metadata() {
        Ok(_) => Err(Error::new(
            ErrorCode::OutputExists,
            "output already exists; nothing was replaced",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(parent),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn publication_error(error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::AlreadyExists {
        Error::new(
            ErrorCode::OutputExists,
            "output already exists; nothing was replaced",
        )
    } else {
        error.into()
    }
}

#[cfg(target_os = "linux")]
fn publish_unnamed(
    path: &Path,
    check: &dyn Fn(&[File]) -> Result<()>,
    write: impl FnOnce(&mut File) -> Result<()>,
) -> Result<()> {
    use rustix::fs::{
        AtFlags, Mode, OFlags, PROC_SUPER_MAGIC, fchmod, fstat, fstatfs, linkat, open, openat,
        statat,
    };
    use rustix::io::Errno;
    use std::os::fd::AsRawFd;

    let destination = unix::Destination::open(path)?;
    check(destination.ancestry())?;
    let directory = destination.directory();
    let permissions = Mode::RUSR | Mode::WUSR;
    let mut pending = File::from(
        openat(
            directory,
            ".",
            OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
            permissions,
        )
        .map_err(|err| match err {
            Errno::OPNOTSUPP | Errno::ISDIR | Errno::INVAL => Error::new(
                ErrorCode::UnnamedOutputFilesystem,
                "destination filesystem does not support unnamed private file output",
            ),
            other => io::Error::from(other).into(),
        })?,
    );
    // `openat` applies the process umask; set the final mode explicitly.
    fchmod(&pending, permissions).map_err(io::Error::from)?;
    let proc_fds = open(
        "/proc/self/fd",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| {
        Error::new(
            ErrorCode::UnnamedOutputProcfs,
            "unnamed private file output requires accessible procfs",
        )
    })?;
    let fs = fstatfs(&proc_fds).map_err(|_| {
        Error::new(
            ErrorCode::UnnamedOutputProcfs,
            "unnamed private file output requires accessible procfs",
        )
    })?;
    if fs.f_type != PROC_SUPER_MAGIC {
        return Err(Error::new(
            ErrorCode::UnnamedOutputProcfs,
            "unnamed private file output requires accessible procfs",
        ));
    }
    let fd_name = pending.as_raw_fd().to_string();
    // Verify this really is our descriptor directory before writing.
    let via_proc = statat(&proc_fds, fd_name.as_str(), AtFlags::empty()).map_err(|_| {
        Error::new(
            ErrorCode::UnnamedOutputProcfs,
            "unnamed private file output requires accessible procfs",
        )
    })?;
    let staged = fstat(&pending).map_err(io::Error::from)?;
    if (via_proc.st_dev, via_proc.st_ino) != (staged.st_dev, staged.st_ino) {
        return Err(Error::new(
            ErrorCode::UnnamedOutputProcfs,
            "unnamed private file output requires accessible procfs",
        ));
    }
    write(&mut pending)?;
    pending.sync_all()?;
    destination.recheck()?;
    check(destination.ancestry())?;
    // Unlike AT_EMPTY_PATH, linking through procfs does not need a capability.
    linkat(
        &proc_fds,
        fd_name.as_str(),
        directory,
        destination.name(),
        AtFlags::SYMLINK_FOLLOW,
    )
    .map_err(|err| publication_error(err.into()))?;
    Ok(())
}
