//! Unix (`Linux` and `macOS`) directory tree policy and atomic publication.

#![forbid(unsafe_code)]

use std::{
    fs::File,
    io,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

use rustix::{
    fs::{self, AtFlags, CWD, FileType, Mode, OFlags},
    io::Errno,
    process::geteuid,
};

use super::Kind;
#[cfg(target_os = "macos")]
use super::darwin;
use crate::error::{Error, ErrorCode, Result};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Id(u64, u64);

pub(super) struct Policy;

impl Policy {
    #[allow(clippy::unnecessary_wraps, reason = "Windows Policy::new is fallible")]
    pub(super) const fn new() -> io::Result<Self> {
        Ok(Self)
    }

    #[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
    #[allow(
        clippy::unnecessary_wraps,
        reason = "Windows Policy::new_verified is fallible"
    )]
    pub(super) const fn new_verified() -> Result<Self> {
        Ok(Self)
    }

    pub(super) fn parents(&self, path: &Path, output: bool) -> Result<Vec<File>> {
        let _ = self;
        let absolute = if path.is_absolute() {
            PathBuf::from(path)
        } else {
            std::env::current_dir()?.join(path)
        };
        let namespace_error = |err| {
            if matches!(err, Errno::LOOP | Errno::NOTDIR) {
                Error::new(
                    ErrorCode::ArchiveDestination,
                    "symlink or non-directory ancestor in destination path",
                )
            } else {
                Error::from(io::Error::from(err))
            }
        };
        let root = fs::openat(CWD, "/", DIR, Mode::empty())
            .map(File::from)
            .map_err(namespace_error)?;
        check_namespace(&root)?;
        let mut parents = vec![root];
        for component in absolute.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(name) => {
                    let dir = fs::openat(parents.last().expect("root"), name, DIR, Mode::empty())
                        .map(File::from)
                        .map_err(namespace_error)?;
                    check_namespace(&dir)?;
                    parents.push(dir);
                }
                _ => {
                    return Err(Error::new(
                        ErrorCode::ArchiveDestination,
                        "parent contains `..`",
                    ));
                }
            }
        }
        if output {
            let parent = parents.last().expect("root");
            let meta = parent.metadata()?;
            if meta.uid() != geteuid().as_raw() || meta.mode() & 0o077 != 0 {
                return Err(Error::new(
                    ErrorCode::ArchiveDestination,
                    "destination parent must be private and owned by the effective user",
                ));
            }
            #[cfg(target_os = "macos")]
            darwin::acl(parent, true)?;
        }
        Ok(parents)
    }

    pub(super) fn create(&self, parent: &File, name: &str, kind: Kind) -> Result<File> {
        let _ = self;
        match kind {
            Kind::Directory => {
                fs::mkdirat(parent, name, Mode::RWXU).map_err(creation_error)?;
                match open_dir(parent, name) {
                    Ok(dir) => Ok(dir),
                    Err(error) => {
                        let primary = if error.kind() == io::ErrorKind::PermissionDenied {
                            Error::new(
                                ErrorCode::DirectoryPermissions,
                                "staging directory needs owner read, write, and search access",
                            )
                        } else {
                            Error::from(error)
                        };
                        Err(super::cleanup_error(
                            primary,
                            fs::unlinkat(parent, name, AtFlags::REMOVEDIR).map_err(Into::into),
                        ))
                    }
                }
            }
            Kind::File => fs::openat(
                parent,
                name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map(File::from)
            .map_err(creation_error),
        }
    }

    pub(super) fn private(&self, file: &File, kind: Kind) -> Result<()> {
        let _ = self;
        let meta = file.metadata()?;
        let directory = kind == Kind::Directory;
        if meta.uid() != geteuid().as_raw()
            || meta.mode() & 0o077 != 0
            || (directory && (!meta.is_dir() || meta.mode() & 0o700 != 0o700))
            || (!directory && (!meta.is_file() || meta.nlink() != 1))
        {
            return Err(Error::new(
                ErrorCode::DirectoryPermissions,
                "staging object needs private owner permissions",
            ));
        }
        #[cfg(target_os = "macos")]
        darwin::acl(file, true)?;
        let wanted = if directory { 0o700 } else { 0o600 };
        if meta.mode() & 0o7777 == wanted {
            return Ok(());
        }
        fs::fchmod(
            file,
            if directory {
                Mode::RWXU
            } else {
                Mode::RUSR | Mode::WUSR
            },
        )
        .map_err(|err| Error::from(io::Error::from(err)))
    }

    #[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
    pub(super) fn create_library_dir(&self, parent: &File, leaf: &str) -> Result<File> {
        self.create(parent, leaf, Kind::Directory)
    }

    #[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
    pub(super) fn require_private_parent(&self, dir: &File) -> Result<()> {
        let _ = self;
        check_namespace(dir)?;
        let meta = dir.metadata()?;
        if meta.uid() != geteuid().as_raw() || meta.mode() & 0o777 != 0o700 {
            return Err(Error::new(
                ErrorCode::DirectoryPermissions,
                "staging directory needs owner read, write, and search access",
            ));
        }
        #[cfg(target_os = "macos")]
        darwin::acl(dir, true)?;
        Ok(())
    }
}

const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

fn creation_error(err: Errno) -> Error {
    if err == Errno::EXIST {
        Error::new(
            ErrorCode::OutputExists,
            "output already exists; nothing was replaced",
        )
    } else {
        Error::from(io::Error::from(err))
    }
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "Linux fstatfs f_type magic constants fit in u32"
)]
fn check_namespace(dir: &File) -> Result<()> {
    let meta = dir.metadata()?;
    if (meta.uid() != 0 && meta.uid() != geteuid().as_raw()) || meta.mode() & 0o022 != 0 {
        return Err(Error::new(
            ErrorCode::ArchiveDestination,
            "every ancestor must be root- or user-owned and not group/world-writable",
        ));
    }
    #[cfg(target_os = "linux")]
    if !matches!(
        fs::fstatfs(dir).map_err(io::Error::from)?.f_type as u32,
        0xEF53 | 0x5846_4653 | 0x9123_683E | 0x0102_1994 | 0x794C_7630
    ) {
        return Err(Error::new(
            ErrorCode::ArchiveUnsupported,
            "unapproved local Linux filesystem",
        ));
    }
    #[cfg(target_os = "macos")]
    {
        darwin::require_local_apfs(dir)?;
        darwin::acl(dir, false)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "Btrfs magic constant 0x9123_683E fits in u32"
)]
pub(super) fn require_library_filesystem(directory: &File) -> Result<()> {
    if fs::fstatfs(directory).map_err(io::Error::from)?.f_type as u32 != 0x9123_683E {
        return Err(Error::new(
            ErrorCode::LibraryFilesystemUnsupported,
            "automatic Documents output requires a verified local Btrfs directory",
        ));
    }
    Ok(())
}

#[cfg(all(target_os = "macos", feature = "experimental-library-output"))]
pub(super) fn require_library_filesystem(directory: &File) -> Result<()> {
    darwin::require_local_apfs(directory).map_err(|error| match error.kind() {
        io::ErrorKind::Unsupported => Error::new(
            ErrorCode::LibraryFilesystemUnsupported,
            "library output requires local APFS",
        ),
        _ => Error::from(error),
    })
}

pub(super) fn id(file: &File) -> io::Result<Id> {
    let meta = file.metadata()?;
    Ok(Id(meta.dev(), meta.ino()))
}

pub(super) fn same_volume(a: &File, b: &File) -> Result<bool> {
    Ok(a.metadata()?.dev() == b.metadata()?.dev())
}

pub(super) fn open_dir(parent: &File, leaf: &str) -> io::Result<File> {
    fs::openat(parent, leaf, DIR, Mode::empty())
        .map(File::from)
        .map_err(Into::into)
}

pub(super) fn exists(parent: &File, leaf: &str) -> io::Result<bool> {
    match fs::statat(parent, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(err) => Err(err.into()),
    }
}

#[cfg(all(target_os = "macos", feature = "experimental-archive-output"))]
pub(super) fn open_regular(parent: &File, leaf: &str) -> io::Result<File> {
    let expected = fs::statat(parent, leaf, AtFlags::SYMLINK_NOFOLLOW)?;
    if FileType::from_raw_mode(expected.st_mode) != FileType::RegularFile {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let opened = fs::openat(
        parent,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)?;
    if id(&opened)? != Id(u64::try_from(expected.st_dev).unwrap_or(0), expected.st_ino)
        || !opened.metadata()?.is_file()
        || opened.metadata()?.dev() != parent.metadata()?.dev()
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(opened)
}

#[cfg(target_os = "linux")]
pub(super) fn open_linux_input(path: &Path) -> io::Result<File> {
    use std::os::fd::AsRawFd;
    let handle = File::from(fs::openat2(
        CWD,
        path,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        fs::ResolveFlags::NO_SYMLINKS | fs::ResolveFlags::NO_MAGICLINKS,
    )?);
    if !handle.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let reader = File::open(format!("/proc/self/fd/{}", handle.as_raw_fd()))?;
    if id(&reader)? != id(&handle)? {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(reader)
}

#[allow(
    clippy::unnecessary_cast,
    reason = "Darwin dev_t is i32 while Linux dev_t is u64"
)]
pub(super) fn remove_child(parent: &File, leaf: &str, kind: Kind, expected: Id) -> io::Result<()> {
    let actual = fs::statat(parent, leaf, AtFlags::SYMLINK_NOFOLLOW)?;
    if Id(actual.st_dev as u64, actual.st_ino as u64) != expected
        || FileType::from_raw_mode(actual.st_mode)
            != match kind {
                Kind::Directory => FileType::Directory,
                Kind::File => FileType::RegularFile,
            }
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let flags = if kind == Kind::Directory {
        AtFlags::REMOVEDIR
    } else {
        AtFlags::empty()
    };
    fs::unlinkat(parent, leaf, flags).map_err(Into::into)
}

#[cfg(any(target_os = "linux", feature = "experimental-archive-output"))]
pub(super) fn remove_root(root: &File, parent: &File, leaf: &str) -> io::Result<()> {
    remove_child(parent, leaf, Kind::Directory, id(root)?)
}

#[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
pub(super) fn remove_file(file: &File, parent: &File, leaf: &str) -> io::Result<()> {
    remove_child(parent, leaf, Kind::File, id(file)?)
}

#[allow(
    clippy::unnecessary_cast,
    reason = "Darwin dev_t is i32 while Linux dev_t is u64"
)]
pub(super) fn publish(root: &File, parent: &File, source: &str, target: &str) -> io::Result<()> {
    let actual = fs::statat(parent, source, AtFlags::SYMLINK_NOFOLLOW)?;
    if Id(actual.st_dev as u64, actual.st_ino as u64) != id(root)? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(target_os = "linux")]
    return fs::renameat_with(parent, source, parent, target, fs::RenameFlags::NOREPLACE).map_err(
        |error| match error {
            Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP => io::ErrorKind::Unsupported.into(),
            other => other.into(),
        },
    );
    #[cfg(target_os = "macos")]
    return darwin::publish(parent, source, target);
}

#[cfg(any(target_os = "linux", feature = "experimental-archive-output"))]
pub(super) fn sync_directory(directory: &File) -> io::Result<()> {
    directory.sync_all()
}

pub(super) fn sync_published_parent(parent: &File) -> io::Result<()> {
    parent.sync_all()
}
