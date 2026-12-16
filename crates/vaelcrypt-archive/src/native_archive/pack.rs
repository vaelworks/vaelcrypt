//! Bounded TAR+Zstd packer supporting tree mode and flat regular-file mode.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

use walkdir::WalkDir;
use zstd::Encoder;

#[cfg(unix)]
use rustix::fs::{self as rfs, CWD, FileType, Mode, OFlags};
#[cfg(unix)]
use std::ffi::OsStr;
#[cfg(unix)]
use std::os::fd::OwnedFd;

use super::error::ArchiveError;
use super::path::{check_input_component, collision_key, root_name};

/// What a completed pack wrote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PackSummary {
    pub(crate) entries: u64,
    pub(crate) files: u64,
    pub(crate) directories: u64,
    pub(crate) bytes: u64,
}

pub(super) struct InputChecks<'a> {
    #[cfg(unix)]
    pub(super) staging: Option<&'a fs::Metadata>,
    #[cfg(unix)]
    pub(super) forbidden_parent: Option<&'a fs::Metadata>,
    #[cfg(all(windows, feature = "experimental-library-output"))]
    pub(super) windows_exclusions: Option<(&'a WindowsId, &'a WindowsId)>,
    #[cfg(not(any(unix, all(windows, feature = "experimental-library-output"))))]
    pub(super) _unused: Option<&'a fs::Metadata>,
}

#[cfg(all(windows, feature = "experimental-library-output"))]
type WindowsId = (u64, [u8; 16]);

#[cfg(all(target_os = "linux", test))]
pub(crate) fn pack<W: Write>(
    writer: W,
    inputs: &[PathBuf],
    staging: Option<&fs::Metadata>,
) -> Result<PackSummary, ArchiveError> {
    pack_checked(
        writer,
        inputs,
        &InputChecks {
            #[cfg(unix)]
            staging,
            #[cfg(unix)]
            forbidden_parent: None,
            #[cfg(all(windows, feature = "experimental-library-output"))]
            windows_exclusions: None,
            #[cfg(not(any(unix, all(windows, feature = "experimental-library-output"))))]
            _unused: None,
        },
        false,
    )
}

#[allow(clippy::too_many_lines)]
pub(super) fn pack_checked<W: Write>(
    writer: W,
    inputs: &[PathBuf],
    checks: &InputChecks<'_>,
    flat: bool,
) -> Result<PackSummary, ArchiveError> {
    if inputs.is_empty() {
        return Err(ArchiveError::NoInputs);
    }
    let max_inputs = if flat {
        super::MAX_FLAT_ENTRIES
    } else {
        super::MAX_ENTRIES
    };
    if inputs.len() > max_inputs {
        return Err(ArchiveError::LimitExceeded("too many inputs"));
    }

    let mut encoder = Encoder::new(writer, 3)?;
    // A frame checksum turns silent corruption in storage or transit into a read error.
    encoder.include_checksum(true)?;

    let mut archive = tar::Builder::new(encoder);
    let mut summary = PackSummary::default();
    let mut seen = HashMap::<String, EntryKind>::new();
    let mut seen_folded = HashSet::<String>::new();
    let mut has_children = HashSet::<String>::new();

    for input in inputs {
        let name = root_name(input)?;
        if flat {
            let metadata = fs::symlink_metadata(input)?;
            if !metadata.is_file() {
                let reason = if metadata.file_type().is_symlink() {
                    "symbolic links are not archived"
                } else {
                    "flat archive accepts only regular non-symlink files"
                };
                return Err(ArchiveError::UnsupportedInput {
                    path: input.clone(),
                    reason,
                });
            }
            add_name(
                &mut seen,
                &mut seen_folded,
                &mut has_children,
                &name,
                EntryKind::File,
                max_inputs,
            )?;
            let file = open_input_file(input)?;
            append_file(&mut archive, file, &name, &mut summary, checks, true)?;
            continue;
        }

        #[cfg(all(windows, feature = "experimental-library-output"))]
        if let Some((staging, parent)) = checks.windows_exclusions {
            use crate::platform::platform_tree::ArchiveRoot;
            let root = ArchiveRoot::open(input).map_err(|_| unsafe_windows_input(&name))?;
            walk_windows(
                &root,
                &root.file,
                &name,
                1,
                staging,
                parent,
                &mut |entry, file, is_dir| {
                    add_name(
                        &mut seen,
                        &mut seen_folded,
                        &mut has_children,
                        entry,
                        if is_dir {
                            EntryKind::Directory
                        } else {
                            EntryKind::File
                        },
                        super::MAX_ENTRIES,
                    )?;
                    if is_dir {
                        append_dir(&mut archive, entry, mtime(&file.metadata()?), &mut summary)
                    } else {
                        append_file(
                            &mut archive,
                            file.try_clone()?,
                            entry,
                            &mut summary,
                            checks,
                            false,
                        )
                    }
                },
            )?;
            continue;
        }

        let metadata = fs::symlink_metadata(input)?;
        if metadata.is_file() {
            add_name(
                &mut seen,
                &mut seen_folded,
                &mut has_children,
                &name,
                EntryKind::File,
                super::MAX_ENTRIES,
            )?;
            let file = open_input_file(input)?;
            append_file(&mut archive, file, &name, &mut summary, checks, false)?;
        } else if metadata.is_dir() {
            #[cfg(unix)]
            let root_fd = open_input_dir(input)?;

            for entry in WalkDir::new(input)
                .follow_links(false)
                .max_open(super::MAX_PATH_DEPTH + 1)
            {
                let entry = entry.map_err(|e| walk_error(&e))?;
                if entry.depth() >= super::MAX_PATH_DEPTH {
                    return Err(ArchiveError::LimitExceeded("path depth limit"));
                }
                let relative = entry.path().strip_prefix(input).map_err(|_| {
                    ArchiveError::UnsupportedInput {
                        path: entry.path().to_path_buf(),
                        reason: "walked path escaped its input root",
                    }
                })?;
                let archive_name = join_name(&name, relative)?;

                let fs_metadata = fs::symlink_metadata(entry.path())?;
                if fs_metadata.file_type().is_symlink() {
                    return Err(ArchiveError::UnsupportedInput {
                        path: entry.path().to_path_buf(),
                        reason: "symbolic links are not archived",
                    });
                }

                if fs_metadata.is_dir() {
                    add_name(
                        &mut seen,
                        &mut seen_folded,
                        &mut has_children,
                        &archive_name,
                        EntryKind::Directory,
                        super::MAX_ENTRIES,
                    )?;
                    #[cfg(unix)]
                    let entry_mtime =
                        verify_tree_dir(&root_fd, relative, entry.path(), checks.forbidden_parent)?;
                    #[cfg(not(unix))]
                    let entry_mtime = mtime(&fs_metadata);
                    append_dir(&mut archive, &archive_name, entry_mtime, &mut summary)?;
                } else if fs_metadata.is_file() {
                    add_name(
                        &mut seen,
                        &mut seen_folded,
                        &mut has_children,
                        &archive_name,
                        EntryKind::File,
                        super::MAX_ENTRIES,
                    )?;
                    #[cfg(unix)]
                    let file = open_tree_file(&root_fd, relative, entry.path())?;
                    #[cfg(not(unix))]
                    let file = open_path_file(entry.path())?;
                    append_file(
                        &mut archive,
                        file,
                        &archive_name,
                        &mut summary,
                        checks,
                        false,
                    )?;
                } else {
                    return Err(ArchiveError::UnsupportedInput {
                        path: entry.path().to_path_buf(),
                        reason: "only regular files and directories are archived",
                    });
                }
            }
        } else {
            let reason = if metadata.file_type().is_symlink() {
                "symbolic links are not archived"
            } else {
                "only regular files and directories are archived"
            };
            return Err(ArchiveError::UnsupportedInput {
                path: input.clone(),
                reason,
            });
        }
    }

    archive.finish()?;
    let encoder = archive.into_inner()?;
    let _writer = encoder.finish()?;
    Ok(summary)
}

#[cfg(all(windows, feature = "experimental-library-output"))]
fn unsafe_windows_input(name: &str) -> ArchiveError {
    ArchiveError::UnsupportedInput {
        path: PathBuf::from(name),
        reason: "verified TAR requires ordinary files and directories on trusted local NTFS",
    }
}

#[cfg(all(windows, feature = "experimental-library-output"))]
fn walk_windows(
    root: &crate::platform::platform_tree::ArchiveRoot,
    file: &File,
    name: &str,
    depth: usize,
    excluded_stage: &WindowsId,
    excluded_parent: &WindowsId,
    visit: &mut impl FnMut(&str, &File, bool) -> Result<(), ArchiveError>,
) -> Result<(), ArchiveError> {
    if depth > super::MAX_PATH_DEPTH || name.len() > super::MAX_PATH_BYTES {
        return Err(ArchiveError::LimitExceeded("path depth or length limit"));
    }
    let identity = crate::platform::platform_tree::windows_file_identity(file)?;
    if &identity == excluded_stage || &identity == excluded_parent {
        return Err(ArchiveError::StagingInInput);
    }
    let is_dir = file.metadata()?.is_dir();
    visit(name, file, is_dir)?;
    if is_dir {
        let mut restart = true;
        while let Some(entry) = crate::platform::platform_tree::next_archive_entry(file, restart)? {
            restart = false;
            let leaf = entry.name.as_str();
            if leaf == "." || leaf == ".." {
                continue;
            }
            check_input_component(leaf)?;
            let child = root
                .open_child(file, &entry)
                .map_err(|_| unsafe_windows_input(leaf))?;
            let child_name = format!("{name}/{leaf}");
            walk_windows(
                root,
                &child,
                &child_name,
                depth + 1,
                excluded_stage,
                excluded_parent,
                visit,
            )?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    File,
    Directory,
}

fn add_name(
    seen: &mut HashMap<String, EntryKind>,
    seen_folded: &mut HashSet<String>,
    has_children: &mut HashSet<String>,
    name: &str,
    kind: EntryKind,
    max_entries: usize,
) -> Result<(), ArchiveError> {
    if seen.len() >= max_entries {
        return Err(ArchiveError::LimitExceeded("too many entries"));
    }
    if name.len() > super::MAX_PATH_BYTES {
        return Err(ArchiveError::LimitExceeded("path length limit"));
    }
    let folded = collision_key(Path::new(name));
    if !seen_folded.insert(folded) {
        return Err(ArchiveError::PathConflict {
            path: name.to_owned(),
        });
    }

    for ancestor in Path::new(name).ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        let ancestor = ancestor.to_string_lossy().into_owned();
        if seen.get(&ancestor) == Some(&EntryKind::File) {
            return Err(ArchiveError::PathConflict {
                path: name.to_owned(),
            });
        }
        if !seen.contains_key(&ancestor)
            && seen_folded.contains(&collision_key(Path::new(&ancestor)))
        {
            return Err(ArchiveError::PathConflict {
                path: name.to_owned(),
            });
        }
    }

    if kind == EntryKind::File && has_children.contains(name) {
        return Err(ArchiveError::PathConflict {
            path: name.to_owned(),
        });
    }

    if seen.insert(name.to_owned(), kind).is_some() {
        return Err(ArchiveError::PathConflict {
            path: name.to_owned(),
        });
    }

    for ancestor in Path::new(name).ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        has_children.insert(ancestor.to_string_lossy().into_owned());
    }
    Ok(())
}

fn append_file<W: Write>(
    archive: &mut tar::Builder<W>,
    file: File,
    archive_name: &str,
    summary: &mut PackSummary,
    checks: &InputChecks<'_>,
    flat: bool,
) -> Result<(), ArchiveError> {
    let metadata = file.metadata()?;
    #[cfg(not(unix))]
    let _ = checks;
    #[cfg(unix)]
    if let Some(staging) = checks.staging {
        use std::os::unix::fs::MetadataExt;
        if (metadata.dev(), metadata.ino()) == (staging.dev(), staging.ino()) {
            return Err(ArchiveError::StagingInInput);
        }
    }
    if !metadata.is_file() {
        return Err(ArchiveError::UnsupportedInput {
            path: PathBuf::from(archive_name),
            reason: "opened object is not a regular file",
        });
    }

    let size = metadata.len();
    let total = summary.bytes.saturating_add(size);
    if total > super::MAX_FILE_BYTES {
        return Err(ArchiveError::LimitExceeded(
            "archive exceeds the file byte limit",
        ));
    }
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(size);
    header.set_mode(if flat { 0o600 } else { file_mode(&metadata) });
    header.set_mtime(if flat { 0 } else { mtime(&metadata) });
    header.set_uid(0);
    header.set_gid(0);

    archive.append_data(
        &mut header,
        archive_name,
        ExactReader {
            inner: file,
            remaining: size,
        },
    )?;

    summary.entries += 1;
    summary.files += 1;
    summary.bytes = total;
    Ok(())
}

fn append_dir<W: Write>(
    archive: &mut tar::Builder<W>,
    archive_name: &str,
    entry_mtime: u64,
    summary: &mut PackSummary,
) -> Result<(), ArchiveError> {
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Directory);
    header.set_size(0);
    header.set_mode(0o755);
    header.set_mtime(entry_mtime);
    header.set_uid(0);
    header.set_gid(0);

    archive.append_data(&mut header, archive_name, io::empty())?;

    summary.entries += 1;
    summary.directories += 1;
    Ok(())
}

fn join_name(prefix: &str, relative: &Path) -> Result<String, ArchiveError> {
    let mut name = prefix.to_owned();
    for component in relative.components() {
        let Component::Normal(part) = component else {
            return Err(ArchiveError::UnsupportedInput {
                path: relative.to_path_buf(),
                reason: "non-normal path component while walking input",
            });
        };
        let part = part
            .to_str()
            .ok_or_else(|| ArchiveError::UnsupportedInput {
                path: relative.to_path_buf(),
                reason: "file name is not valid UTF-8",
            })?;
        check_input_component(part)?;
        name.push('/');
        name.push_str(part);
    }
    Ok(name)
}

fn walk_error(error: &walkdir::Error) -> ArchiveError {
    let kind = error
        .io_error()
        .map_or(io::ErrorKind::Other, io::Error::kind);
    ArchiveError::Io(io::Error::new(kind, error.to_string()))
}

/// Read exactly `remaining` bytes, turning a file that shrinks or grows mid-archive into an error.
pub(crate) struct ExactReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: Read> Read for ExactReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            return match self.inner.read(&mut [0])? {
                0 => Ok(0),
                _ => Err(io::ErrorKind::InvalidData.into()),
            };
        }
        let max = usize::try_from(self.remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let read = self.inner.read(&mut buf[..max])?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "file shrank while it was being archived",
            ));
        }
        self.remaining -= read as u64;
        Ok(read)
    }
}

#[cfg(unix)]
fn open_input_file(path: &Path) -> Result<File, ArchiveError> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = rfs::openat(CWD, path, flags, Mode::empty()).map_err(|err| {
        input_error(
            path,
            err,
            "could not open regular file without following a symlink",
        )
    })?;
    verify_regular(&fd, path)?;
    Ok(File::from(fd))
}

#[cfg(not(unix))]
fn open_input_file(path: &Path) -> Result<File, ArchiveError> {
    open_path_file(path)
}

#[cfg(not(unix))]
fn open_path_file(path: &Path) -> Result<File, ArchiveError> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(ArchiveError::UnsupportedInput {
            path: path.to_path_buf(),
            reason: "opened object is not a regular file",
        });
    }
    Ok(file)
}

#[cfg(unix)]
pub(super) fn open_input_dir(path: &Path) -> Result<OwnedFd, ArchiveError> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rfs::openat(CWD, path, flags, Mode::empty()).map_err(|err| {
        input_error(
            path,
            err,
            "could not open directory without following a symlink",
        )
    })
}

#[cfg(unix)]
fn open_tree_file(root: &OwnedFd, relative: &Path, label: &Path) -> Result<File, ArchiveError> {
    let (parent, name) = open_relative_parent(root, relative, label)?;
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = rfs::openat(&parent, name, flags, Mode::empty())
        .map_err(|err| input_error(label, err, "tree entry is not a safe regular file"))?;
    verify_regular(&fd, label)?;
    Ok(File::from(fd))
}

#[cfg(unix)]
fn verify_tree_dir(
    root: &OwnedFd,
    relative: &Path,
    label: &Path,
    forbidden: Option<&fs::Metadata>,
) -> Result<u64, ArchiveError> {
    let check = |stat: rfs::Stat| {
        use std::os::unix::fs::MetadataExt;
        #[allow(
            clippy::cast_sign_loss,
            clippy::unnecessary_cast,
            reason = "Darwin st_dev is i32 while Linux st_dev is u64"
        )]
        if forbidden.is_some_and(|parent| {
            (parent.dev(), parent.ino()) == (stat.st_dev as u64, stat.st_ino as u64)
        }) {
            return Err(ArchiveError::StagingInInput);
        }
        Ok(stat_mtime(&stat))
    };
    if relative.as_os_str().is_empty() {
        let stat = rfs::fstat(root)?;
        return check(stat);
    }
    let dir = open_relative_dir(root, relative, label)?;
    let stat = rfs::fstat(&dir)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(ArchiveError::UnsupportedInput {
            path: label.to_path_buf(),
            reason: "tree entry is not a directory",
        });
    }
    check(stat)
}

#[cfg(unix)]
fn open_relative_dir(
    root: &OwnedFd,
    relative: &Path,
    label: &Path,
) -> Result<OwnedFd, ArchiveError> {
    let (parent, name) = open_relative_parent(root, relative, label)?;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rfs::openat(&parent, name, flags, Mode::empty())
        .map_err(|err| input_error(label, err, "tree entry is not a safe directory"))
}

#[cfg(unix)]
fn open_relative_parent<'a>(
    root: &OwnedFd,
    relative: &'a Path,
    label: &Path,
) -> Result<(OwnedFd, &'a OsStr), ArchiveError> {
    let name = relative
        .file_name()
        .ok_or_else(|| ArchiveError::UnsupportedInput {
            path: label.to_path_buf(),
            reason: "tree entry has no final component",
        })?;
    let mut fd = root.try_clone()?;
    if let Some(parent) = relative.parent() {
        for component in parent.components() {
            let Component::Normal(part) = component else {
                return Err(ArchiveError::UnsupportedInput {
                    path: label.to_path_buf(),
                    reason: "non-normal component in tree path",
                });
            };
            fd = rfs::openat(
                &fd,
                part,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|err| input_error(label, err, "unsafe directory in tree path"))?;
        }
    }
    Ok((fd, name))
}

#[cfg(unix)]
fn verify_regular(fd: &OwnedFd, label: &Path) -> Result<(), ArchiveError> {
    let stat = rfs::fstat(fd)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(ArchiveError::UnsupportedInput {
            path: label.to_path_buf(),
            reason: "opened object is not a regular file",
        });
    }
    Ok(())
}

#[cfg(unix)]
fn stat_mtime(stat: &rfs::Stat) -> u64 {
    u64::try_from(stat.st_mtime).unwrap_or(0)
}

#[cfg(unix)]
fn input_error(path: &Path, err: rustix::io::Errno, reason: &'static str) -> ArchiveError {
    match err {
        rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR => ArchiveError::UnsupportedInput {
            path: path.to_path_buf(),
            reason,
        },
        _ => ArchiveError::Io(io::Error::from(err)),
    }
}

fn mtime(metadata: &fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |duration| duration.as_secs())
}

#[cfg(unix)]
fn file_mode(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o777
}

#[cfg(not(unix))]
const fn file_mode(_metadata: &fs::Metadata) -> u32 {
    0o644
}

#[cfg(test)]
mod tests {
    use super::*;

    // Unit test rationale (code-ergonomics.md case 1 & 3): tests exact byte-count enforcement
    // (early EOF and excess bytes) on the crate-private `ExactReader` adapter.
    #[test]
    fn exact_input_rejects_both_extra_bytes_and_early_eof() {
        for (file, remaining, expected) in [
            (&b"extra"[..], 0, io::ErrorKind::InvalidData),
            (&b"long"[..], 3, io::ErrorKind::InvalidData),
            (&b"short"[..], 6, io::ErrorKind::UnexpectedEof),
        ] {
            let mut input = ExactReader {
                inner: file,
                remaining,
            };
            assert_eq!(input.read(&mut []).unwrap(), 0);
            assert_eq!(
                io::copy(&mut input, &mut io::sink()).unwrap_err().kind(),
                expected
            );
        }
        let mut input = ExactReader {
            inner: &b"ok"[..],
            remaining: 2,
        };
        assert_eq!(io::copy(&mut input, &mut io::sink()).unwrap(), 2);
    }
}
