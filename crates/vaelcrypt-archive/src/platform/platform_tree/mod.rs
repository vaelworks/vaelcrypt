//! Reserved private directory transactions. The common layer never resolves
//! a stage path relative to the process cwd and only cleans up tracked objects.

#![forbid(unsafe_code)]

#[cfg(any(target_os = "linux", feature = "experimental-archive-output"))]
use std::collections::HashMap;
use std::{
    ffi::OsStr,
    fs::File,
    io,
    path::{Component, Path, PathBuf},
};

use crate::{
    Publication,
    error::{Error, ErrorCode, Result},
    native_archive::path::check_component,
};

#[cfg(target_os = "macos")]
mod darwin;
#[cfg(unix)]
#[path = "unix.rs"]
mod os;
#[cfg(windows)]
#[path = "windows.rs"]
mod os;

#[cfg(all(windows, feature = "experimental-library-output"))]
pub(crate) use os::{ArchiveRoot, next_archive_entry};
#[cfg(all(windows, feature = "experimental-library-output"))]
pub use os::{
    ReviewedWindowsPath, WindowsLibraryVolume, review_windows_library_volume, review_windows_path,
    windows_file_identity,
};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Kind {
    Directory,
    File,
}

/// Check a single portable name before passing it to an OS namespace primitive.
fn name(leaf: &OsStr) -> io::Result<&str> {
    let leaf = leaf.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    check_component(leaf).map_err(|_| io::ErrorKind::InvalidInput)?;
    Ok(leaf)
}

/// Validate the raw leaf before Path APIs can discard `/.` or a trailing separator.
fn split(path: &Path) -> io::Result<(&Path, &str)> {
    let raw = path.as_os_str().as_encoded_bytes();
    let separator = |&c: &u8| c == b'/' || cfg!(windows) && c == b'\\';
    let tail = raw.rsplit(separator).next().unwrap_or_default();
    let leaf = name(path.file_name().ok_or(io::ErrorKind::InvalidInput)?)?;
    if tail != leaf.as_bytes() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok((path.parent().ok_or(io::ErrorKind::InvalidInput)?, leaf))
}

/// Validated, vacant destination, with the ancestry retained through publication.
pub(crate) struct Destination {
    parents: Vec<File>,
    leaf: String,
    policy: os::Policy,
    spelling: Option<PathBuf>,
    #[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
    library: bool,
}

impl Destination {
    /// Check the namespace before reading input, unlocking, or allocating a stage.
    #[cfg(any(target_os = "linux", feature = "experimental-archive-output"))]
    pub(crate) fn open(path: &Path) -> Result<Self> {
        Self::with_policy(
            path,
            os::Policy::new().map_err(|err| {
                Error::with_source(
                    ErrorCode::ArchiveDestination,
                    "failed to initialize destination policy",
                    err,
                )
            })?,
        )
    }

    fn with_policy(path: &Path, policy: os::Policy) -> Result<Self> {
        let (parent, leaf) = split(path)
            .map_err(|_| Error::new(ErrorCode::ArchiveDestination, "unsafe destination path"))?;
        if cfg!(not(target_os = "linux")) && !leaf.as_bytes()[0].is_ascii_alphanumeric() {
            return Err(Error::new(
                ErrorCode::ArchiveDestination,
                "destination must start with an ASCII letter or digit",
            ));
        }
        let parents = policy.parents(parent, true)?;
        let destination = Self {
            parents,
            leaf: leaf.to_owned(),
            policy,
            spelling: None,
            #[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
            library: false,
        };
        destination.vacant()?;
        Ok(destination)
    }

    /// Acquire an extraction target whose ancestry is rechecked before
    /// allocating a plaintext stage and again before committing it.
    #[cfg(any(
        target_os = "linux",
        all(
            feature = "experimental-archive-output",
            any(target_os = "macos", windows)
        )
    ))]
    pub(crate) fn open_extraction(path: &Path) -> Result<Self> {
        split(path)
            .map_err(|_| Error::new(ErrorCode::ArchiveDestination, "unsafe destination path"))?;
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            #[cfg(windows)]
            if path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_))) {
                return Err(Error::new(
                    ErrorCode::ArchiveDestination,
                    "expected an ordinary drive path",
                ));
            }
            std::env::current_dir()?.join(path)
        };
        let mut destination = Self::open(&absolute)?;
        destination.spelling = absolute.parent().map(Path::to_path_buf);
        Ok(destination)
    }

    fn parent(&self) -> &File {
        self.parents.last().expect("checked root")
    }

    fn recheck_verified(&self) -> Result<()> {
        if let Some(path) = &self.spelling {
            let current = self.policy.parents(path, true)?;
            if current.len() != self.parents.len() {
                return Err(Error::new(
                    ErrorCode::ArchiveDestination,
                    "the verified directory changed",
                ));
            }
            for (current, held) in current.iter().zip(&self.parents) {
                if os::id(current)? != os::id(held)? {
                    return Err(Error::new(
                        ErrorCode::ArchiveDestination,
                        "the verified directory changed",
                    ));
                }
            }
        }
        #[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
        if self.library {
            self.policy.require_private_parent(self.parent())?;
            os::require_library_filesystem(self.parent())?;
        }
        Ok(())
    }

    fn vacant(&self) -> Result<()> {
        match os::exists(self.parent(), &self.leaf) {
            Ok(true) => Err(Error::new(
                ErrorCode::OutputExists,
                "output already exists; nothing was replaced",
            )),
            Ok(false) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Begin a private directory staging transaction after checking retained ancestry.
    #[cfg(any(target_os = "linux", feature = "experimental-archive-output"))]
    pub(crate) fn begin_transaction(self, check: &dyn Fn(&[File]) -> Result<()>) -> Result<Stage> {
        check(&self.parents)?;
        self.recheck_verified()?;
        let (root, stage_name) = self.reserve_stage(Kind::Directory)?;
        let stage = Stage {
            destination: self,
            root,
            stage_name,
            active: true,
            items: Vec::new(),
            directories: HashMap::new(),
        };
        stage.policy().private(&stage.root, Kind::Directory)?;
        if !os::same_volume(stage.destination.parent(), &stage.root)? {
            return Err(Error::new(
                ErrorCode::ArchiveDestination,
                "staging crossed volumes",
            ));
        }
        stage.destination.vacant()?;
        Ok(stage)
    }

    /// Check the retained ancestry before staging and again before publication.
    #[cfg(any(target_os = "linux", feature = "experimental-archive-output"))]
    pub(crate) fn transaction_checked<T>(
        self,
        check: &dyn Fn(&[File]) -> Result<()>,
        write: impl FnOnce(&mut Stage) -> Result<T>,
        before_publish: impl FnOnce() -> Result<()>,
    ) -> Result<(T, Publication)> {
        let mut stage = self.begin_transaction(check)?;
        let result = write(&mut stage)?;
        let publication = stage.commit(check, before_publish)?;
        Ok((result, publication))
    }

    fn stage_name(&self) -> Result<String> {
        let mut random = [0; 16];
        getrandom::fill(&mut random)
            .map_err(|_| Error::new(ErrorCode::RandomUnavailable, "OS randomness unavailable"))?;
        let random = u128::from_ne_bytes(random);
        Ok(if cfg!(unix) {
            format!(".vaelcrypt-stage-{random:032x}")
        } else {
            let initial = if self.leaf.starts_with('0') { '1' } else { '0' };
            format!(
                "{initial}{:07X}.VC{:X}",
                random & 0x0fff_ffff,
                (random >> 28) & 0xf
            )
        })
    }

    fn reserve_stage(&self, kind: Kind) -> Result<(File, String)> {
        for _ in 0..64 {
            let name = self.stage_name()?;
            if name.eq_ignore_ascii_case(&self.leaf) {
                continue;
            }
            match self.policy.create(self.parent(), &name, kind) {
                Ok(root) => return Ok((root, name)),
                Err(err) if err.code() == ErrorCode::OutputExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(Error::from(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not reserve a private stage name",
        )))
    }
}

/// Ciphertext publication target retaining the validated directory chain.
///
/// Its pathname is retained only for revalidation, not for staging or commit.
#[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
pub struct VerifiedCiphertextTarget<'a> {
    destination: Destination,
    check: Box<AncestryCheck<'a>>,
}

#[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
pub(crate) type AncestryCheck<'a> = dyn Fn(&[File]) -> Result<()> + Send + 'a;

#[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
impl<'a> VerifiedCiphertextTarget<'a> {
    /// Explicitly create only the app-controlled suffix of the native library
    /// under an existing trusted local data base.
    ///
    /// An error may leave earlier empty private directories behind. Returns the
    /// held library so the caller can check its identity at the next review.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::ArchiveDestination`], [`ErrorCode::LibraryFilesystemUnsupported`],
    /// [`ErrorCode::DirectoryPermissions`], or [`ErrorCode::Io`] if path creation or
    /// verification fails.
    #[allow(
        clippy::missing_panics_doc,
        reason = "parents vector is always non-empty"
    )]
    pub fn create_library(path: &Path) -> Result<File> {
        let (app_or_data, docs) = split(path).map_err(|_| {
            Error::new(
                ErrorCode::ArchiveDestination,
                "expected the native Vaelcrypt library",
            )
        })?;
        #[cfg(windows)]
        let (app, data) = split(app_or_data).map_err(|_| {
            Error::new(
                ErrorCode::ArchiveDestination,
                "expected the native Vaelcrypt library",
            )
        })?;
        #[cfg(not(windows))]
        let app = app_or_data;
        let (base, app_name) = split(app).map_err(|_| {
            Error::new(
                ErrorCode::ArchiveDestination,
                "expected the native Vaelcrypt library",
            )
        })?;
        #[cfg(windows)]
        if data != "data" {
            return Err(Error::new(
                ErrorCode::ArchiveDestination,
                "expected the native Vaelcrypt library",
            ));
        }
        if !base.is_absolute() || docs != "docs" || app_name != "vaelcrypt" {
            return Err(Error::new(
                ErrorCode::ArchiveDestination,
                "expected the native Vaelcrypt library",
            ));
        }
        let policy = os::Policy::new_verified()?;
        let mut parents = policy.parents(base, false)?;
        #[cfg(windows)]
        let components = [app_name, data, docs];
        #[cfg(not(windows))]
        let components = [app_name, docs];
        for component in components {
            let current = parents.last().expect("base");
            os::require_library_filesystem(current)?;
            let created = match policy.create_library_dir(current, component) {
                Ok(dir) => {
                    policy.private(&dir, Kind::Directory)?;
                    dir
                }
                Err(err) if err.code() == ErrorCode::OutputExists => {
                    #[cfg(windows)]
                    let existing = os::open_listed_directory(current, component)?;
                    #[cfg(unix)]
                    let existing = os::open_dir(current, component)?;
                    existing
                }
                Err(error) => return Err(error),
            };
            if !os::same_volume(current, &created)? {
                return Err(Error::new(
                    ErrorCode::ArchiveDestination,
                    "library directory crosses volumes",
                ));
            }
            policy.require_private_parent(&created)?;
            parents.push(created);
        }
        os::require_library_filesystem(parents.last().expect("library"))?;
        let current = policy.parents(path, true)?;
        if current.len() != parents.len() {
            return Err(Error::new(
                ErrorCode::ArchiveDestination,
                "the created directory changed",
            ));
        }
        for (current, held) in current.iter().zip(&parents) {
            if os::id(current)? != os::id(held)? {
                return Err(Error::new(
                    ErrorCode::ArchiveDestination,
                    "the created directory changed",
                ));
            }
        }
        Ok(parents.pop().expect("library"))
    }

    /// Check a new direct child of a private local parent.
    ///
    /// The check receives the held ancestry at acquisition, before staging, and
    /// before commit. It must not retain or alter the borrowed descriptors.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::OutputExists`], [`ErrorCode::ArchiveDestination`],
    /// [`ErrorCode::UntrustedParent`], or any error returned by `check`.
    pub fn acquire(path: &Path, check: impl Fn(&[File]) -> Result<()> + Send + 'a) -> Result<Self> {
        if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
            return Err(Error::new(
                ErrorCode::ArchiveDestination,
                "choose an absolute path without parent traversal",
            ));
        }
        let mut destination = Destination::with_policy(path, os::Policy::new_verified()?)?;
        if crate::is_ciphertext_stage_name(OsStr::new(&destination.leaf)) {
            return Err(Error::new(
                ErrorCode::ArchiveDestination,
                "destination name is reserved for staging",
            ));
        }
        check(&destination.parents)?;
        destination.spelling = path.parent().map(Path::to_path_buf);
        Ok(Self {
            destination,
            check: Box::new(check),
        })
    }

    /// Apply the stricter private library and local filesystem policy to the
    /// held output parent. It is checked again before reservation and commit.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::DirectoryPermissions`], [`ErrorCode::LibraryFilesystemUnsupported`],
    /// or [`ErrorCode::Io`] if policy checks fail.
    pub fn require_library_filesystem(&mut self) -> Result<()> {
        self.destination
            .policy
            .require_private_parent(self.destination.parent())?;
        os::require_library_filesystem(self.destination.parent())?;
        self.destination.library = true;
        Ok(())
    }

    /// Publish one synced ciphertext file by exclusive handle-relative rename.
    ///
    /// The writer must produce only ciphertext and must not retain the file.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::OutputExists`], [`ErrorCode::ArchiveDestination`],
    /// [`ErrorCode::CleanupFailed`], or any error returned by `write`.
    pub fn seal(self, write: impl FnOnce(&mut File) -> Result<()>) -> Result<Publication> {
        let (publication, ()) = self.seal_with(write)?;
        Ok(publication)
    }

    pub(crate) fn seal_with<T>(
        self,
        write: impl FnOnce(&mut File) -> Result<T>,
    ) -> Result<(Publication, T)> {
        let Self { destination, check } = self;
        check(&destination.parents)?;
        destination.recheck_verified()?;
        let (file, name) = destination.reserve_stage(Kind::File)?;
        let mut stage = CiphertextStage {
            file,
            parent: destination.parent(),
            name,
            active: true,
        };
        let result = (|| {
            destination.policy.private(&stage.file, Kind::File)?;
            if !os::same_volume(stage.parent, &stage.file)? {
                return Err(Error::new(
                    ErrorCode::ArchiveDestination,
                    "staging crossed volumes",
                ));
            }
            destination.vacant()?;
            let value = write(&mut stage.file)?;
            stage.file.sync_all()?;
            destination.recheck_verified()?;
            destination.policy.private(&stage.file, Kind::File)?;
            check(&destination.parents)?;
            os::publish(&stage.file, stage.parent, &stage.name, &destination.leaf).map_err(
                |err| match err.kind() {
                    io::ErrorKind::AlreadyExists => Error::new(
                        ErrorCode::OutputExists,
                        "output already exists; nothing was replaced",
                    ),
                    io::ErrorKind::Unsupported => Error::new(
                        ErrorCode::ArchiveUnsupported,
                        "filesystem lacks exclusive rename",
                    ),
                    _ => Error::from(err),
                },
            )?;
            stage.active = false;
            let publication = if os::sync_published_parent(stage.parent).is_ok() {
                Publication::Synced
            } else {
                Publication::DurabilityUnconfirmed
            };
            Ok((publication, value))
        })();
        result.map_err(|primary| cleanup_error(primary, stage.cleanup()))
    }

    #[cfg(any(target_os = "linux", feature = "experimental-archive-output"))]
    pub(crate) fn into_tree(self) -> (Destination, Box<AncestryCheck<'a>>) {
        (self.destination, self.check)
    }

    #[cfg(unix)]
    pub(crate) fn contains_directory(&self, directory: &File) -> Result<bool> {
        let identity = os::id(directory)?;
        for held in &self.destination.parents {
            if os::id(held)? == identity {
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[cfg(unix)]
    pub(crate) fn parent_metadata(&self) -> io::Result<std::fs::Metadata> {
        self.destination.parent().metadata()
    }

    #[cfg(windows)]
    pub(crate) fn parent_identity(&self) -> io::Result<(u64, [u8; 16])> {
        os::windows_file_identity(self.destination.parent())
    }
}

#[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
struct CiphertextStage<'a> {
    file: File,
    parent: &'a File,
    name: String,
    active: bool,
}

#[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
impl CiphertextStage<'_> {
    fn cleanup(&mut self) -> io::Result<()> {
        if std::mem::take(&mut self.active) {
            os::remove_file(&self.file, self.parent, &self.name)
        } else {
            Ok(())
        }
    }
}

#[cfg(any(target_os = "linux", feature = "experimental-library-output"))]
impl Drop for CiphertextStage<'_> {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

/// A stage's directory journal is also the authority for descendant traversal.
#[cfg(any(target_os = "linux", feature = "experimental-archive-output"))]
#[allow(
    clippy::struct_field_names,
    reason = "stage_name identifies the stage directory leaf"
)]
pub(crate) struct Stage {
    destination: Destination,
    root: File,
    stage_name: String,
    active: bool,
    items: Vec<(PathBuf, Kind, Option<os::Id>)>,
    directories: HashMap<PathBuf, os::Id>,
}

#[cfg(any(target_os = "linux", feature = "experimental-archive-output"))]
impl Stage {
    fn policy(&self) -> &os::Policy {
        &self.destination.policy
    }

    /// Create a new directory; implicit parents must already have been created.
    pub(crate) fn create_dir(&mut self, path: &Path) -> Result<()> {
        self.create(path, Kind::Directory).map(drop)
    }

    /// Return a new writable file whose identity and privacy were checked.
    pub(crate) fn create_file(&mut self, path: &Path) -> Result<File> {
        self.create(path, Kind::File)
    }

    fn create(&mut self, path: &Path, kind: Kind) -> Result<File> {
        let parent = self.open_parent(path)?;
        let name = name(
            path.file_name()
                .ok_or_else(|| Error::new(ErrorCode::InvalidArchiveInput, "missing file name"))?,
        )?;
        let file = self.policy().create(&parent, name, kind)?;
        self.items.push((path.to_owned(), kind, None));
        let id = os::id(&file)?;
        self.items.last_mut().expect("journal entry").2 = Some(id);
        self.policy().private(&file, kind)?;
        if !os::same_volume(&self.root, &file)? {
            return Err(Error::new(
                ErrorCode::ArchiveDestination,
                "staging crossed volumes",
            ));
        }
        if kind == Kind::Directory {
            self.directories.insert(path.to_owned(), id);
        }
        Ok(file)
    }

    fn open_parent(&self, path: &Path) -> io::Result<File> {
        let mut directory = self.root.try_clone()?;
        let mut prefix = PathBuf::new();
        for component in path
            .parent()
            .ok_or(io::ErrorKind::InvalidInput)?
            .components()
        {
            let Component::Normal(leaf) = component else {
                return Err(io::ErrorKind::InvalidInput.into());
            };
            prefix.push(leaf);
            let expected = self
                .directories
                .get(&prefix)
                .ok_or(io::ErrorKind::NotFound)?;
            directory = os::open_dir(&directory, name(leaf)?)?;
            if os::id(&directory)? != *expected {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        Ok(directory)
    }

    /// Sync ancestor directories bottom-up before publishing the root.
    #[cfg(unix)]
    pub(crate) fn sync_descendants(&self, check_deadline: impl Fn() -> Result<()>) -> Result<()> {
        for (path, _, _) in self
            .items
            .iter()
            .rev()
            .filter(|(_, kind, _)| *kind == Kind::Directory)
        {
            check_deadline()?;
            let dir = self.open_parent(&path.join("sync"))?;
            os::sync_directory(&dir)?;
        }
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn sync_descendants(&self, check_deadline: impl Fn() -> Result<()>) -> Result<()> {
        check_deadline()
    }

    /// Sync the staging root, re-verify ancestry/checks, and publish atomically without replacing.
    pub(crate) fn commit(
        mut self,
        check: &dyn Fn(&[File]) -> Result<()>,
        before_publish: impl FnOnce() -> Result<()>,
    ) -> Result<Publication> {
        os::sync_directory(&self.root)?;
        before_publish()?;
        self.destination.recheck_verified()?;
        self.policy().private(&self.root, Kind::Directory)?;
        check(&self.destination.parents)?;
        os::publish(
            &self.root,
            self.destination.parent(),
            &self.stage_name,
            &self.destination.leaf,
        )
        .map_err(|err| match err.kind() {
            io::ErrorKind::AlreadyExists => Error::new(
                ErrorCode::OutputExists,
                "output already exists; nothing was replaced",
            ),
            io::ErrorKind::Unsupported => Error::new(
                ErrorCode::ArchiveUnsupported,
                "destination lacks exclusive directory rename",
            ),
            _ => Error::from(err),
        })?;
        // The no-replace rename committed. Even a failed parent sync must
        // not roll it back, retry it, or touch the now-vacant stage name.
        self.active = false;
        let publication = if os::sync_published_parent(self.destination.parent()).is_ok() {
            Publication::Synced
        } else {
            Publication::DurabilityUnconfirmed
        };
        Ok(publication)
    }

    /// Explicitly clean up staging on failure, returning `CleanupFailed` if cleanup itself errors.
    pub(crate) fn rollback(mut self, primary: Error) -> Error {
        if !self.active {
            return primary;
        }
        match self.cleanup() {
            Ok(()) => primary,
            Err(cleanup) => Error::cleanup_failed(primary, cleanup),
        }
    }

    fn cleanup(&mut self) -> io::Result<()> {
        self.active = false;
        let mut first = Ok(());
        for (path, kind, expected) in self.items.iter().rev() {
            let result = (|| {
                let parent = self.open_parent(path)?;
                let leaf = name(path.file_name().ok_or(io::ErrorKind::InvalidInput)?)?;
                os::remove_child(
                    &parent,
                    leaf,
                    *kind,
                    expected.ok_or(io::ErrorKind::PermissionDenied)?,
                )
            })();
            first = first.and(result);
        }
        let root = os::remove_root(&self.root, self.destination.parent(), &self.stage_name);
        first.and(root)
    }
}

#[cfg(any(target_os = "linux", feature = "experimental-archive-output"))]
impl Drop for Stage {
    fn drop(&mut self) {
        if self.active {
            let _ = self.cleanup();
        }
    }
}

#[cfg(any(unix, feature = "experimental-library-output"))]
fn cleanup_error(primary: Error, cleanup: io::Result<()>) -> Error {
    match cleanup {
        Ok(()) => primary,
        Err(cleanup) => Error::cleanup_failed(primary, cleanup),
    }
}

/// Anchor ZIP's explicit regular inputs without following links.
#[cfg(any(target_os = "linux", feature = "experimental-archive-output"))]
pub(crate) fn open_regular(path: &Path, _verified: bool) -> Result<File> {
    #[cfg(target_os = "linux")]
    return os::open_linux_input(path).map_err(|_| {
        Error::new(
            ErrorCode::ZipInput,
            "ZIP requires stable regular files with distinct portable basenames",
        )
    });

    #[cfg(not(target_os = "linux"))]
    {
        let zip_input = || {
            Error::new(
                ErrorCode::ZipInput,
                "ZIP requires stable regular files with distinct portable basenames",
            )
        };
        #[cfg(all(windows, feature = "experimental-library-output"))]
        if _verified {
            let input = os::ArchiveRoot::open(path).map_err(|_| zip_input())?;
            if !input.file.metadata()?.is_file() {
                return Err(zip_input());
            }
            return Ok(input.file);
        }
        let (parent, leaf) = split(path).map_err(|_| zip_input())?;
        let policy = os::Policy::new().map_err(|_| zip_input())?;
        let parents = policy.parents(parent, false).map_err(|_| zip_input())?;
        os::open_regular(parents.last().expect("checked root"), leaf).map_err(|_| zip_input())
    }
}
