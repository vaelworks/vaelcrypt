//! Persistent configured sender self-recipient independent of the `SQLite` keybook.

use std::{
    fs,
    io::{self, Read as _, Write as _},
    path::{Path, PathBuf},
};

use neotales_crypto_file::Recipient;
use zeroize::Zeroizing;

use crate::{
    MAX_RECIPIENTS,
    config_file::open_setting,
    error::{Error, ErrorCode, Result},
};

const MAX_SETTING_BYTES: usize = 16 * 1024 + 2;

/// An explicitly configured sender public key, independent of the keybook.
///
/// Supports post-quantum (`age1pq1...`) as well as classical recipients. No private
/// identity is discovered or stored.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SenderSettings(PathBuf);

impl SenderSettings {
    /// Selects the native per-user Vaelcrypt sender-recipient configuration file.
    /// Does not touch the filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::SenderSettingsRead`] if no per-user config directory is available.
    pub fn for_user() -> Result<Self> {
        let dirs = directories::ProjectDirs::from("", "", "vaelcrypt").ok_or_else(|| {
            Error::new(
                ErrorCode::SenderSettingsRead,
                "per-user config directory unavailable",
            )
        })?;
        Ok(Self::at(dirs.config_dir().join("sender-recipient")))
    }

    /// Selects an explicit file path without accessing it.
    #[must_use]
    pub const fn at(path: PathBuf) -> Self {
        Self(path)
    }

    /// Returns the configured path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Loads the configured canonical public recipient (`None` if missing).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::SenderSettingsRead`] if opening/reading fails or
    /// [`ErrorCode::SenderSettingsInvalid`] if the file is oversized, non-UTF-8,
    /// malformed, or non-canonical.
    pub fn load(&self) -> Result<Option<Recipient>> {
        let file = match open_setting(&self.0) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                check_existing_parent(&self.0).map_err(|io_err| {
                    Error::with_source(
                        ErrorCode::SenderSettingsRead,
                        "sender settings parent check failed",
                        io_err,
                    )
                })?;
                return Ok(None);
            }
            Err(err) => {
                return Err(Error::with_source(
                    ErrorCode::SenderSettingsRead,
                    "could not open sender settings",
                    err,
                ));
            }
        };

        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_SETTING_BYTES + 1));
        file.take((MAX_SETTING_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|err| {
                Error::with_source(
                    ErrorCode::SenderSettingsRead,
                    "could not read sender settings",
                    err,
                )
            })?;
        if bytes.len() > MAX_SETTING_BYTES {
            return Err(Error::new(
                ErrorCode::SenderSettingsInvalid,
                "sender settings file exceeds maximum size",
            ));
        }

        let text = std::str::from_utf8(&bytes).map_err(|_| {
            Error::new(
                ErrorCode::SenderSettingsInvalid,
                "sender settings file is not valid UTF-8",
            )
        })?;
        let line = text
            .strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .unwrap_or(text);
        let key = Recipient::parse(line).map_err(|_| {
            Error::new(
                ErrorCode::SenderSettingsInvalid,
                "sender settings file contains an invalid recipient",
            )
        })?;
        if key.as_str() != line {
            return Err(Error::new(
                ErrorCode::SenderSettingsInvalid,
                "sender settings recipient is not in canonical form",
            ));
        }
        Ok(Some(key))
    }

    /// Loads the configured sender recipient and reports whether it is post-quantum.
    ///
    /// # Errors
    ///
    /// Same as [`Self::load`].
    pub fn is_post_quantum(&self) -> Result<Option<bool>> {
        Ok(self.load()?.map(|recipient| recipient.is_post_quantum()))
    }

    /// Atomically replaces the sender setting with `key` (canonical form).
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::SenderSettingsWrite`] on filesystem failure.
    pub fn set(&self, key: &Recipient) -> Result<()> {
        self.write(key).map_err(|err| {
            Error::with_source(
                ErrorCode::SenderSettingsWrite,
                "could not write sender settings",
                err,
            )
        })
    }

    /// Removes the sender settings file without following a symlink. Missing is a no-op.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::SenderSettingsWrite`] if removal fails.
    pub fn clear(&self) -> Result<()> {
        match fs::remove_file(&self.0) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(Error::with_source(
                ErrorCode::SenderSettingsWrite,
                "could not clear sender settings",
                err,
            )),
        }
    }

    /// Appends the configured sender recipient to `recipients` unless already present.
    ///
    /// Requires at least one explicit recipient and enforces the `128`-recipient limit.
    /// Returns `false` when no sender is configured; errors leave `recipients` unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::NoKeys`] if `recipients` is empty,
    /// [`ErrorCode::LimitExceeded`] if adding the sender would exceed `128`, or
    /// [`Self::load`] errors.
    pub fn include(&self, recipients: &mut Vec<Recipient>) -> Result<bool> {
        if recipients.is_empty() {
            return Err(Error::new(
                ErrorCode::NoKeys,
                "at least one explicit recipient is required before including sender",
            ));
        }
        if recipients.len() > MAX_RECIPIENTS {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "recipient count exceeds maximum (128)",
            ));
        }
        let Some(key) = self.load()? else {
            return Ok(false);
        };
        if !recipients.iter().any(|item| item.as_str() == key.as_str()) {
            if recipients.len() == MAX_RECIPIENTS {
                return Err(Error::new(
                    ErrorCode::LimitExceeded,
                    "including sender exceeds maximum recipient count (128)",
                ));
            }
            recipients.push(key);
        }
        Ok(true)
    }

    fn write(&self, key: &Recipient) -> io::Result<()> {
        let parent = self
            .0
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut dirs = fs::DirBuilder::new();
        dirs.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            dirs.mode(0o700);
        }
        dirs.create(parent)?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        writeln!(file, "{}", key.as_str())?;
        file.as_file().sync_all()?;
        file.persist(&self.0).map_err(|err| err.error)?;
        Ok(())
    }
}

fn check_existing_parent(path: &Path) -> io::Result<()> {
    for parent in path
        .ancestors()
        .skip(1)
        .filter(|p| !p.as_os_str().is_empty())
    {
        match fs::symlink_metadata(parent) {
            Ok(_) => {
                if fs::metadata(parent)?.is_dir() {
                    return Ok(());
                }
                return Err(io::ErrorKind::NotADirectory.into());
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}
