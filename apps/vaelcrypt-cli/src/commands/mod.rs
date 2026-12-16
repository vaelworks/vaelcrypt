//! CLI command handlers and shared credential, target, and terminal helpers.

#![forbid(unsafe_code)]

pub(crate) mod crypto;
pub(crate) mod key;
pub(crate) mod list;

use std::{
    ffi::OsString,
    fs::File,
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use vaelcrypt::{
    Error, ErrorCode, Identity, Keybook, PassphraseCallback, PinUpdate, Publication, Recipient,
    RecipientTargetSpec, RecoveryKey, ResolvedTargets, Result, SecretBytes, SenderSettings,
};
use zeroize::Zeroizing;

use crate::{secure_terminal, theme::TerminalStyle};

const MAX_IDENTITY_FILES: usize = 128;
const MAX_RECOVERY_KEY_FILE_BYTES: usize = 4096;

/// CLI error carrying an optional custom message (for terminal/CLI validation errors not
/// produced by the `vaelcrypt` library).
pub(crate) enum CliError {
    Library(Error),
    Message(String),
}

impl From<Error> for CliError {
    fn from(err: Error) -> Self {
        Self::Library(err)
    }
}

impl From<vaelcrypt::crypto::Error> for CliError {
    fn from(err: vaelcrypt::crypto::Error) -> Self {
        Self::Library(Error::from(err))
    }
}

impl From<vaelcrypt::keybook::Error> for CliError {
    fn from(err: vaelcrypt::keybook::Error) -> Self {
        Self::Library(Error::from(err))
    }
}

impl From<vaelcrypt::archive::Error> for CliError {
    fn from(err: vaelcrypt::archive::Error) -> Self {
        Self::Library(Error::from(err))
    }
}

impl From<io::Error> for CliError {
    fn from(err: io::Error) -> Self {
        Self::Library(Error::from(err))
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Library(err) => write!(f, "{err}"),
            Self::Message(msg) => f.write_str(msg),
        }
    }
}

pub(crate) type CliResult<T> = std::result::Result<T, CliError>;
pub(crate) type PromptErrorSlot = Arc<Mutex<Option<String>>>;

/// Opens the explicit `--db` keybook or the per-user keybook.
pub(crate) fn open_keybook(selected: Option<&Path>) -> Result<Keybook> {
    if let Some(path) = selected {
        return Ok(Keybook::open(path)?);
    }
    Ok(Keybook::for_user()?)
}

/// Resolves `--to`, `--list`, and optional self-inclusion without unnecessarily opening a keybook
/// when only inline public keys are provided.
pub(crate) fn resolve_targets(
    db: Option<&Path>,
    to: &[String],
    lists: &[String],
    no_self: bool,
) -> Result<ResolvedTargets> {
    let spec = RecipientTargetSpec {
        to: to.to_vec(),
        lists: lists.to_vec(),
        include_self: !no_self,
    };

    let needs_keybook = !lists.is_empty() || to.iter().any(|item| Recipient::parse(item).is_err());
    let keybook = if needs_keybook {
        Some(open_keybook(db)?)
    } else {
        None
    };
    let sender = if no_self {
        None
    } else {
        Some(SenderSettings::for_user()?)
    };

    spec.resolve_optional(keybook.as_ref(), sender.as_ref())
}

/// Prompts once on a foreground controlling terminal/console for a secret.
pub(crate) fn prompt_secret(label: &str) -> CliResult<SecretBytes> {
    secure_terminal::request(label).map_err(|err| {
        let msg = match err {
            secure_terminal::Error::Unavailable => {
                "secure password prompting requires a foreground controlling terminal or attached Windows console"
            }
            secure_terminal::Error::Terminal => "secure password prompting failed",
            secure_terminal::Error::Busy => {
                "another password prompt is already active on this terminal"
            }
            secure_terminal::Error::Cancelled => "password entry cancelled",
            secure_terminal::Error::PasswordLength => {
                "passphrase must be valid UTF-8 and at most 65536 bytes"
            }
        };
        CliError::Message(msg.to_owned())
    })
}

/// Prompts twice and verifies constant-time equality before returning the confirmed secret.
pub(crate) fn prompt_confirmed_secret(label: &str, confirm_label: &str) -> CliResult<SecretBytes> {
    let first = prompt_secret(label)?;
    let second = prompt_secret(confirm_label)?;
    if !ct_eq_slices(first.expose(), second.expose()) {
        return Err(CliError::Message("passphrases do not match".to_owned()));
    }
    Ok(first)
}

fn ct_eq_slices(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = usize::from(a.len() != b.len());
    for i in 0..max_len {
        let lhs = a.get(i).copied().unwrap_or(0);
        let rhs = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(lhs ^ rhs);
    }
    diff == 0
}

/// Reads a `VCR1...` Bech32m recovery key from a bounded text file.
pub(crate) fn read_recovery_key_file(path: &Path) -> CliResult<RecoveryKey> {
    let mut file = File::open(path)?;
    let mut raw = Zeroizing::new([0u8; MAX_RECOVERY_KEY_FILE_BYTES + 1]);
    let mut filled = 0usize;
    while filled < raw.len() {
        match file.read(&mut raw[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
    if filled > MAX_RECOVERY_KEY_FILE_BYTES {
        return Err(Error::new(
            ErrorCode::LimitExceeded,
            "recovery key file exceeds 4 KiB limit",
        )
        .into());
    }
    let text = std::str::from_utf8(&raw[..filled])
        .map_err(|_| Error::new(ErrorCode::InvalidInput, "recovery key file is not UTF-8"))?;
    let line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .ok_or_else(|| Error::new(ErrorCode::InvalidInput, "recovery key file is empty"))?;
    Ok(RecoveryKey::parse(line)?)
}

/// Prompts for a `VCR1...` recovery key on a secure foreground terminal.
pub(crate) fn prompt_recovery_key() -> CliResult<RecoveryKey> {
    let secret = prompt_secret("Recovery key (VCR1...): ")?;
    let text = secret.as_str()?;
    Ok(RecoveryKey::parse(text)?)
}

/// Builds a [`PassphraseCallback`] for unlocking passphrase-encrypted SSH identities.
pub(crate) fn ssh_passphrase_callback(
    allow_skip_on_unavailable: bool,
    last_error: PromptErrorSlot,
) -> PassphraseCallback {
    use vaelcrypt::crypto::{Error as CryptoError, ErrorCode as CryptoErrorCode};

    Arc::new(
        move |description: &str| match secure_terminal::request(description) {
            Ok(secret) => Ok(Some(secret)),
            Err(secure_terminal::Error::Unavailable) if allow_skip_on_unavailable => Ok(None),
            Err(secure_terminal::Error::Unavailable) => {
                let msg = "secure password prompting requires a foreground controlling terminal";
                if let Ok(mut slot) = last_error.lock() {
                    *slot = Some(msg.to_owned());
                }
                Err(CryptoError::new(CryptoErrorCode::PassphraseMissing, msg))
            }
            Err(secure_terminal::Error::Busy) => {
                let msg = "another password prompt is already active on this terminal";
                if let Ok(mut slot) = last_error.lock() {
                    *slot = Some(msg.to_owned());
                }
                Err(CryptoError::new(CryptoErrorCode::PassphraseMissing, msg))
            }
            Err(secure_terminal::Error::Cancelled) => {
                let msg = "password entry cancelled";
                if let Ok(mut slot) = last_error.lock() {
                    *slot = Some(msg.to_owned());
                }
                Err(CryptoError::new(CryptoErrorCode::Cancelled, msg))
            }
            Err(secure_terminal::Error::PasswordLength) => {
                let msg = "passphrase must be valid UTF-8 and at most 65536 bytes";
                if let Ok(mut slot) = last_error.lock() {
                    *slot = Some(msg.to_owned());
                }
                Err(CryptoError::new(CryptoErrorCode::InvalidInput, msg))
            }
            Err(secure_terminal::Error::Terminal) => {
                let msg = "secure password prompting failed";
                if let Ok(mut slot) = last_error.lock() {
                    *slot = Some(msg.to_owned());
                }
                Err(CryptoError::new(CryptoErrorCode::PassphraseMissing, msg))
            }
        },
    )
}

/// Reads all `-i/--identity` files up to `128` total identities.
pub(crate) fn read_identities(paths: &[PathBuf]) -> CliResult<(Vec<Identity>, PromptErrorSlot)> {
    let last_error = Arc::new(Mutex::new(None));
    let cb = ssh_passphrase_callback(paths.len() > 1, Arc::clone(&last_error));
    let mut identities = Vec::new();
    for path in paths {
        let file = File::open(path)?;
        let loaded = Identity::read(file, Some(&cb))?;
        if identities.len().saturating_add(loaded.len()) > MAX_IDENTITY_FILES {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "identity count exceeds maximum (128)",
            )
            .into());
        }
        identities.extend(loaded);
    }
    Ok((identities, last_error))
}

/// Computes the default encryption output path (preserving non-UTF-8 `OsString` bytes).
pub(crate) fn default_encrypt_output(input: &Path, extension: &str) -> CliResult<PathBuf> {
    if input == Path::new("-") {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "cannot infer output path for stdin '-'; specify -o <FILE>",
        )
        .into());
    }
    let mut os = OsString::from(input.as_os_str());
    os.push(extension);
    Ok(PathBuf::from(os))
}

/// Computes the default decryption output path by stripping `.vcrypt`/`.age` or appending `.decrypted`.
pub(crate) fn default_decrypt_output(input: &Path) -> CliResult<PathBuf> {
    if input == Path::new("-") {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "cannot infer output path for stdin '-'; specify -o <FILE>",
        )
        .into());
    }
    if input
        .extension()
        .is_some_and(|ext| ext == "vcrypt" || ext == "age")
    {
        Ok(input.with_extension(""))
    } else {
        let mut os = OsString::from(input.as_os_str());
        os.push(".decrypted");
        Ok(PathBuf::from(os))
    }
}

/// Computes the default `export-age` output path.
pub(crate) fn default_export_output(input: &Path) -> CliResult<PathBuf> {
    if input == Path::new("-") {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "cannot infer output path for stdin '-'; specify -o <FILE>",
        )
        .into());
    }
    if input.extension().is_some_and(|ext| ext == "vcrypt") {
        Ok(input.with_extension("age"))
    } else {
        let mut os = OsString::from(input.as_os_str());
        os.push(".age");
        Ok(PathBuf::from(os))
    }
}

/// Reports a non-confirmed parent sync publication warning to stderr.
pub(crate) fn report_publication(
    style: TerminalStyle,
    artifact: &'static str,
    publication: Publication,
) {
    if publication == Publication::DurabilityUnconfirmed {
        style.report(format_args!(
            "warning: {artifact} was published, but its durability is unconfirmed; verify the destination passed to -o and do not retry"
        ));
    }
}

/// Requires interactive stdin + stderr terminals before TOFU or destructive confirmation prompts.
pub(crate) fn require_confirmation_terminal() -> CliResult<()> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return Err(CliError::Message(
            "interactive confirmation requires a terminal on stdin and stderr".to_owned(),
        ));
    }
    Ok(())
}

/// Writes a human-readable forge TOFU pin diff to `out`.
pub(crate) fn write_pin_diff(out: &mut impl Write, update: &PinUpdate) -> io::Result<()> {
    writeln!(out, "Account: {}", update.fetched().source())?;
    for key in update.fetched().keys() {
        let mark = if update
            .added()
            .iter()
            .any(|added| added.as_str() == key.as_str())
        {
            "+"
        } else {
            "="
        };
        writeln!(out, "{mark} {} {}", key.kind(), key.fingerprint())?;
    }
    for key in update.removed() {
        writeln!(out, "- {} {}", key.kind(), key.fingerprint())?;
    }
    for (kind, count) in update.fetched().skipped() {
        writeln!(out, "Skipped {count} unsupported {kind} key(s)")?;
    }
    if !update.changed() {
        writeln!(out, "No changes to trusted pins.")?;
    }
    Ok(())
}

/// Displays a forge TOFU pin diff and applies changes only upon explicit `'yes'` confirmation.
pub(crate) fn review_pins(keybook: &mut Keybook, update: PinUpdate) -> CliResult<()> {
    let mut stderr = io::stderr().lock();
    write_pin_diff(&mut stderr, &update)?;
    if !update.changed() {
        return Ok(());
    }
    writeln!(
        stderr,
        "Verify every proposed fingerprint independently. Each listed key can decrypt future files."
    )?;
    write!(stderr, "Type 'yes' to trust exactly this set: ")?;
    stderr.flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if answer.trim() == "yes" {
        keybook.save_reviewed_forge_pins(update)?;
        writeln!(stderr, "Pins saved.")?;
    } else {
        writeln!(stderr, "No pins changed.")?;
    }
    Ok(())
}
