//! Native controlling-terminal password entry, without inherited stdio.
//!
//! The 120-second bound applies to input, not to terminal setup, mode
//! restoration, or output syscalls. Locks coordinate cooperating Vaelcrypt
//! processes sharing a terminal; they cannot stop other programs
//! from reading the terminal or altering its modes. Forced termination or
//! terminal loss can prevent restoration.

#![allow(
    dead_code,
    reason = "platform-specific prompt error variants and helpers differ by OS"
)]

use std::time::Duration;

use vaelcrypt::SecretBytes;
use zeroize::Zeroizing;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
#[cfg(windows)]
mod windows;

/// Errors returned by native controlling-terminal password entry.
pub(crate) enum Error {
    /// Preflight refused before installing a cancellation handler, changing
    /// modes, or writing any part of the prompt.
    Unavailable,
    /// Terminal configuration, restoration, or I/O failed.
    Terminal,
    /// Another prompt is already active on this terminal or console.
    Busy,
    /// The user or a signal cancelled the prompt, or the input deadline expired.
    Cancelled,
    /// Empty, non-UTF-8, or oversized (> 65536 bytes) password input.
    PasswordLength,
}

impl Error {
    /// Classify terminal validation failures only at read-only preflight
    /// sites. Busy and cancellation must not turn into a skipped identity.
    #[allow(dead_code, reason = "used on supported prompt platforms")]
    fn preflight(self) -> Self {
        match self {
            Self::Terminal => Self::Unavailable,
            other => other,
        }
    }
}

type Result<T> = std::result::Result<T, Error>;
type Secret = Zeroizing<Vec<u8>>;
const MAX_PASSWORD_BYTES: usize = 64 * 1024;
const PROMPT_TIMEOUT: Duration = Duration::from_secs(120);

/// Read from an attached terminal only, after verified echo disable and
/// discard of pre-prompt input. Never prompt using redirected stdio.
pub(crate) fn request(label: &str) -> Result<SecretBytes> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let mut secret = unix::request(label)?;
        Ok(SecretBytes::new(std::mem::take(&mut *secret)))
    }
    #[cfg(windows)]
    {
        let mut secret = windows::request(label)?;
        Ok(SecretBytes::new(std::mem::take(&mut *secret)))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = label;
        Err(Error::Unavailable)
    }
}

/// Checks whether the current process has a foreground controlling terminal on Unix.
#[cfg(unix)]
pub(crate) fn is_foreground_tty(fd: &impl std::os::fd::AsFd) -> bool {
    rustix::termios::tcgetpgrp(fd).is_ok_and(|group| group == rustix::process::getpgrp())
}
