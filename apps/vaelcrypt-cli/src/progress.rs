//! Cross-platform, foreground-safe `indicatif 0.18` progress rendering driven synchronously by `ProgressEvent`.

use std::{
    env,
    io::{self, IsTerminal},
};

use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use vaelcrypt::{ProgressEvent, Rgb, TerminalTheme};

use crate::theme::TerminalStyle;

const SPINNER_TICKS: &str = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏ ";
const PROGRESS_CHARS: &str = "█░";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RenderMode {
    None,
    Phase,
    KnownBar,
    UnknownBytes,
}

/// Synchronous progress bar/spinner observer for `vaelcrypt` streaming operations.
///
/// Automatically hides on `--quiet`, `--no-progress`, redirected stderr, `TERM=dumb`, or
/// backgrounded Unix jobs, and clears cleanly before completion or error reporting.
pub(crate) struct ProgressTracker {
    enabled: bool,
    draw_target: Option<ProgressDrawTarget>,
    theme: TerminalTheme,
    bar: Option<ProgressBar>,
    mode: RenderMode,
    total_bytes: Option<u64>,
}

impl ProgressTracker {
    /// Initializes progress tracking for the current terminal state.
    pub(crate) fn new(style: TerminalStyle, quiet: bool, no_progress: bool) -> Self {
        let draw_target = if quiet
            || no_progress
            || !io::stderr().is_terminal()
            || env::var_os("TERM").is_some_and(|term| term == "dumb")
        {
            None
        } else {
            build_draw_target()
        };

        Self {
            enabled: draw_target.is_some(),
            draw_target,
            theme: style.stderr_theme(),
            bar: None,
            mode: RenderMode::None,
            total_bytes: None,
        }
    }

    /// Returns `true` if progress rendering is enabled on a foreground terminal.
    #[must_use]
    pub(crate) const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Consumes a synchronous [`ProgressEvent`] and updates the progress bar/spinner.
    pub(crate) fn observe(&mut self, event: ProgressEvent) {
        if !self.enabled {
            return;
        }
        match event {
            ProgressEvent::Preparing => {
                self.set_phase("Preparing…");
            }
            ProgressEvent::DerivingKey => {
                self.set_phase("Deriving passphrase key…");
            }
            ProgressEvent::Unlocking => {
                self.set_phase("Unlocking key slot…");
            }
            ProgressEvent::TotalBytes(total) => {
                self.total_bytes = Some(total);
                let pb = self.ensure_bar(RenderMode::KnownBar, Some(total));
                pb.set_length(total);
                pb.set_position(0);
                pb.force_draw();
            }
            ProgressEvent::Bytes(bytes) => {
                if let Some(total) = self.total_bytes {
                    let pb = self.ensure_bar(RenderMode::KnownBar, Some(total));
                    pb.set_position(bytes.min(total));
                } else {
                    let first_unknown = self.mode != RenderMode::UnknownBytes;
                    let pb = self.ensure_bar(RenderMode::UnknownBytes, None);
                    pb.set_position(bytes);
                    if first_unknown {
                        pb.force_draw();
                    } else {
                        pb.tick();
                    }
                }
            }
            ProgressEvent::Finalizing => {
                if let Some(total) = self.total_bytes {
                    let pb = self.ensure_bar(RenderMode::KnownBar, Some(total));
                    pb.set_position(total);
                    pb.force_draw();
                } else {
                    self.set_phase("Finalizing…");
                }
            }
            _ => {}
        }
    }

    fn set_phase(&mut self, msg: &'static str) {
        let pb = self.ensure_bar(RenderMode::Phase, None);
        pb.set_message(msg);
        pb.force_draw();
    }

    fn ensure_bar(&mut self, mode: RenderMode, total: Option<u64>) -> &ProgressBar {
        if self.bar.is_none() {
            let target = self
                .draw_target
                .take()
                .unwrap_or_else(ProgressDrawTarget::hidden);
            let pb = match total {
                Some(len) => ProgressBar::with_draw_target(Some(len), target),
                None => ProgressBar::with_draw_target(None, target),
            };
            self.bar = Some(pb);
        }
        if self.mode != mode {
            let style = build_style(self.theme, mode);
            if let Some(pb) = &self.bar {
                pb.set_style(style);
            }
            self.mode = mode;
        }
        self.bar.as_ref().expect("progress bar initialized")
    }

    /// Clears and finishes any active progress bar.
    pub(crate) fn clear(&mut self) {
        if let Some(pb) = self.bar.take() {
            pb.finish_and_clear();
        }
    }
}

impl Drop for ProgressTracker {
    fn drop(&mut self) {
        self.clear();
    }
}

fn build_style(theme: TerminalTheme, mode: RenderMode) -> ProgressStyle {
    let accent = theme.colors().map(|(Rgb([r, g, b]), _)| (r, g, b));
    match mode {
        RenderMode::None | RenderMode::Phase => {
            let template = match accent {
                Some((r, g, b)) => format!("\x1b[38;2;{r};{g};{b}m{{spinner}}\x1b[39m {{msg}}"),
                None => "{spinner} {msg}".to_owned(),
            };
            ProgressStyle::with_template(&template)
                .unwrap_or_else(|_| ProgressStyle::default_spinner())
                .tick_chars(SPINNER_TICKS)
        }
        RenderMode::KnownBar => {
            let template = match accent {
                Some((r, g, b)) => format!(
                    "[\x1b[38;2;{r};{g};{b}m{{bar:24}}\x1b[39m] {{percent:>3}}%  {{binary_bytes}} / {{binary_total_bytes}}  {{binary_bytes_per_sec}}  ETA {{eta}}"
                ),
                None => {
                    "[{bar:24}] {percent:>3}%  {binary_bytes} / {binary_total_bytes}  {binary_bytes_per_sec}  ETA {eta}"
                        .to_owned()
                }
            };
            ProgressStyle::with_template(&template)
                .unwrap_or_else(|_| ProgressStyle::default_bar())
                .progress_chars(PROGRESS_CHARS)
        }
        RenderMode::UnknownBytes => {
            let template = match accent {
                Some((r, g, b)) => format!(
                    "\x1b[38;2;{r};{g};{b}m{{spinner}}\x1b[39m Streaming payload…  {{binary_bytes}}  {{binary_bytes_per_sec}}"
                ),
                None => "{spinner} Streaming payload…  {binary_bytes}  {binary_bytes_per_sec}"
                    .to_owned(),
            };
            ProgressStyle::with_template(&template)
                .unwrap_or_else(|_| ProgressStyle::default_spinner())
                .tick_chars(SPINNER_TICKS)
        }
    }
}

#[cfg(unix)]
fn build_draw_target() -> Option<ProgressDrawTarget> {
    unix::open_foreground_stderr()
        .map(|term| ProgressDrawTarget::term_like_with_hz(Box::new(term), 15))
}

#[cfg(windows)]
#[allow(
    clippy::unnecessary_wraps,
    reason = "Unix and other-platform build_draw_target variants are fallible"
)]
fn build_draw_target() -> Option<ProgressDrawTarget> {
    Some(ProgressDrawTarget::stderr_with_hz(15))
}

#[cfg(not(any(unix, windows)))]
fn build_draw_target() -> Option<ProgressDrawTarget> {
    None
}

#[cfg(unix)]
mod unix {
    use std::{
        fs::{File, OpenOptions},
        io::{self, Write},
        marker::PhantomData,
        mem::MaybeUninit,
        os::unix::fs::OpenOptionsExt,
        ptr,
        sync::Mutex,
    };

    use indicatif::TermLike;
    use rustix::{
        process::getpgrp,
        termios::{tcgetpgrp, tcgetwinsize},
    };

    use crate::secure_terminal::is_foreground_tty;

    #[derive(Debug)]
    pub(super) struct ForegroundStderr {
        terminal: Mutex<Option<File>>,
    }

    pub(super) fn open_foreground_stderr() -> Option<ForegroundStderr> {
        let stderr = io::stderr();
        if !is_foreground_tty(&stderr) {
            return None;
        }
        let terminal = reopen_stderr_nonblocking(&stderr)?;
        if !is_foreground_tty(&terminal) {
            return None;
        }
        Some(ForegroundStderr {
            terminal: Mutex::new(Some(terminal)),
        })
    }

    #[cfg(target_os = "linux")]
    fn reopen_stderr_nonblocking(_stderr: &io::Stderr) -> Option<File> {
        // Reopen, don't dup: O_NONBLOCK must not alter stderr's shared open file
        // description. Using procfs also guarantees we target stderr's exact TTY.
        OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open("/proc/self/fd/2")
            .ok()
    }

    #[cfg(not(target_os = "linux"))]
    fn reopen_stderr_nonblocking(stderr: &io::Stderr) -> Option<File> {
        let stderr_stat = rustix::fs::fstat(stderr).ok()?;
        let tty = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open("/dev/tty")
            .ok()?;
        let tty_stat = rustix::fs::fstat(&tty).ok()?;
        if tty_stat.st_dev != stderr_stat.st_dev || tty_stat.st_ino != stderr_stat.st_ino {
            return None;
        }
        Some(tty)
    }

    impl ForegroundStderr {
        fn write_bytes(&self, bytes: &[u8]) {
            if bytes.is_empty() {
                return;
            }
            let mut guard = self
                .terminal
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(ref mut file) = *guard else {
                return;
            };
            let Some(_mask) = BlockTtou::new() else {
                *guard = None;
                return;
            };
            if tcgetpgrp(&*file).is_ok_and(|group| group == getpgrp()) {
                match file.write(bytes) {
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        *guard = None;
                    }
                }
            } else {
                *guard = None;
            }
        }
    }

    impl TermLike for ForegroundStderr {
        fn width(&self) -> u16 {
            let guard = self
                .terminal
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .as_ref()
                .and_then(|file| tcgetwinsize(file).ok())
                .map(|ws| ws.ws_col)
                .filter(|&cols| cols > 0)
                .unwrap_or(80)
        }

        fn height(&self) -> u16 {
            let guard = self
                .terminal
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .as_ref()
                .and_then(|file| tcgetwinsize(file).ok())
                .map(|ws| ws.ws_row)
                .filter(|&rows| rows > 0)
                .unwrap_or(24)
        }

        fn move_cursor_up(&self, n: usize) -> io::Result<()> {
            if n > 0 {
                self.write_bytes(format!("\x1b[{n}A").as_bytes());
            }
            Ok(())
        }

        fn move_cursor_down(&self, n: usize) -> io::Result<()> {
            if n > 0 {
                self.write_bytes(format!("\x1b[{n}B").as_bytes());
            }
            Ok(())
        }

        fn move_cursor_right(&self, n: usize) -> io::Result<()> {
            if n > 0 {
                self.write_bytes(format!("\x1b[{n}C").as_bytes());
            }
            Ok(())
        }

        fn move_cursor_left(&self, n: usize) -> io::Result<()> {
            if n > 0 {
                self.write_bytes(format!("\x1b[{n}D").as_bytes());
            }
            Ok(())
        }

        fn write_line(&self, s: &str) -> io::Result<()> {
            let mut buf = Vec::with_capacity(s.len().saturating_add(1));
            buf.extend_from_slice(s.as_bytes());
            buf.push(b'\n');
            self.write_bytes(&buf);
            Ok(())
        }

        fn write_str(&self, s: &str) -> io::Result<()> {
            self.write_bytes(s.as_bytes());
            Ok(())
        }

        fn clear_line(&self) -> io::Result<()> {
            self.write_bytes(b"\r\x1b[2K");
            Ok(())
        }

        fn flush(&self) -> io::Result<()> {
            Ok(())
        }
    }

    struct BlockTtou {
        previous: MaybeUninit<libc::sigset_t>,
        _thread: PhantomData<*mut ()>,
    }

    impl BlockTtou {
        #[allow(unsafe_code)]
        fn new() -> Option<Self> {
            let mut set = MaybeUninit::<libc::sigset_t>::zeroed();
            let mut previous = MaybeUninit::<libc::sigset_t>::zeroed();
            // SAFETY: both pointers reference valid sigset_t storage on this thread.
            unsafe {
                if libc::sigemptyset(set.as_mut_ptr()) != 0
                    || libc::sigaddset(set.as_mut_ptr(), libc::SIGTTOU) != 0
                    || libc::pthread_sigmask(libc::SIG_BLOCK, set.as_ptr(), previous.as_mut_ptr())
                        != 0
                {
                    return None;
                }
                Some(Self {
                    previous,
                    _thread: PhantomData,
                })
            }
        }
    }

    impl Drop for BlockTtou {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: `previous` was initialized by `pthread_sigmask` on this same thread.
            unsafe {
                libc::pthread_sigmask(libc::SIG_SETMASK, self.previous.as_ptr(), ptr::null_mut());
            }
        }
    }
}
