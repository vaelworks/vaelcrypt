//! Zero-cyan terminal theme configuration and scoped heading/label styling.

#![forbid(unsafe_code)]

use std::{
    env, fmt,
    io::{self, IsTerminal, Write},
};

use vaelcrypt::{AppearanceFile, Rgb, TerminalTheme, keybook::Client};

use crate::{
    cli::{ThemeArgs, ThemeCommands, ThemeSetCommands},
    commands::{CliError, CliResult},
};

const ROOT_HELP_TITLE: &str =
    "Vaelcrypt — local post-quantum .vcrypt & age encryption with pinned public keys.";

/// Appearance resolved independently for stdout and stderr, once per invocation.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TerminalStyle {
    stdout: TerminalTheme,
    stderr: TerminalTheme,
}

impl TerminalStyle {
    /// Loads the user's optional terminal theme only when output streams support truecolor.
    /// Missing, malformed, or unreadable appearance files never block work.
    pub(crate) fn detect() -> Self {
        if !stderr_or_stdout_supports_truecolor() {
            return Self::default();
        }
        let (stdout_tty, stderr_tty) = (io::stdout().is_terminal(), io::stderr().is_terminal());
        if !stdout_tty && !stderr_tty {
            return Self::default();
        }
        let theme = AppearanceFile::for_user(Client::Terminal)
            .ok()
            .and_then(|file| TerminalTheme::load_from(&file).ok())
            .unwrap_or_default();
        Self {
            stdout: if stdout_tty {
                theme
            } else {
                TerminalTheme::Plain
            },
            stderr: if stderr_tty {
                theme
            } else {
                TerminalTheme::Plain
            },
        }
    }

    /// Returns the active truecolor theme for stderr when stderr is a truecolor TTY,
    /// or `TerminalTheme::Plain` otherwise.
    #[must_use]
    pub(crate) const fn stderr_theme(self) -> TerminalTheme {
        self.stderr
    }

    /// Formats a fixed human-facing label with truecolor SGR when the given theme is active.
    #[must_use]
    pub(crate) fn style_label(theme: TerminalTheme, label: &str) -> String {
        let Some((Rgb([r, g, b]), background)) = theme.colors() else {
            return label.to_owned();
        };
        if let Some(Rgb([br, bg, bb])) = background {
            format!("\x1b[38;2;{r};{g};{b};48;2;{br};{bg};{bb}m{label}\x1b[39;49m")
        } else {
            format!("\x1b[38;2;{r};{g};{b}m{label}\x1b[39m")
        }
    }

    /// Writes help text to stdout, styling only known headings and leaving arguments/flags plain.
    pub(crate) fn help(self, help: &str) {
        let mut rendered = help.to_owned();
        for heading in [
            ROOT_HELP_TITLE,
            "Usage:",
            "Commands:",
            "Arguments:",
            "Options:",
            "Examples:",
        ] {
            let styled = Self::style_label(self.stdout, heading);
            rendered = rendered.replacen(heading, &styled, 1);
        }
        let mut stdout = io::stdout().lock();
        let _ = stdout.write_all(rendered.as_bytes());
        if !rendered.ends_with('\n') {
            let _ = stdout.write_all(b"\n");
        }
    }

    /// Writes a best-effort diagnostic to stderr prefixed by a styled `vcrypt:` label.
    /// Never fails the caller after an operation has already committed.
    pub(crate) fn report(self, message: fmt::Arguments<'_>) {
        let _ = writeln!(
            io::stderr().lock(),
            "{} {message}",
            Self::style_label(self.stderr, "vcrypt:")
        );
    }

    /// Writes a PQC advisory line (`warning:` or `note:`) directly to stderr.
    pub(crate) fn advisory(self, prefix: &str, message: &str) {
        let _ = writeln!(
            io::stderr().lock(),
            "{} {message}",
            Self::style_label(self.stderr, prefix)
        );
    }
}

fn stderr_or_stdout_supports_truecolor() -> bool {
    cfg!(unix)
        && env::var_os("NO_COLOR").is_none()
        && env::var("TERM").is_ok_and(|term| !term.is_empty() && term != "dumb")
        && env::var("COLORTERM").is_ok_and(|term| matches!(term.as_str(), "truecolor" | "24bit"))
}

/// Executes `vcrypt theme <show|set>`.
pub(crate) fn run(args: &ThemeArgs) -> CliResult<()> {
    let file = AppearanceFile::for_user(Client::Terminal).map_err(|err| {
        keybook_theme_err(&err, "no per-user terminal theme location is available")
    })?;
    match &args.command {
        ThemeCommands::Show { json } => {
            let theme = load_theme_for_cli(&file)?;
            let mut stdout = io::stdout().lock();
            if *json {
                let encoded = theme.to_json().map_err(|err| {
                    keybook_theme_err(&err, "could not format terminal theme JSON")
                })?;
                writeln!(stdout, "{encoded}")?;
            } else {
                writeln!(stdout, "{}", theme.encode())?;
            }
            Ok(())
        }
        ThemeCommands::Set { mode } => {
            let theme = match mode {
                ThemeSetCommands::Plain => TerminalTheme::Plain,
                ThemeSetCommands::Light => TerminalTheme::Light,
                ThemeSetCommands::Dark => TerminalTheme::Dark,
                ThemeSetCommands::Custom { text, background } => {
                    TerminalTheme::custom(text, background.as_deref())
                        .map_err(|err| CliError::Message(err.to_string()))?
                }
            };
            theme.save_to(&file).map_err(|err| {
                keybook_theme_err(
                    &err,
                    "could not save the terminal theme; check terminal-theme and its config directory for permissions or blocking entries",
                )
            })
        }
    }
}

fn keybook_theme_err(err: &vaelcrypt::keybook::Error, context: &str) -> CliError {
    CliError::Message(format!("{}: {context}", err.code()))
}

fn load_theme_for_cli(file: &AppearanceFile) -> CliResult<TerminalTheme> {
    match file.load() {
        Ok(Some(text)) => TerminalTheme::parse(&text).map_err(|err| {
            keybook_theme_err(
                &err,
                "invalid terminal theme; replace it with 'vcrypt theme set plain'",
            )
        }),
        Ok(None) => Ok(TerminalTheme::Plain),
        Err(err) if err.code() == vaelcrypt::keybook::ErrorCode::AppearanceInvalid => {
            Err(keybook_theme_err(
                &err,
                "invalid terminal theme; replace it with 'vcrypt theme set plain'",
            ))
        }
        Err(err) => Err(keybook_theme_err(
            &err,
            "could not read the terminal theme; check terminal-theme and its config directory for permissions or blocking entries",
        )),
    }
}
