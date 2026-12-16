//! `vcrypt` CLI binary entrypoint (`0.0.0-alpha.0`).

mod cli;
mod commands;
mod completion;
mod pqc_ui;
mod progress;
mod secure_terminal;
mod theme;

use std::{
    io::{self, Write as _},
    process,
};

use clap::{Parser, error::ErrorKind};

use cli::{Cli, Commands};
use theme::TerminalStyle;

fn main() {
    let style = TerminalStyle::detect();
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => handle_parse_error(&err, style),
    };

    let res = match &cli.command {
        Commands::Encrypt(args) => commands::crypto::run_encrypt(
            args,
            cli.db.as_deref(),
            style,
            cli.quiet,
            cli.no_progress,
        ),
        Commands::Decrypt(args) => {
            commands::crypto::run_decrypt(args, style, cli.quiet, cli.no_progress)
        }
        Commands::Inspect(args) => commands::crypto::run_inspect(args, style, cli.quiet),
        Commands::ExportAge(args) => commands::crypto::run_export_age(
            args,
            cli.db.as_deref(),
            style,
            cli.quiet,
            cli.no_progress,
        ),
        Commands::Archive(args) => commands::crypto::run_archive(
            args,
            cli.db.as_deref(),
            style,
            cli.quiet,
            cli.no_progress,
        ),
        Commands::Extract(args) => {
            commands::crypto::run_extract(args, style, cli.quiet, cli.no_progress)
        }
        Commands::Zip(args) => {
            commands::crypto::run_zip(args, cli.db.as_deref(), style, cli.quiet, cli.no_progress)
        }
        Commands::Key(args) => commands::key::run(args, cli.db.as_deref(), style, cli.quiet),
        Commands::List(args) => commands::list::run(args, cli.db.as_deref()),
        Commands::Completion(args) => completion::run_generate(args).map_err(Into::into),
        Commands::InternalComplete(args) => {
            completion::run_internal(cli.db.as_deref(), args).map_err(Into::into)
        }
        Commands::Theme(args) => theme::run(args).map_err(commands::CliError::Message),
    };

    if let Err(err) = res {
        style.report(format_args!("{err}"));
        process::exit(1);
    }
}

fn handle_parse_error(err: &clap::Error, style: TerminalStyle) -> ! {
    match err.kind() {
        ErrorKind::DisplayHelp => {
            style.help(&err.render().to_string());
            process::exit(0);
        }
        ErrorKind::DisplayVersion => {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(err.render().to_string().as_bytes());
            process::exit(0);
        }
        other => {
            // Never print err.to_string() or raw CLI arguments so mistyped secrets
            // on argv are never echoed to stderr.
            let msg = match other {
                ErrorKind::UnknownArgument => "unknown option or argument",
                ErrorKind::InvalidSubcommand => "unknown subcommand",
                ErrorKind::MissingRequiredArgument => "missing required argument",
                ErrorKind::MissingSubcommand
                | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
                    "missing required subcommand"
                }
                ErrorKind::ArgumentConflict => "conflicting options or arguments",
                ErrorKind::InvalidValue => "invalid option value",
                ErrorKind::NoEquals => "expected '=' for option value",
                ErrorKind::ValueValidation => "invalid argument value",
                ErrorKind::TooManyValues => "too many values for option",
                ErrorKind::TooFewValues => "too few values for option",
                ErrorKind::WrongNumberOfValues => "wrong number of values for option",
                _ => "invalid arguments",
            };
            style.report(format_args!("{msg}. Run 'vcrypt --help' for usage."));
            process::exit(2);
        }
    }
}
