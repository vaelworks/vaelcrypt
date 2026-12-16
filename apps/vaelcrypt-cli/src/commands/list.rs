//! `vcrypt list` (alias `group`) command handlers.

#![forbid(unsafe_code)]

use std::{
    io::{self, Write as _},
    path::Path,
};

use serde::Serialize;
use vaelcrypt::{
    Member, PqcAssessment,
    keybook::{ResolvedRecipientSummary, assess_resolved_pqc},
};

use crate::{
    cli::{ListArgs, ListCommands},
    commands::{CliError, CliResult, open_keybook},
};

#[derive(Serialize)]
struct ListShowJson {
    name: String,
    members: Vec<String>,
    parents: Vec<String>,
}

#[derive(Serialize)]
struct ListResolveJson {
    pqc_assessment: &'static str,
    recipients: Vec<ResolvedRecipientSummary>,
}

/// Dispatches `vcrypt list <SUBCOMMAND>`.
pub(crate) fn run(args: &ListArgs, db: Option<&Path>) -> CliResult<()> {
    let mut keybook = open_keybook(db)?;
    match &args.command {
        ListCommands::Create { name } => {
            keybook.create_group(name)?;
            Ok(())
        }
        ListCommands::Add { name, members } => {
            let parsed = members
                .iter()
                .map(|token| Member::parse(token))
                .collect::<Result<Vec<_>, _>>()?;
            keybook.add_group_members(name, &parsed)?;
            Ok(())
        }
        ListCommands::Remove { name, members } => {
            let parsed = members
                .iter()
                .map(|token| Member::parse(token))
                .collect::<Result<Vec<_>, _>>()?;
            keybook.remove_group_members(name, &parsed)?;
            Ok(())
        }
        ListCommands::Delete { name } => {
            keybook.delete_group(name)?;
            Ok(())
        }
        ListCommands::Rename { old, new } => {
            keybook.rename_group(old, new)?;
            Ok(())
        }
        ListCommands::Show {
            raw_members,
            json,
            name,
        } => show_list(&keybook, name, *raw_members, *json),
        ListCommands::List { json } => {
            let lists = keybook.list_groups()?;
            let mut stdout = io::stdout().lock();
            if *json {
                serde_json::to_writer_pretty(&mut stdout, &lists).map_err(|err| {
                    CliError::Message(format!("JSON serialization failed: {err}"))
                })?;
                writeln!(stdout)?;
                return Ok(());
            }
            for list in lists {
                writeln!(stdout, "{list}")?;
            }
            Ok(())
        }
        ListCommands::Resolve { json, names } => resolve_lists(&keybook, names, *json),
    }
}

fn show_list(
    keybook: &vaelcrypt::Keybook,
    name: &str,
    raw_members: bool,
    json: bool,
) -> CliResult<()> {
    let inspection = keybook.inspect_group(name)?;
    let mut stdout = io::stdout().lock();
    if json {
        let payload = ListShowJson {
            name: inspection.name().to_owned(),
            members: inspection
                .members()
                .iter()
                .map(Member::to_cli_token)
                .collect(),
            parents: inspection.parents().to_vec(),
        };
        serde_json::to_writer_pretty(&mut stdout, &payload)
            .map_err(|err| CliError::Message(format!("JSON serialization failed: {err}")))?;
        writeln!(stdout)?;
        return Ok(());
    }

    for member in inspection.members() {
        match member {
            Member::Contact(value) => writeln!(stdout, "{value}")?,
            Member::Group(value) => writeln!(stdout, "@{value}")?,
            Member::Key(key) if raw_members => writeln!(stdout, "{}", key.as_str())?,
            Member::Key(key) => writeln!(stdout, "{} {}", key.kind(), key.fingerprint())?,
            _ => writeln!(stdout, "{}", member.to_cli_token())?,
        }
    }
    Ok(())
}

fn resolve_lists(keybook: &vaelcrypt::Keybook, names: &[String], json: bool) -> CliResult<()> {
    let resolved = keybook.resolve_with_sources(names)?;
    let assessment = assess_resolved_pqc(&resolved);
    let assessment_str = match assessment {
        PqcAssessment::PostQuantum => "post-quantum",
        PqcAssessment::MixedClassical => "mixed-classical",
        PqcAssessment::ClassicalOnly => "classical-only",
        _ => "unknown",
    };

    let mut stdout = io::stdout().lock();
    if json {
        let payload = ListResolveJson {
            pqc_assessment: assessment_str,
            recipients: resolved
                .iter()
                .map(vaelcrypt::ResolvedRecipient::to_json_summary)
                .collect(),
        };
        serde_json::to_writer_pretty(&mut stdout, &payload)
            .map_err(|err| CliError::Message(format!("JSON serialization failed: {err}")))?;
        writeln!(stdout)?;
        return Ok(());
    }

    writeln!(
        stdout,
        "Resolved {} unique recipient(s) [{assessment_str}]:",
        resolved.len()
    )?;
    for item in &resolved {
        let pq = if item.is_post_quantum() {
            "post-quantum"
        } else {
            "classical"
        };
        let chains: Vec<String> = item
            .attribution_chains
            .iter()
            .map(|chain| chain.join(" -> "))
            .collect();
        writeln!(
            stdout,
            "  {} {} [{pq}] (via {})",
            item.recipient.kind(),
            item.recipient.fingerprint(),
            chains.join("; ")
        )?;
    }
    Ok(())
}
