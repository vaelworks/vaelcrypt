//! `vcrypt key` command handlers (`add`, `show`, `list`, `remove`, `rename`, `refresh`, `generate`, `public`, `self`).

#![forbid(unsafe_code)]

use std::{
    fs::File,
    io::{self, Write as _},
    path::Path,
};

use serde::Serialize;
use vaelcrypt::{
    Error, ErrorCode, Identity, KeyGenKind, PinUpdate, Recipient, RemoteSource, SenderSettings,
    extract_unverified_ssh_public_key, generate_key,
    keybook::{ContactSummary, fetch_keys},
    write_new_file,
};

use crate::{
    cli::{
        KeyAddArgs, KeyArgs, KeyCommands, KeyGenerateArgs, KeyKindArg, KeyListArgs, KeyPublicArgs,
        KeyRefreshArgs, KeyRemoveArgs, KeyRenameArgs, KeySelfArgs, KeySelfCommands, KeyShowArgs,
    },
    commands::{
        CliError, CliResult, open_keybook, require_confirmation_terminal, review_pins,
        write_pin_diff,
    },
    pqc_ui::{enforce_or_warn_recipient, resolve_pqc_policy},
    theme::TerminalStyle,
};

/// Dispatches `vcrypt key <SUBCOMMAND>`.
pub(crate) fn run(
    args: &KeyArgs,
    db: Option<&Path>,
    style: TerminalStyle,
    quiet: bool,
) -> CliResult<()> {
    match &args.command {
        KeyCommands::Add(cmd) => run_add(cmd, db),
        KeyCommands::Show(cmd) => run_show(cmd, db),
        KeyCommands::List(cmd) => run_list(cmd, db),
        KeyCommands::Remove(cmd) => run_remove(cmd, db),
        KeyCommands::Rename(cmd) => run_rename(cmd, db),
        KeyCommands::Refresh(cmd) => run_refresh(cmd, db),
        KeyCommands::Generate(cmd) => run_generate(cmd, style, quiet),
        KeyCommands::Public(cmd) => run_public(cmd),
        KeyCommands::SelfCmd(cmd) => run_self(cmd, style, quiet),
    }
}

fn run_add(args: &KeyAddArgs, db: Option<&Path>) -> CliResult<()> {
    if (args.name.is_some() || args.public_key.is_some()) && args.preview {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "--preview is only valid for forge account imports",
        )
        .into());
    }

    if let Some(name) = &args.name {
        if args.public_key.is_some() {
            return Err(Error::new(
                ErrorCode::InvalidInput,
                "cannot specify both --name and two positional arguments",
            )
            .into());
        }
        let recipient = Recipient::parse(&args.target)?;
        let mut keybook = open_keybook(db)?;
        if args.append {
            keybook.add_local_key(name, &recipient)?;
        } else {
            keybook.add_local_contact(name, &recipient)?;
        }
        return Ok(());
    }

    if let Some(pk) = &args.public_key {
        let recipient = Recipient::parse(pk)?;
        let mut keybook = open_keybook(db)?;
        if args.append {
            keybook.add_local_key(&args.target, &recipient)?;
        } else {
            keybook.add_local_contact(&args.target, &recipient)?;
        }
        return Ok(());
    }

    if args.append {
        return Err(Error::new(
            ErrorCode::InvalidInput,
            "--append requires a local contact name and public key",
        )
        .into());
    }

    let source: RemoteSource = args.target.parse()?;
    if args.preview {
        let fetched = fetch_keys(source)?;
        let keybook = open_keybook(db)?;
        let preview = keybook.preview_forge_import(fetched)?;
        return print_pin_preview(&preview, args.json);
    }

    require_confirmation_terminal()?;
    let fetched = fetch_keys(source)?;
    let mut keybook = open_keybook(db)?;
    let preview = keybook.preview_forge_import(fetched)?;
    review_pins(&mut keybook, preview)
}

fn run_show(args: &KeyShowArgs, db: Option<&Path>) -> CliResult<()> {
    let keybook = open_keybook(db)?;
    let contact = keybook.get_contact(&args.target)?;
    let mut stdout = io::stdout().lock();
    if args.json {
        let summary = contact.to_json_summary();
        serde_json::to_writer_pretty(&mut stdout, &summary)
            .map_err(|err| CliError::Message(format!("JSON serialization failed: {err}")))?;
        writeln!(stdout)?;
        return Ok(());
    }

    writeln!(
        stdout,
        "{} (pinned Unix time: {})",
        contact.name, contact.pinned_at_unix
    )?;
    for key in &contact.keys {
        let pq = if key.is_post_quantum() {
            "post-quantum"
        } else {
            "classical"
        };
        writeln!(
            stdout,
            "  {} {} [{}] {}",
            key.kind(),
            key.fingerprint(),
            pq,
            key.as_str()
        )?;
    }
    Ok(())
}

fn run_list(args: &KeyListArgs, db: Option<&Path>) -> CliResult<()> {
    let keybook = open_keybook(db)?;
    let contacts = keybook.list_contacts(args.search.as_deref())?;
    let mut stdout = io::stdout().lock();

    if args.json {
        let summaries: Vec<ContactSummary> = contacts
            .iter()
            .map(vaelcrypt::Contact::to_json_summary)
            .collect();
        serde_json::to_writer_pretty(&mut stdout, &summaries)
            .map_err(|err| CliError::Message(format!("JSON serialization failed: {err}")))?;
        writeln!(stdout)?;
        return Ok(());
    }

    for contact in contacts {
        if !args.raw {
            writeln!(
                stdout,
                "{} (pinned Unix time: {})",
                contact.name, contact.pinned_at_unix
            )?;
        }
        for key in &contact.keys {
            if args.raw {
                writeln!(stdout, "{}", key.as_str())?;
            } else {
                let pq = if key.is_post_quantum() {
                    "post-quantum"
                } else {
                    "classical"
                };
                writeln!(stdout, "  {} {} [{pq}]", key.kind(), key.fingerprint())?;
            }
        }
    }
    Ok(())
}

fn run_remove(args: &KeyRemoveArgs, db: Option<&Path>) -> CliResult<()> {
    let mut keybook = open_keybook(db)?;
    if let Some(fp) = &args.key {
        if !args.yes {
            require_confirmation_terminal()?;
            let contact = keybook.get_contact(&args.target)?;
            if !contact
                .keys
                .iter()
                .any(|key| key.fingerprint().as_str() == fp)
            {
                return Err(Error::new(ErrorCode::NotFound, "key fingerprint not found").into());
            }
            let mut stderr = io::stderr().lock();
            writeln!(stderr, "Contact: {}", contact.name)?;
            writeln!(stderr, "Remove key fingerprint: {fp}")?;
            write!(stderr, "Type 'yes' to remove this key: ")?;
            stderr.flush()?;
            let mut answer = String::new();
            io::stdin().read_line(&mut answer)?;
            if answer.trim() != "yes" {
                writeln!(stderr, "No keys removed.")?;
                return Ok(());
            }
        }
        keybook.remove_local_key(&args.target, fp)?;
        return Ok(());
    }

    let review = keybook.review_remove_contact(&args.target)?;
    if !args.yes {
        require_confirmation_terminal()?;
        let mut stderr = io::stderr().lock();
        writeln!(stderr, "Contact: {}", review.name())?;
        for key in review.keys() {
            writeln!(stderr, "- {} {}", key.kind(), key.fingerprint())?;
        }
        if !review.groups().is_empty() {
            writeln!(stderr, "Removed from lists: {}", review.groups().join(", "))?;
        }
        write!(stderr, "Type 'yes' to remove this contact: ")?;
        stderr.flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        if answer.trim() != "yes" {
            writeln!(stderr, "Contact not removed.")?;
            return Ok(());
        }
    }
    keybook.remove_reviewed_contact(review)?;
    Ok(())
}

fn run_rename(args: &KeyRenameArgs, db: Option<&Path>) -> CliResult<()> {
    let mut keybook = open_keybook(db)?;
    keybook.rename_contact(&args.old, &args.new)?;
    Ok(())
}

fn run_refresh(args: &KeyRefreshArgs, db: Option<&Path>) -> CliResult<()> {
    let source: RemoteSource = args.account.parse()?;
    if args.preview {
        let fetched = fetch_keys(source)?;
        let keybook = open_keybook(db)?;
        let preview = keybook.preview_forge_refresh(fetched)?;
        return print_pin_preview(&preview, args.json);
    }

    require_confirmation_terminal()?;
    let fetched = fetch_keys(source)?;
    let mut keybook = open_keybook(db)?;
    let preview = keybook.preview_forge_refresh(fetched)?;
    review_pins(&mut keybook, preview)
}

#[derive(Serialize)]
struct PinKeyJson {
    kind: String,
    fingerprint: String,
    public_key: String,
    post_quantum: bool,
}

#[derive(Serialize)]
struct PinSkippedJson<'a> {
    kind: &'a str,
    count: usize,
}

#[derive(Serialize)]
struct PinPreviewJson<'a> {
    account: String,
    changed: bool,
    fetched: Vec<PinKeyJson>,
    added: Vec<PinKeyJson>,
    removed: Vec<PinKeyJson>,
    skipped: Vec<PinSkippedJson<'a>>,
}

fn to_pin_key_json(key: &Recipient) -> PinKeyJson {
    PinKeyJson {
        kind: key.kind().to_string(),
        fingerprint: key.fingerprint().to_string(),
        public_key: key.as_str().to_owned(),
        post_quantum: key.is_post_quantum(),
    }
}

fn build_pin_preview_json(update: &PinUpdate) -> PinPreviewJson<'_> {
    PinPreviewJson {
        account: update.fetched().source().to_string(),
        changed: update.changed(),
        fetched: update
            .fetched()
            .keys()
            .iter()
            .map(to_pin_key_json)
            .collect(),
        added: update.added().iter().map(to_pin_key_json).collect(),
        removed: update.removed().iter().map(to_pin_key_json).collect(),
        skipped: update
            .fetched()
            .skipped()
            .iter()
            .map(|(kind, count)| PinSkippedJson {
                kind: kind.as_str(),
                count: *count,
            })
            .collect(),
    }
}

fn print_pin_preview(update: &PinUpdate, json: bool) -> CliResult<()> {
    let mut stdout = io::stdout().lock();
    if !json {
        write_pin_diff(&mut stdout, update)?;
        return Ok(());
    }

    let payload = build_pin_preview_json(update);
    serde_json::to_writer_pretty(&mut stdout, &payload)
        .map_err(|err| CliError::Message(format!("JSON serialization failed: {err}")))?;
    writeln!(stdout)?;
    Ok(())
}

fn run_generate(args: &KeyGenerateArgs, style: TerminalStyle, quiet: bool) -> CliResult<()> {
    let policy = resolve_pqc_policy(args.pqc_only, args.no_pq_warn, quiet)?;
    let base_kind = args.kind.unwrap_or_default();
    let kind = match (base_kind, args.classic) {
        (KeyKindArg::Age, false) => KeyGenKind::AgePq,
        (KeyKindArg::Age, true) => KeyGenKind::AgeClassic,
        (KeyKindArg::SshEd25519, false) => KeyGenKind::SshEd25519,
        (KeyKindArg::SshEd25519, true) => {
            return Err(Error::new(
                ErrorCode::InvalidInput,
                "--classic is only valid with 'age' key generation",
            )
            .into());
        }
    };

    let generated = generate_key(kind)?;
    enforce_or_warn_recipient(style, policy, &generated.public)?;

    write_new_file(&args.output, |out_file| {
        let bytes = generated.private_pem_or_bech32.expose();
        out_file.write_all(bytes)?;
        if !bytes.ends_with(b"\n") {
            out_file.write_all(b"\n")?;
        }
        Ok(())
    })?;

    writeln!(io::stdout().lock(), "{}", generated.public.as_str())?;
    Ok(())
}

fn run_public(args: &KeyPublicArgs) -> CliResult<()> {
    let file = File::open(&args.identity_file)?;
    let mut stdout = io::stdout().lock();
    match Identity::read(file, None) {
        Ok(identities) => {
            for id in identities {
                writeln!(stdout, "{}", id.public_recipient()?.as_str())?;
            }
            Ok(())
        }
        Err(err) if err.code() == vaelcrypt::crypto::ErrorCode::PassphraseMissing => {
            let pem_file = File::open(&args.identity_file)?;
            if let Some(public_key) = extract_unverified_ssh_public_key(pem_file)? {
                writeln!(stdout, "{public_key}")?;
                Ok(())
            } else {
                Err(err.into())
            }
        }
        Err(err) => Err(err.into()),
    }
}

fn run_self(args: &KeySelfArgs, style: TerminalStyle, quiet: bool) -> CliResult<()> {
    let settings = SenderSettings::for_user()?;
    match &args.command {
        KeySelfCommands::Set {
            public_key,
            pqc_only,
            no_pq_warn,
        } => {
            let policy = resolve_pqc_policy(*pqc_only, *no_pq_warn, quiet)?;
            let recipient = Recipient::parse(public_key)?;
            enforce_or_warn_recipient(style, policy, &recipient)?;
            settings.set(&recipient)?;
            Ok(())
        }
        KeySelfCommands::Show => {
            let mut stdout = io::stdout().lock();
            match settings.load()? {
                Some(key) => writeln!(stdout, "{}", key.as_str())?,
                None => writeln!(stdout, "No own public key configured.")?,
            }
            Ok(())
        }
        KeySelfCommands::Clear => {
            settings.clear()?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaelcrypt::keybook::{FetchedKeys, Keybook};

    #[test]
    fn pin_preview_json_and_diff_do_not_mutate_keybook() {
        let dir = tempfile::tempdir().unwrap();
        let dir_path = dir.path().canonicalize().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let db = dir_path.join("kb.sqlite3");
        let book = Keybook::open(&db).unwrap();

        let key = generate_key(KeyGenKind::AgePq).unwrap();
        let body = format!("{}\n", key.public.as_str());
        let fetched = FetchedKeys::parse("github:alice".parse().unwrap(), body.as_bytes()).unwrap();
        let preview = book.preview_forge_import(fetched).unwrap();

        let json_val = serde_json::to_value(build_pin_preview_json(&preview)).unwrap();
        assert_eq!(json_val["account"], "github:alice");
        assert_eq!(json_val["changed"], true);
        assert_eq!(json_val["added"].as_array().unwrap().len(), 1);
        assert_eq!(json_val["added"][0]["public_key"], key.public.as_str());
        assert_eq!(json_val["removed"].as_array().unwrap().len(), 0);

        let mut text = Vec::new();
        write_pin_diff(&mut text, &preview).unwrap();
        let diff = String::from_utf8(text).unwrap();
        assert!(diff.contains("Account: github:alice"));
        assert!(diff.contains("+ "));

        assert_eq!(book.list_contacts(None).unwrap().len(), 0);
    }
}
