//! Hybrid dynamic tab completion: static command structure from `Cli::command()`
//! combined with read-only `vcrypt __complete` candidate lookup (`--db` aware).

#![forbid(unsafe_code)]

use std::{
    fmt::Write as _,
    io::{self, Write as _},
    path::Path,
};

use clap::{Arg, Command};
use vaelcrypt::{CompletionTarget, completion_candidates_readonly};

use crate::cli::{CompleteTargetArg, CompletionArgs, InternalCompleteArgs, ShellArg, build_cli};

/// Prints the ready-to-source completion script for `args.shell` to stdout.
pub(crate) fn run_generate(args: &CompletionArgs) -> io::Result<()> {
    let mut cmd = build_cli();
    cmd.build();
    let script = generate_script(&cmd, args.shell);
    let mut stdout = io::stdout().lock();
    stdout.write_all(script.as_bytes())
}

/// Executes hidden `vcrypt __complete` and writes one candidate per line to stdout.
/// Always exits cleanly even when no database exists or candidates are empty.
pub(crate) fn run_internal(db: Option<&Path>, args: &InternalCompleteArgs) -> io::Result<()> {
    let prefix = args.prefix.first().map_or("", String::as_str);
    let candidates: Vec<String> = match args.target {
        CompleteTargetArg::Contacts => {
            completion_candidates_readonly(db, CompletionTarget::Contacts, prefix, None)
        }
        CompleteTargetArg::ForgeAccounts => {
            completion_candidates_readonly(db, CompletionTarget::ForgeAccounts, prefix, None)
        }
        CompleteTargetArg::Lists => {
            completion_candidates_readonly(db, CompletionTarget::Lists, prefix, None)
        }
        CompleteTargetArg::ListMembers => completion_candidates_readonly(
            db,
            CompletionTarget::ListMembers,
            prefix,
            args.list.as_deref(),
        ),
        CompleteTargetArg::KeyKinds => ["age", "ssh-ed25519"]
            .into_iter()
            .filter(|item| item.starts_with(prefix))
            .map(str::to_owned)
            .collect(),
        CompleteTargetArg::Shells => ["bash", "zsh", "fish", "powershell", "nushell"]
            .into_iter()
            .filter(|item| item.starts_with(prefix))
            .map(str::to_owned)
            .collect(),
    };

    let mut stdout = io::stdout().lock();
    for candidate in candidates {
        writeln!(stdout, "{candidate}")?;
    }
    Ok(())
}

struct ArgMeta {
    id: String,
    short: Option<char>,
    long: Option<String>,
    aliases: Vec<String>,
    takes_value: bool,
    is_global: bool,
}

impl ArgMeta {
    fn from_arg(arg: &Arg) -> Self {
        let aliases = arg
            .get_visible_aliases()
            .map_or_default(|items| items.into_iter().map(str::to_owned).collect());
        Self {
            id: arg.get_id().as_str().to_owned(),
            short: arg.get_short(),
            long: arg.get_long().map(str::to_owned),
            aliases,
            takes_value: arg.get_action().takes_values(),
            is_global: arg.is_global_set(),
        }
    }

    fn flag_tokens(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(short) = self.short {
            out.push(format!("-{short}"));
        }
        if let Some(long) = &self.long {
            out.push(format!("--{long}"));
        }
        for alias in &self.aliases {
            out.push(format!("--{alias}"));
        }
        out
    }

    fn is_flag(&self) -> bool {
        self.short.is_some() || self.long.is_some()
    }
}

struct CmdMeta {
    name: String,
    aliases: Vec<String>,
    args: Vec<ArgMeta>,
    flags: Vec<String>,
    subs: Vec<CmdMeta>,
}

fn collect_meta(cmd: &Command) -> CmdMeta {
    let mut args = Vec::new();
    let mut flags = Vec::new();
    for arg in cmd.get_arguments() {
        if arg.is_hide_set() {
            continue;
        }
        let arg_meta = ArgMeta::from_arg(arg);
        flags.extend(arg_meta.flag_tokens());
        args.push(arg_meta);
    }
    let subs = cmd
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set())
        .map(collect_meta)
        .collect();
    let aliases = cmd.get_visible_aliases().map(str::to_owned).collect();
    CmdMeta {
        name: cmd.get_name().to_owned(),
        aliases,
        args,
        flags,
        subs,
    }
}

fn top_commands_words(meta: &CmdMeta) -> String {
    let mut words = Vec::new();
    for sub in &meta.subs {
        words.push(sub.name.clone());
        words.extend(sub.aliases.iter().cloned());
    }
    words.join(" ")
}

fn subcommand_words(meta: &CmdMeta, path: &[&str]) -> String {
    let Some(sub) = find_sub(meta, path) else {
        return String::new();
    };
    let mut words = Vec::new();
    for nested in &sub.subs {
        words.push(nested.name.clone());
        words.extend(nested.aliases.iter().cloned());
    }
    words.join(" ")
}

fn find_sub<'a>(meta: &'a CmdMeta, path: &[&str]) -> Option<&'a CmdMeta> {
    let mut current = meta;
    for segment in path {
        current = current.subs.iter().find(|s| s.name == *segment)?;
    }
    Some(current)
}

fn subcommand_flags(meta: &CmdMeta, path: &[&str]) -> String {
    let Some(current) = find_sub(meta, path) else {
        return String::new();
    };
    let mut all = current.flags.clone();
    all.extend(meta.flags.iter().cloned());
    all.sort();
    all.dedup();
    all.join(" ")
}

fn collect_value_flags(meta: &CmdMeta) -> Vec<String> {
    fn walk(cmd: &CmdMeta, out: &mut Vec<String>) {
        for arg in &cmd.args {
            if arg.is_flag() && arg.takes_value {
                out.extend(arg.flag_tokens());
            }
        }
        for sub in &cmd.subs {
            walk(sub, out);
        }
    }
    let mut out = Vec::new();
    walk(meta, &mut out);
    out.sort();
    out.dedup();
    out
}

fn possible_values_for(cmd: &Command, arg_id: &str) -> Vec<String> {
    cmd.get_arguments()
        .find(|arg| arg.get_id() == arg_id)
        .map_or_else(Vec::new, |arg| {
            arg.get_possible_values()
                .into_iter()
                .filter(|v| !v.is_hide_set())
                .map(|v| v.get_name().to_owned())
                .collect()
        })
}

fn generate_script(cmd: &Command, shell: ShellArg) -> String {
    let meta = collect_meta(cmd);
    let formats = cmd.find_subcommand("encrypt").map_or_else(
        || "vcrypt age".to_owned(),
        |sub| possible_values_for(sub, "format").join(" "),
    );
    let ciphers = cmd.find_subcommand("encrypt").map_or_else(
        || "auto aes-256-gcm chacha20-poly1305".to_owned(),
        |sub| possible_values_for(sub, "cipher").join(" "),
    );
    let shells = cmd.find_subcommand("completion").map_or_else(
        || "bash zsh fish powershell nushell".to_owned(),
        |sub| possible_values_for(sub, "shell").join(" "),
    );
    let key_kinds = cmd
        .find_subcommand("key")
        .and_then(|sub| sub.find_subcommand("generate"))
        .map_or_else(
            || "age ssh-ed25519".to_owned(),
            |sub| possible_values_for(sub, "kind").join(" "),
        );

    match shell {
        ShellArg::Bash => generate_bash(&meta, &formats, &ciphers, &shells, &key_kinds),
        ShellArg::Zsh => generate_zsh(&meta, &formats, &ciphers, &shells, &key_kinds),
        ShellArg::Fish => generate_fish(&meta, &formats, &ciphers, &shells, &key_kinds),
        ShellArg::PowerShell => generate_powershell(&meta, &formats, &ciphers, &shells, &key_kinds),
        ShellArg::Nushell => generate_nushell(&meta, &formats, &ciphers, &shells, &key_kinds),
    }
}

#[allow(clippy::too_many_lines)]
fn generate_bash(
    meta: &CmdMeta,
    formats: &str,
    ciphers: &str,
    shells: &str,
    key_kinds: &str,
) -> String {
    let top_cmds = top_commands_words(meta);
    let root_flags = meta.flags.join(" ");
    let val_flags_pipe = collect_value_flags(meta).join("|");

    let zip_subs = subcommand_words(meta, &["zip"]);
    let key_subs = subcommand_words(meta, &["key"]);
    let key_self_subs = subcommand_words(meta, &["key", "self"]);
    let list_subs = subcommand_words(meta, &["list"]);
    let theme_subs = subcommand_words(meta, &["theme"]);
    let theme_set_subs = subcommand_words(meta, &["theme", "set"]);

    let encrypt_flags = subcommand_flags(meta, &["encrypt"]);
    let decrypt_flags = subcommand_flags(meta, &["decrypt"]);
    let inspect_flags = subcommand_flags(meta, &["inspect"]);
    let export_flags = subcommand_flags(meta, &["export-age"]);
    let archive_flags = subcommand_flags(meta, &["archive"]);
    let extract_flags = subcommand_flags(meta, &["extract"]);
    let zip_flags = subcommand_flags(meta, &["zip"]);
    let zip_create_flags = subcommand_flags(meta, &["zip", "create"]);
    let key_flags = subcommand_flags(meta, &["key"]);
    let key_add_flags = subcommand_flags(meta, &["key", "add"]);
    let key_show_flags = subcommand_flags(meta, &["key", "show"]);
    let key_list_flags = subcommand_flags(meta, &["key", "list"]);
    let key_remove_flags = subcommand_flags(meta, &["key", "remove"]);
    let key_rename_flags = subcommand_flags(meta, &["key", "rename"]);
    let key_refresh_flags = subcommand_flags(meta, &["key", "refresh"]);
    let key_gen_flags = subcommand_flags(meta, &["key", "generate"]);
    let key_pub_flags = subcommand_flags(meta, &["key", "public"]);
    let key_self_flags = subcommand_flags(meta, &["key", "self"]);
    let key_self_set_flags = subcommand_flags(meta, &["key", "self", "set"]);
    let key_self_show_flags = subcommand_flags(meta, &["key", "self", "show"]);
    let key_self_clear_flags = subcommand_flags(meta, &["key", "self", "clear"]);
    let list_flags = subcommand_flags(meta, &["list"]);
    let list_create_flags = subcommand_flags(meta, &["list", "create"]);
    let list_add_flags = subcommand_flags(meta, &["list", "add"]);
    let list_remove_flags = subcommand_flags(meta, &["list", "remove"]);
    let list_delete_flags = subcommand_flags(meta, &["list", "delete"]);
    let list_rename_flags = subcommand_flags(meta, &["list", "rename"]);
    let list_show_flags = subcommand_flags(meta, &["list", "show"]);
    let list_list_flags = subcommand_flags(meta, &["list", "list"]);
    let list_resolve_flags = subcommand_flags(meta, &["list", "resolve"]);
    let completion_flags = subcommand_flags(meta, &["completion"]);
    let theme_flags = subcommand_flags(meta, &["theme"]);
    let theme_show_flags = subcommand_flags(meta, &["theme", "show"]);
    let theme_set_flags = subcommand_flags(meta, &["theme", "set"]);
    let theme_set_plain_flags = subcommand_flags(meta, &["theme", "set", "plain"]);
    let theme_set_light_flags = subcommand_flags(meta, &["theme", "set", "light"]);
    let theme_set_dark_flags = subcommand_flags(meta, &["theme", "set", "dark"]);
    let theme_set_custom_flags = subcommand_flags(meta, &["theme", "set", "custom"]);

    format!(
        r#"# bash completion for vcrypt

_vcrypt_dyn() {{
    local target="$1"
    local prefix="$2"
    shift 2
    local line
    COMPREPLY=()
    while IFS= read -r line; do
        COMPREPLY+=("$line")
    done < <(vcrypt __complete "$target" "$@" -- "$prefix" 2>/dev/null)
}}

_vcrypt() {{
    local cur prev
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev=""
    if (( COMP_CWORD > 0 )); then
        prev="${{COMP_WORDS[COMP_CWORD - 1]}}"
    fi

    local -a db_args=()
    local -a pos=()
    local i=1
    local expect_val=0
    while (( i < COMP_CWORD )); do
        local w="${{COMP_WORDS[i]}}"
        if (( expect_val )); then
            expect_val=0
            ((i++))
            continue
        fi
        case "$w" in
            --db)
                if (( i + 1 < COMP_CWORD )); then
                    db_args=(--db "${{COMP_WORDS[i + 1]}}")
                    i=$((i + 2))
                    continue
                fi
                ;;
            --db=*)
                db_args=(--db "${{w#--db=}}")
                ;;
            {val_flags_pipe})
                expect_val=1
                ;;
            -*)
                ;;
            *)
                pos+=("$w")
                ;;
        esac
        ((i++))
    done

    case "$prev" in
        --db|-i|--identity|-o|--output|--recovery-key-file)
            mapfile -t COMPREPLY < <(compgen -f -- "$cur")
            return 0
            ;;
        -f|--format)
            mapfile -t COMPREPLY < <(compgen -W "{formats}" -- "$cur")
            return 0
            ;;
        --cipher)
            mapfile -t COMPREPLY < <(compgen -W "{ciphers}" -- "$cur")
            return 0
            ;;
        -r|--to)
            _vcrypt_dyn contacts "$cur" "${{db_args[@]}}"
            return 0
            ;;
        -g|--list|--group)
            _vcrypt_dyn lists "$cur" "${{db_args[@]}}"
            return 0
            ;;
        --chunk-size|--mime|--name|--search|--key|--text|--background)
            COMPREPLY=()
            return 0
            ;;
    esac

    local cmd=""
    local sub=""
    local sub2=""
    if (( ${{#pos[@]}} >= 1 )); then
        cmd="${{pos[0]}}"
        if [[ "$cmd" == "group" ]]; then
            cmd="list"
        fi
    fi
    if (( ${{#pos[@]}} >= 2 )); then
        sub="${{pos[1]}}"
        case "$cmd:$sub" in
            key:ls|list:ls) sub="list" ;;
            key:rm|list:rm) sub="remove" ;;
        esac
    fi
    if (( ${{#pos[@]}} >= 3 )); then
        sub2="${{pos[2]}}"
    fi

    if [[ -z "$cmd" ]]; then
        if [[ "$cur" == -* ]]; then
            mapfile -t COMPREPLY < <(compgen -W "{root_flags}" -- "$cur")
        else
            mapfile -t COMPREPLY < <(compgen -W "{top_cmds}" -- "$cur")
        fi
        return 0
    fi

    case "$cmd" in
        encrypt)
            if [[ "$cur" == -* ]]; then
                mapfile -t COMPREPLY < <(compgen -W "{encrypt_flags}" -- "$cur")
            else
                mapfile -t COMPREPLY < <(compgen -f -- "$cur")
            fi
            ;;
        decrypt)
            if [[ "$cur" == -* ]]; then
                mapfile -t COMPREPLY < <(compgen -W "{decrypt_flags}" -- "$cur")
            else
                mapfile -t COMPREPLY < <(compgen -f -- "$cur")
            fi
            ;;
        inspect)
            if [[ "$cur" == -* ]]; then
                mapfile -t COMPREPLY < <(compgen -W "{inspect_flags}" -- "$cur")
            else
                mapfile -t COMPREPLY < <(compgen -f -- "$cur")
            fi
            ;;
        export-age)
            if [[ "$cur" == -* ]]; then
                mapfile -t COMPREPLY < <(compgen -W "{export_flags}" -- "$cur")
            else
                mapfile -t COMPREPLY < <(compgen -f -- "$cur")
            fi
            ;;
        archive)
            if [[ "$cur" == -* ]]; then
                mapfile -t COMPREPLY < <(compgen -W "{archive_flags}" -- "$cur")
            else
                mapfile -t COMPREPLY < <(compgen -f -- "$cur")
            fi
            ;;
        extract)
            if [[ "$cur" == -* ]]; then
                mapfile -t COMPREPLY < <(compgen -W "{extract_flags}" -- "$cur")
            else
                mapfile -t COMPREPLY < <(compgen -f -- "$cur")
            fi
            ;;
        zip)
            if [[ -z "$sub" ]]; then
                if [[ "$cur" == -* ]]; then
                    mapfile -t COMPREPLY < <(compgen -W "{zip_flags}" -- "$cur")
                else
                    mapfile -t COMPREPLY < <(compgen -W "{zip_subs}" -- "$cur")
                fi
            elif [[ "$cur" == -* ]]; then
                mapfile -t COMPREPLY < <(compgen -W "{zip_create_flags}" -- "$cur")
            else
                mapfile -t COMPREPLY < <(compgen -f -- "$cur")
            fi
            ;;
        key)
            if [[ -z "$sub" ]]; then
                if [[ "$cur" == -* ]]; then
                    mapfile -t COMPREPLY < <(compgen -W "{key_flags}" -- "$cur")
                else
                    mapfile -t COMPREPLY < <(compgen -W "{key_subs}" -- "$cur")
                fi
                return 0
            fi
            if [[ "$cur" == -* ]]; then
                case "$sub" in
                    add) mapfile -t COMPREPLY < <(compgen -W "{key_add_flags}" -- "$cur") ;;
                    show) mapfile -t COMPREPLY < <(compgen -W "{key_show_flags}" -- "$cur") ;;
                    list) mapfile -t COMPREPLY < <(compgen -W "{key_list_flags}" -- "$cur") ;;
                    remove) mapfile -t COMPREPLY < <(compgen -W "{key_remove_flags}" -- "$cur") ;;
                    rename) mapfile -t COMPREPLY < <(compgen -W "{key_rename_flags}" -- "$cur") ;;
                    refresh) mapfile -t COMPREPLY < <(compgen -W "{key_refresh_flags}" -- "$cur") ;;
                    generate) mapfile -t COMPREPLY < <(compgen -W "{key_gen_flags}" -- "$cur") ;;
                    public) mapfile -t COMPREPLY < <(compgen -W "{key_pub_flags}" -- "$cur") ;;
                    self)
                        case "$sub2" in
                            set) mapfile -t COMPREPLY < <(compgen -W "{key_self_set_flags}" -- "$cur") ;;
                            show) mapfile -t COMPREPLY < <(compgen -W "{key_self_show_flags}" -- "$cur") ;;
                            clear) mapfile -t COMPREPLY < <(compgen -W "{key_self_clear_flags}" -- "$cur") ;;
                            *) mapfile -t COMPREPLY < <(compgen -W "{key_self_flags}" -- "$cur") ;;
                        esac
                        ;;
                esac
                return 0
            fi
            case "$sub" in
                show|remove|rename)
                    _vcrypt_dyn contacts "$cur" "${{db_args[@]}}"
                    ;;
                refresh)
                    _vcrypt_dyn forge-accounts "$cur" "${{db_args[@]}}"
                    ;;
                generate)
                    if (( ${{#pos[@]}} == 2 )); then
                        mapfile -t COMPREPLY < <(compgen -W "{key_kinds}" -- "$cur")
                    fi
                    ;;
                public)
                    mapfile -t COMPREPLY < <(compgen -f -- "$cur")
                    ;;
                self)
                    if (( ${{#pos[@]}} == 2 )); then
                        mapfile -t COMPREPLY < <(compgen -W "{key_self_subs}" -- "$cur")
                    fi
                    ;;
            esac
            ;;
        list)
            if [[ -z "$sub" ]]; then
                if [[ "$cur" == -* ]]; then
                    mapfile -t COMPREPLY < <(compgen -W "{list_flags}" -- "$cur")
                else
                    mapfile -t COMPREPLY < <(compgen -W "{list_subs}" -- "$cur")
                fi
                return 0
            fi
            if [[ "$cur" == -* ]]; then
                case "$sub" in
                    create) mapfile -t COMPREPLY < <(compgen -W "{list_create_flags}" -- "$cur") ;;
                    add) mapfile -t COMPREPLY < <(compgen -W "{list_add_flags}" -- "$cur") ;;
                    remove) mapfile -t COMPREPLY < <(compgen -W "{list_remove_flags}" -- "$cur") ;;
                    delete) mapfile -t COMPREPLY < <(compgen -W "{list_delete_flags}" -- "$cur") ;;
                    rename) mapfile -t COMPREPLY < <(compgen -W "{list_rename_flags}" -- "$cur") ;;
                    show) mapfile -t COMPREPLY < <(compgen -W "{list_show_flags}" -- "$cur") ;;
                    list) mapfile -t COMPREPLY < <(compgen -W "{list_list_flags}" -- "$cur") ;;
                    resolve) mapfile -t COMPREPLY < <(compgen -W "{list_resolve_flags}" -- "$cur") ;;
                esac
                return 0
            fi
            case "$sub" in
                show|delete|rename|resolve)
                    _vcrypt_dyn lists "$cur" "${{db_args[@]}}"
                    ;;
                add)
                    if (( ${{#pos[@]}} == 2 )); then
                        _vcrypt_dyn lists "$cur" "${{db_args[@]}}"
                    else
                        _vcrypt_dyn contacts "$cur" "${{db_args[@]}}"
                    fi
                    ;;
                remove)
                    if (( ${{#pos[@]}} == 2 )); then
                        _vcrypt_dyn lists "$cur" "${{db_args[@]}}"
                    else
                        local list_name="${{pos[2]}}"
                        _vcrypt_dyn list-members "$cur" "${{db_args[@]}}" --list "$list_name"
                    fi
                    ;;
            esac
            ;;
        completion)
            if [[ "$cur" == -* ]]; then
                mapfile -t COMPREPLY < <(compgen -W "{completion_flags}" -- "$cur")
            else
                mapfile -t COMPREPLY < <(compgen -W "{shells}" -- "$cur")
            fi
            ;;
        theme)
            if [[ -z "$sub" ]]; then
                if [[ "$cur" == -* ]]; then
                    mapfile -t COMPREPLY < <(compgen -W "{theme_flags}" -- "$cur")
                else
                    mapfile -t COMPREPLY < <(compgen -W "{theme_subs}" -- "$cur")
                fi
                return 0
            fi
            if [[ "$cur" == -* ]]; then
                case "$sub" in
                    show) mapfile -t COMPREPLY < <(compgen -W "{theme_show_flags}" -- "$cur") ;;
                    set)
                        case "$sub2" in
                            plain) mapfile -t COMPREPLY < <(compgen -W "{theme_set_plain_flags}" -- "$cur") ;;
                            light) mapfile -t COMPREPLY < <(compgen -W "{theme_set_light_flags}" -- "$cur") ;;
                            dark) mapfile -t COMPREPLY < <(compgen -W "{theme_set_dark_flags}" -- "$cur") ;;
                            custom) mapfile -t COMPREPLY < <(compgen -W "{theme_set_custom_flags}" -- "$cur") ;;
                            *) mapfile -t COMPREPLY < <(compgen -W "{theme_set_flags}" -- "$cur") ;;
                        esac
                        ;;
                esac
                return 0
            fi
            if [[ "$sub" == "set" && ${{#pos[@]}} -eq 2 ]]; then
                mapfile -t COMPREPLY < <(compgen -W "{theme_set_subs}" -- "$cur")
            fi
            ;;
    esac
    return 0
}}

complete -F _vcrypt vcrypt
"#
    )
}

#[allow(clippy::too_many_lines)]
fn generate_zsh(
    meta: &CmdMeta,
    formats: &str,
    ciphers: &str,
    shells: &str,
    key_kinds: &str,
) -> String {
    let top_cmds = top_commands_words(meta);
    let val_flags_pipe = collect_value_flags(meta).join("|");

    let zip_subs = subcommand_words(meta, &["zip"]);
    let key_subs = subcommand_words(meta, &["key"]);
    let key_self_subs = subcommand_words(meta, &["key", "self"]);
    let list_subs = subcommand_words(meta, &["list"]);
    let theme_subs = subcommand_words(meta, &["theme"]);
    let theme_set_subs = subcommand_words(meta, &["theme", "set"]);

    let root_flags = meta.flags.join(" ");
    let encrypt_flags = subcommand_flags(meta, &["encrypt"]);
    let decrypt_flags = subcommand_flags(meta, &["decrypt"]);
    let inspect_flags = subcommand_flags(meta, &["inspect"]);
    let export_flags = subcommand_flags(meta, &["export-age"]);
    let archive_flags = subcommand_flags(meta, &["archive"]);
    let extract_flags = subcommand_flags(meta, &["extract"]);
    let zip_flags = subcommand_flags(meta, &["zip"]);
    let zip_create_flags = subcommand_flags(meta, &["zip", "create"]);
    let key_flags = subcommand_flags(meta, &["key"]);
    let key_add_flags = subcommand_flags(meta, &["key", "add"]);
    let key_show_flags = subcommand_flags(meta, &["key", "show"]);
    let key_list_flags = subcommand_flags(meta, &["key", "list"]);
    let key_remove_flags = subcommand_flags(meta, &["key", "remove"]);
    let key_rename_flags = subcommand_flags(meta, &["key", "rename"]);
    let key_refresh_flags = subcommand_flags(meta, &["key", "refresh"]);
    let key_gen_flags = subcommand_flags(meta, &["key", "generate"]);
    let key_pub_flags = subcommand_flags(meta, &["key", "public"]);
    let key_self_flags = subcommand_flags(meta, &["key", "self"]);
    let key_self_set_flags = subcommand_flags(meta, &["key", "self", "set"]);
    let key_self_show_flags = subcommand_flags(meta, &["key", "self", "show"]);
    let key_self_clear_flags = subcommand_flags(meta, &["key", "self", "clear"]);
    let list_flags = subcommand_flags(meta, &["list"]);
    let list_create_flags = subcommand_flags(meta, &["list", "create"]);
    let list_add_flags = subcommand_flags(meta, &["list", "add"]);
    let list_remove_flags = subcommand_flags(meta, &["list", "remove"]);
    let list_delete_flags = subcommand_flags(meta, &["list", "delete"]);
    let list_rename_flags = subcommand_flags(meta, &["list", "rename"]);
    let list_show_flags = subcommand_flags(meta, &["list", "show"]);
    let list_list_flags = subcommand_flags(meta, &["list", "list"]);
    let list_resolve_flags = subcommand_flags(meta, &["list", "resolve"]);
    let completion_flags = subcommand_flags(meta, &["completion"]);
    let theme_flags = subcommand_flags(meta, &["theme"]);
    let theme_show_flags = subcommand_flags(meta, &["theme", "show"]);
    let theme_set_flags = subcommand_flags(meta, &["theme", "set"]);
    let theme_set_plain_flags = subcommand_flags(meta, &["theme", "set", "plain"]);
    let theme_set_light_flags = subcommand_flags(meta, &["theme", "set", "light"]);
    let theme_set_dark_flags = subcommand_flags(meta, &["theme", "set", "dark"]);
    let theme_set_custom_flags = subcommand_flags(meta, &["theme", "set", "custom"]);

    format!(
        r#"#compdef vcrypt

_vcrypt_dyn() {{
    local target="$1"
    local prefix="$2"
    shift 2
    local -a items
    items=(${{(f)"$(vcrypt __complete "$target" "$@" -- "$prefix" 2>/dev/null)"}})
    (( ${{#items[@]}} )) && compadd -a items
}}

_vcrypt() {{
    local cur="${{words[CURRENT]}}"
    local prev=""
    (( CURRENT > 2 )) && prev="${{words[CURRENT - 1]}}"

    local -a db_args pos
    local i=2
    local expect_val=0
    while (( i < CURRENT )); do
        local w="${{words[i]}}"
        if (( expect_val )); then
            expect_val=0
            ((i++))
            continue
        fi
        case "$w" in
            --db)
                if (( i + 1 < CURRENT )); then
                    db_args=(--db "${{words[i + 1]}}")
                    i=$((i + 2))
                    continue
                fi
                ;;
            --db=*)
                db_args=(--db "${{w#--db=}}")
                ;;
            {val_flags_pipe})
                expect_val=1
                ;;
            -*)
                ;;
            *)
                pos+=("$w")
                ;;
        esac
        ((i++))
    done

    case "$prev" in
        --db|-i|--identity|-o|--output|--recovery-key-file)
            _files
            return 0
            ;;
        -f|--format)
            compadd -- {formats}
            return 0
            ;;
        --cipher)
            compadd -- {ciphers}
            return 0
            ;;
        -r|--to)
            _vcrypt_dyn contacts "$cur" "${{db_args[@]}}"
            return 0
            ;;
        -g|--list|--group)
            _vcrypt_dyn lists "$cur" "${{db_args[@]}}"
            return 0
            ;;
        --chunk-size|--mime|--name|--search|--key|--text|--background)
            return 0
            ;;
    esac

    local cmd="" sub="" sub2=""
    (( ${{#pos[@]}} >= 1 )) && cmd="${{pos[1]}}"
    [[ "$cmd" == "group" ]] && cmd="list"
    (( ${{#pos[@]}} >= 2 )) && sub="${{pos[2]}}"
    case "$cmd:$sub" in
        key:ls|list:ls) sub="list" ;;
        key:rm|list:rm) sub="remove" ;;
    esac
    (( ${{#pos[@]}} >= 3 )) && sub2="${{pos[3]}}"

    if [[ -z "$cmd" ]]; then
        if [[ "$cur" == -* ]]; then
            compadd -- {root_flags}
        else
            compadd -- {top_cmds}
        fi
        return 0
    fi

    case "$cmd" in
        encrypt) [[ "$cur" == -* ]] && compadd -- {encrypt_flags} || _files ;;
        decrypt) [[ "$cur" == -* ]] && compadd -- {decrypt_flags} || _files ;;
        inspect) [[ "$cur" == -* ]] && compadd -- {inspect_flags} || _files ;;
        export-age) [[ "$cur" == -* ]] && compadd -- {export_flags} || _files ;;
        archive) [[ "$cur" == -* ]] && compadd -- {archive_flags} || _files ;;
        extract) [[ "$cur" == -* ]] && compadd -- {extract_flags} || _files ;;
        zip)
            if [[ -z "$sub" ]]; then
                if [[ "$cur" == -* ]]; then
                    compadd -- {zip_flags}
                else
                    compadd -- {zip_subs}
                fi
            elif [[ "$cur" == -* ]]; then
                compadd -- {zip_create_flags}
            else
                _files
            fi
            ;;
        key)
            if [[ -z "$sub" ]]; then
                if [[ "$cur" == -* ]]; then
                    compadd -- {key_flags}
                else
                    compadd -- {key_subs}
                fi
                return 0
            fi
            if [[ "$cur" == -* ]]; then
                case "$sub" in
                    add) compadd -- {key_add_flags} ;;
                    show) compadd -- {key_show_flags} ;;
                    list) compadd -- {key_list_flags} ;;
                    remove) compadd -- {key_remove_flags} ;;
                    rename) compadd -- {key_rename_flags} ;;
                    refresh) compadd -- {key_refresh_flags} ;;
                    generate) compadd -- {key_gen_flags} ;;
                    public) compadd -- {key_pub_flags} ;;
                    self)
                        case "$sub2" in
                            set) compadd -- {key_self_set_flags} ;;
                            show) compadd -- {key_self_show_flags} ;;
                            clear) compadd -- {key_self_clear_flags} ;;
                            *) compadd -- {key_self_flags} ;;
                        esac
                        ;;
                esac
                return 0
            fi
            case "$sub" in
                show|remove|rename) _vcrypt_dyn contacts "$cur" "${{db_args[@]}}" ;;
                refresh) _vcrypt_dyn forge-accounts "$cur" "${{db_args[@]}}" ;;
                generate) (( ${{#pos[@]}} == 2 )) && compadd -- {key_kinds} ;;
                public) _files ;;
                self) (( ${{#pos[@]}} == 2 )) && compadd -- {key_self_subs} ;;
            esac
            ;;
        list)
            if [[ -z "$sub" ]]; then
                if [[ "$cur" == -* ]]; then
                    compadd -- {list_flags}
                else
                    compadd -- {list_subs}
                fi
                return 0
            fi
            if [[ "$cur" == -* ]]; then
                case "$sub" in
                    create) compadd -- {list_create_flags} ;;
                    add) compadd -- {list_add_flags} ;;
                    remove) compadd -- {list_remove_flags} ;;
                    delete) compadd -- {list_delete_flags} ;;
                    rename) compadd -- {list_rename_flags} ;;
                    show) compadd -- {list_show_flags} ;;
                    list) compadd -- {list_list_flags} ;;
                    resolve) compadd -- {list_resolve_flags} ;;
                esac
                return 0
            fi
            case "$sub" in
                show|delete|rename|resolve) _vcrypt_dyn lists "$cur" "${{db_args[@]}}" ;;
                add)
                    if (( ${{#pos[@]}} == 2 )); then
                        _vcrypt_dyn lists "$cur" "${{db_args[@]}}"
                    else
                        _vcrypt_dyn contacts "$cur" "${{db_args[@]}}"
                    fi
                    ;;
                remove)
                    if (( ${{#pos[@]}} == 2 )); then
                        _vcrypt_dyn lists "$cur" "${{db_args[@]}}"
                    else
                        _vcrypt_dyn list-members "$cur" "${{db_args[@]}}" --list "${{pos[3]}}"
                    fi
                    ;;
            esac
            ;;
        completion)
            if [[ "$cur" == -* ]]; then
                compadd -- {completion_flags}
            else
                compadd -- {shells}
            fi
            ;;
        theme)
            if [[ -z "$sub" ]]; then
                if [[ "$cur" == -* ]]; then
                    compadd -- {theme_flags}
                else
                    compadd -- {theme_subs}
                fi
                return 0
            fi
            if [[ "$cur" == -* ]]; then
                case "$sub" in
                    show) compadd -- {theme_show_flags} ;;
                    set)
                        case "$sub2" in
                            plain) compadd -- {theme_set_plain_flags} ;;
                            light) compadd -- {theme_set_light_flags} ;;
                            dark) compadd -- {theme_set_dark_flags} ;;
                            custom) compadd -- {theme_set_custom_flags} ;;
                            *) compadd -- {theme_set_flags} ;;
                        esac
                        ;;
                esac
                return 0
            fi
            if [[ "$sub" == "set" && ${{#pos[@]}} -eq 2 ]]; then
                compadd -- {theme_set_subs}
            fi
            ;;
    esac
}}

compdef _vcrypt vcrypt
"#
    )
}

fn fish_seen_expr(cmd: &CmdMeta, extra: Option<&str>) -> String {
    let mut parts = vec![cmd.name.clone()];
    parts.extend(cmd.aliases.iter().cloned());
    let seen = format!("__fish_seen_subcommand_from {}", parts.join(" "));
    match extra {
        Some(cond) => format!("{seen}; and {cond}"),
        None => seen,
    }
}

fn fish_emit_arg(
    out: &mut String,
    cond: Option<&str>,
    arg: &ArgMeta,
    formats: &str,
    ciphers: &str,
    shells: &str,
    key_kinds: &str,
) {
    if !arg.is_flag() {
        return;
    }
    let mut line = String::from("complete -c vcrypt");
    if let Some(c) = cond {
        let _ = write!(line, " -n '{c}'");
    }
    if let Some(short) = arg.short {
        let _ = write!(line, " -s {short}");
    }
    if let Some(long) = &arg.long {
        let _ = write!(line, " -l {long}");
    }
    if arg.takes_value {
        match arg.id.as_str() {
            "format" => {
                let _ = write!(line, " -x -a '{formats}'");
            }
            "cipher" => {
                let _ = write!(line, " -x -a '{ciphers}'");
            }
            "shell" => {
                let _ = write!(line, " -x -a '{shells}'");
            }
            "kind" => {
                let _ = write!(line, " -x -a '{key_kinds}'");
            }
            "to" => {
                let _ = write!(line, " -x -a '(__vcrypt_dyn contacts)'");
            }
            "list" => {
                let _ = write!(line, " -x -a '(__vcrypt_dyn lists)'");
            }
            "db" | "identity" | "output" | "recovery_key_file" => {
                line.push_str(" -r -F");
            }
            _ => {
                line.push_str(" -r -f");
            }
        }
    }
    out.push_str(&line);
    out.push('\n');

    for alias in &arg.aliases {
        let mut alias_line = String::from("complete -c vcrypt");
        if let Some(c) = cond {
            let _ = write!(alias_line, " -n '{c}'");
        }
        let _ = write!(alias_line, " -l {alias}");
        if arg.takes_value {
            if arg.id == "list" {
                alias_line.push_str(" -x -a '(__vcrypt_dyn lists)'");
            } else {
                alias_line.push_str(" -r -f");
            }
        }
        out.push_str(&alias_line);
        out.push('\n');
    }
}

fn fish_emit_subcommand_flags(
    out: &mut String,
    path: &[&CmdMeta],
    formats: &str,
    ciphers: &str,
    shells: &str,
    key_kinds: &str,
) {
    let Some(leaf) = path.last().copied() else {
        return;
    };
    let cond_parts: Vec<String> = path
        .iter()
        .enumerate()
        .map(|(idx, node)| {
            if idx == 0 {
                fish_seen_expr(node, None)
            } else {
                let mut names = vec![node.name.as_str()];
                names.extend(node.aliases.iter().map(String::as_str));
                let pos_check = format!("__vcrypt_pos_is {} {}", idx + 1, names.join(" "));
                fish_seen_expr(node, Some(&pos_check))
            }
        })
        .collect();
    let cond = cond_parts.join("; and ");

    for arg in &leaf.args {
        if arg.is_global {
            continue;
        }
        fish_emit_arg(out, Some(&cond), arg, formats, ciphers, shells, key_kinds);
    }

    for sub in &leaf.subs {
        let mut child_path = path.to_vec();
        child_path.push(sub);
        fish_emit_subcommand_flags(out, &child_path, formats, ciphers, shells, key_kinds);
    }
}

#[allow(clippy::too_many_lines)]
fn generate_fish(
    meta: &CmdMeta,
    formats: &str,
    ciphers: &str,
    shells: &str,
    key_kinds: &str,
) -> String {
    let val_flags_space = collect_value_flags(meta).join(" ");
    let mut out = String::from("# fish completion for vcrypt\n\n");
    let _ = writeln!(
        out,
        r#"function __vcrypt_db_args
    set -l tokens (commandline -opc)
    set -l n (count $tokens)
    set -l i 2
    while test $i -le $n
        set -l tok $tokens[$i]
        if test "$tok" = "--db"
            set -l next (math $i + 1)
            if test $next -le $n
                echo "--db"
                echo $tokens[$next]
                return
            end
        else if string match -q -- "--db=*" "$tok"
            echo "--db"
            string replace -- "--db=" "" "$tok"
            return
        end
        set i (math $i + 1)
    end
end

function __vcrypt_pos_tokens
    set -l tokens (commandline -opc)
    set -l n (count $tokens)
    set -l i 2
    set -l expect_val 0
    while test $i -le $n
        set -l tok $tokens[$i]
        if test $expect_val -eq 1
            set expect_val 0
            set i (math $i + 1)
            continue
        end
        if contains -- "$tok" {val_flags_space}
            set expect_val 1
        else if string match -q -- '-*' "$tok"
            # skip option token
        else
            echo $tok
        end
        set i (math $i + 1)
    end
end

function __vcrypt_pos_eq
    test (count (__vcrypt_pos_tokens)) -eq $argv[1]
end

function __vcrypt_pos_ge
    test (count (__vcrypt_pos_tokens)) -ge $argv[1]
end

function __vcrypt_pos_is
    set -l pos (__vcrypt_pos_tokens)
    set -l idx $argv[1]
    if test (count $pos) -lt $idx
        return 1
    end
    contains -- "$pos[$idx]" $argv[2..-1]
end

function __vcrypt_dyn
    set -l target $argv[1]
    set -l db_args (__vcrypt_db_args)
    vcrypt __complete $target $db_args -- (commandline -ct) 2>/dev/null
end

function __vcrypt_dyn_members
    set -l db_args (__vcrypt_db_args)
    set -l pos (__vcrypt_pos_tokens)
    if test (count $pos) -ge 3
        vcrypt __complete list-members $db_args --list "$pos[3]" -- (commandline -ct) 2>/dev/null
    end
end
"#
    );

    // Global root flags
    for arg in &meta.args {
        if arg.id == "version" {
            fish_emit_arg(
                &mut out,
                Some("__fish_use_subcommand"),
                arg,
                formats,
                ciphers,
                shells,
                key_kinds,
            );
        } else {
            fish_emit_arg(&mut out, None, arg, formats, ciphers, shells, key_kinds);
        }
    }

    // Top-level subcommands
    let _ = writeln!(
        out,
        "complete -c vcrypt -n '__fish_use_subcommand' -f -a '{}'",
        top_commands_words(meta)
    );

    // Nested subcommands (position-disambiguated so identical subcommand names never collide)
    for sub in &meta.subs {
        if !sub.subs.is_empty() {
            let sub_names = subcommand_words(meta, &[&sub.name]);
            let cond = fish_seen_expr(sub, Some("__vcrypt_pos_eq 1"));
            let _ = writeln!(out, "complete -c vcrypt -n '{cond}' -f -a '{sub_names}'");
        }
        for nested in &sub.subs {
            if !nested.subs.is_empty() {
                let nested_names = subcommand_words(meta, &[&sub.name, &nested.name]);
                let parent_cond = fish_seen_expr(sub, None);
                let nested_cond = fish_seen_expr(nested, Some("__vcrypt_pos_eq 2"));
                let _ = writeln!(
                    out,
                    "complete -c vcrypt -n '{parent_cond}; and {nested_cond}' -f -a '{nested_names}'"
                );
            }
        }
    }

    // Scoped flags for every subcommand and nested subcommand
    for sub in &meta.subs {
        fish_emit_subcommand_flags(&mut out, &[sub], formats, ciphers, shells, key_kinds);
    }

    // Dynamic positional completions (disambiguated cleanly by positional index)
    let _ = writeln!(
        out,
        "complete -c vcrypt -n '__fish_seen_subcommand_from completion; and __vcrypt_pos_eq 1' -f -a '{shells}'\n\
         complete -c vcrypt -n '__fish_seen_subcommand_from key; and __fish_seen_subcommand_from generate; and __vcrypt_pos_eq 2' -f -a '{key_kinds}'\n\
         complete -c vcrypt -n '__fish_seen_subcommand_from key; and __fish_seen_subcommand_from show remove rm rename; and __vcrypt_pos_eq 2' -f -a '(__vcrypt_dyn contacts)'\n\
         complete -c vcrypt -n '__fish_seen_subcommand_from key; and __fish_seen_subcommand_from refresh; and __vcrypt_pos_eq 2' -f -a '(__vcrypt_dyn forge-accounts)'\n\
         complete -c vcrypt -n '__fish_seen_subcommand_from list group; and __fish_seen_subcommand_from show delete rename resolve; and __vcrypt_pos_ge 2' -f -a '(__vcrypt_dyn lists)'\n\
         complete -c vcrypt -n '__fish_seen_subcommand_from list group; and __fish_seen_subcommand_from add; and __vcrypt_pos_eq 2' -f -a '(__vcrypt_dyn lists)'\n\
         complete -c vcrypt -n '__fish_seen_subcommand_from list group; and __fish_seen_subcommand_from add; and __vcrypt_pos_ge 3' -f -a '(__vcrypt_dyn contacts)'\n\
         complete -c vcrypt -n '__fish_seen_subcommand_from list group; and __fish_seen_subcommand_from remove rm; and __vcrypt_pos_eq 2' -f -a '(__vcrypt_dyn lists)'\n\
         complete -c vcrypt -n '__fish_seen_subcommand_from list group; and __fish_seen_subcommand_from remove rm; and __vcrypt_pos_ge 3' -f -a '(__vcrypt_dyn_members)'"
    );
    out
}

#[allow(clippy::too_many_lines)]
fn generate_powershell(
    meta: &CmdMeta,
    formats: &str,
    ciphers: &str,
    shells: &str,
    key_kinds: &str,
) -> String {
    let top_cmds = ps_array(&top_commands_words(meta));
    let val_flags = ps_array(&collect_value_flags(meta).join(" "));

    let zip_subs = ps_array(&subcommand_words(meta, &["zip"]));
    let key_subs = ps_array(&subcommand_words(meta, &["key"]));
    let key_self_subs = ps_array(&subcommand_words(meta, &["key", "self"]));
    let list_subs = ps_array(&subcommand_words(meta, &["list"]));
    let theme_subs = ps_array(&subcommand_words(meta, &["theme"]));
    let theme_set_subs = ps_array(&subcommand_words(meta, &["theme", "set"]));

    let format_arr = ps_array(formats);
    let cipher_arr = ps_array(ciphers);
    let shell_arr = ps_array(shells);
    let kind_arr = ps_array(key_kinds);

    let root_flags = ps_array(&meta.flags.join(" "));
    let encrypt_flags = ps_array(&subcommand_flags(meta, &["encrypt"]));
    let decrypt_flags = ps_array(&subcommand_flags(meta, &["decrypt"]));
    let inspect_flags = ps_array(&subcommand_flags(meta, &["inspect"]));
    let export_flags = ps_array(&subcommand_flags(meta, &["export-age"]));
    let archive_flags = ps_array(&subcommand_flags(meta, &["archive"]));
    let extract_flags = ps_array(&subcommand_flags(meta, &["extract"]));
    let zip_flags = ps_array(&subcommand_flags(meta, &["zip"]));
    let zip_create_flags = ps_array(&subcommand_flags(meta, &["zip", "create"]));
    let key_flags = ps_array(&subcommand_flags(meta, &["key"]));
    let key_add_flags = ps_array(&subcommand_flags(meta, &["key", "add"]));
    let key_show_flags = ps_array(&subcommand_flags(meta, &["key", "show"]));
    let key_list_flags = ps_array(&subcommand_flags(meta, &["key", "list"]));
    let key_remove_flags = ps_array(&subcommand_flags(meta, &["key", "remove"]));
    let key_rename_flags = ps_array(&subcommand_flags(meta, &["key", "rename"]));
    let key_refresh_flags = ps_array(&subcommand_flags(meta, &["key", "refresh"]));
    let key_gen_flags = ps_array(&subcommand_flags(meta, &["key", "generate"]));
    let key_pub_flags = ps_array(&subcommand_flags(meta, &["key", "public"]));
    let key_self_flags = ps_array(&subcommand_flags(meta, &["key", "self"]));
    let key_self_set_flags = ps_array(&subcommand_flags(meta, &["key", "self", "set"]));
    let key_self_show_flags = ps_array(&subcommand_flags(meta, &["key", "self", "show"]));
    let key_self_clear_flags = ps_array(&subcommand_flags(meta, &["key", "self", "clear"]));
    let list_flags = ps_array(&subcommand_flags(meta, &["list"]));
    let list_create_flags = ps_array(&subcommand_flags(meta, &["list", "create"]));
    let list_add_flags = ps_array(&subcommand_flags(meta, &["list", "add"]));
    let list_remove_flags = ps_array(&subcommand_flags(meta, &["list", "remove"]));
    let list_delete_flags = ps_array(&subcommand_flags(meta, &["list", "delete"]));
    let list_rename_flags = ps_array(&subcommand_flags(meta, &["list", "rename"]));
    let list_show_flags = ps_array(&subcommand_flags(meta, &["list", "show"]));
    let list_list_flags = ps_array(&subcommand_flags(meta, &["list", "list"]));
    let list_resolve_flags = ps_array(&subcommand_flags(meta, &["list", "resolve"]));
    let completion_flags = ps_array(&subcommand_flags(meta, &["completion"]));
    let theme_flags = ps_array(&subcommand_flags(meta, &["theme"]));
    let theme_show_flags = ps_array(&subcommand_flags(meta, &["theme", "show"]));
    let theme_set_flags = ps_array(&subcommand_flags(meta, &["theme", "set"]));
    let theme_set_plain_flags = ps_array(&subcommand_flags(meta, &["theme", "set", "plain"]));
    let theme_set_light_flags = ps_array(&subcommand_flags(meta, &["theme", "set", "light"]));
    let theme_set_dark_flags = ps_array(&subcommand_flags(meta, &["theme", "set", "dark"]));
    let theme_set_custom_flags = ps_array(&subcommand_flags(meta, &["theme", "set", "custom"]));

    format!(
        r#"# PowerShell completion for vcrypt (native Register-ArgumentCompleter)
Register-ArgumentCompleter -Native -CommandName vcrypt -ScriptBlock {{
    param($wordToComplete, $commandAst, $cursorPosition)

    $elements = @($commandAst.CommandElements | ForEach-Object {{ $_.ToString() }})
    $dbArgs = @()
    $pos = @()
    $expectVal = $false
    $valFlags = {val_flags}
    for ($i = 1; $i -lt $elements.Count; $i++) {{
        $tok = $elements[$i]
        if ($tok -eq $wordToComplete -and $i -eq ($elements.Count - 1)) {{
            break
        }}
        if ($expectVal) {{
            $expectVal = $false
            continue
        }}
        if ($tok -eq '--db' -and ($i + 1) -lt $elements.Count) {{
            $dbArgs = @('--db', $elements[$i + 1])
            $i++
            continue
        }}
        if ($tok.StartsWith('--db=')) {{
            $dbArgs = @('--db', $tok.Substring(5))
            continue
        }}
        if ($tok -in $valFlags) {{
            $expectVal = $true
            continue
        }}
        if (-not $tok.StartsWith('-')) {{
            $pos += $tok
        }}
    }}

    $prev = if ($elements.Count -ge 2) {{ $elements[$elements.Count - 2] }} else {{ '' }}
    $emit = {{
        param([string[]]$items)
        $items | Where-Object {{ $_ -like "$wordToComplete*" }} | ForEach-Object {{
            [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
        }}
    }}
    $dyn = {{
        param([string]$target, [string[]]$extra)
        $cmdArgs = @('__complete', $target) + $dbArgs + $extra + @('--', $wordToComplete)
        $items = & vcrypt @cmdArgs 2>$null
        & $emit $items
    }}

    switch ($prev) {{
        {{ $_ -in @('-f', '--format') }} {{ & $emit {format_arr}; return }}
        '--cipher' {{ & $emit {cipher_arr}; return }}
        {{ $_ -in @('-r', '--to') }} {{ & $dyn 'contacts' @(); return }}
        {{ $_ -in @('-g', '--list', '--group') }} {{ & $dyn 'lists' @(); return }}
        {{ $_ -in @('--chunk-size', '--mime', '--name', '--search', '--key', '--text', '--background') }} {{ return }}
    }}

    $cmd = if ($pos.Count -ge 1) {{ $pos[0] }} else {{ '' }}
    if ($cmd -eq 'group') {{ $cmd = 'list' }}
    $sub = if ($pos.Count -ge 2) {{ $pos[1] }} else {{ '' }}
    if ($cmd -in @('key','list') -and $sub -eq 'ls') {{ $sub = 'list' }}
    if ($cmd -in @('key','list') -and $sub -eq 'rm') {{ $sub = 'remove' }}
    $sub2 = if ($pos.Count -ge 3) {{ $pos[2] }} else {{ '' }}
    $isFlag = $wordToComplete.StartsWith('-')

    if (-not $cmd) {{
        if ($isFlag) {{ & $emit {root_flags} }} else {{ & $emit {top_cmds} }}
        return
    }}

    switch ($cmd) {{
        'encrypt' {{ if ($isFlag) {{ & $emit {encrypt_flags} }} }}
        'decrypt' {{ if ($isFlag) {{ & $emit {decrypt_flags} }} }}
        'inspect' {{ if ($isFlag) {{ & $emit {inspect_flags} }} }}
        'export-age' {{ if ($isFlag) {{ & $emit {export_flags} }} }}
        'archive' {{ if ($isFlag) {{ & $emit {archive_flags} }} }}
        'extract' {{ if ($isFlag) {{ & $emit {extract_flags} }} }}
        'zip' {{
            if (-not $sub) {{
                if ($isFlag) {{ & $emit {zip_flags} }} else {{ & $emit {zip_subs} }}
            }} elseif ($isFlag) {{
                & $emit {zip_create_flags}
            }}
        }}
        'key' {{
            if (-not $sub) {{
                if ($isFlag) {{ & $emit {key_flags} }} else {{ & $emit {key_subs} }}
                return
            }}
            if ($isFlag) {{
                switch ($sub) {{
                    'add' {{ & $emit {key_add_flags} }}
                    'show' {{ & $emit {key_show_flags} }}
                    'list' {{ & $emit {key_list_flags} }}
                    'remove' {{ & $emit {key_remove_flags} }}
                    'rename' {{ & $emit {key_rename_flags} }}
                    'refresh' {{ & $emit {key_refresh_flags} }}
                    'generate' {{ & $emit {key_gen_flags} }}
                    'public' {{ & $emit {key_pub_flags} }}
                    'self' {{
                        switch ($sub2) {{
                            'set' {{ & $emit {key_self_set_flags} }}
                            'show' {{ & $emit {key_self_show_flags} }}
                            'clear' {{ & $emit {key_self_clear_flags} }}
                            default {{ & $emit {key_self_flags} }}
                        }}
                    }}
                }}
                return
            }}
            switch ($sub) {{
                {{ $_ -in @('show','remove','rename') }} {{ & $dyn 'contacts' @() }}
                'refresh' {{ & $dyn 'forge-accounts' @() }}
                'generate' {{ if ($pos.Count -eq 2) {{ & $emit {kind_arr} }} }}
                'self' {{ if ($pos.Count -eq 2) {{ & $emit {key_self_subs} }} }}
            }}
        }}
        'list' {{
            if (-not $sub) {{
                if ($isFlag) {{ & $emit {list_flags} }} else {{ & $emit {list_subs} }}
                return
            }}
            if ($isFlag) {{
                switch ($sub) {{
                    'create' {{ & $emit {list_create_flags} }}
                    'add' {{ & $emit {list_add_flags} }}
                    'remove' {{ & $emit {list_remove_flags} }}
                    'delete' {{ & $emit {list_delete_flags} }}
                    'rename' {{ & $emit {list_rename_flags} }}
                    'show' {{ & $emit {list_show_flags} }}
                    'list' {{ & $emit {list_list_flags} }}
                    'resolve' {{ & $emit {list_resolve_flags} }}
                }}
                return
            }}
            switch ($sub) {{
                {{ $_ -in @('show','delete','rename','resolve') }} {{ & $dyn 'lists' @() }}
                'add' {{
                    if ($pos.Count -eq 2) {{ & $dyn 'lists' @() }} else {{ & $dyn 'contacts' @() }}
                }}
                'remove' {{
                    if ($pos.Count -eq 2) {{
                        & $dyn 'lists' @()
                    }} elseif ($pos.Count -ge 3) {{
                        & $dyn 'list-members' @('--list', $pos[2])
                    }}
                }}
            }}
        }}
        'completion' {{
            if ($isFlag) {{ & $emit {completion_flags} }} else {{ & $emit {shell_arr} }}
        }}
        'theme' {{
            if (-not $sub) {{
                if ($isFlag) {{ & $emit {theme_flags} }} else {{ & $emit {theme_subs} }}
                return
            }}
            if ($isFlag) {{
                switch ($sub) {{
                    'show' {{ & $emit {theme_show_flags} }}
                    'set' {{
                        switch ($sub2) {{
                            'plain' {{ & $emit {theme_set_plain_flags} }}
                            'light' {{ & $emit {theme_set_light_flags} }}
                            'dark' {{ & $emit {theme_set_dark_flags} }}
                            'custom' {{ & $emit {theme_set_custom_flags} }}
                            default {{ & $emit {theme_set_flags} }}
                        }}
                    }}
                }}
                return
            }}
            if ($sub -eq 'set' -and $pos.Count -eq 2) {{ & $emit {theme_set_subs} }}
        }}
    }}
}}
"#
    )
}

fn ps_array(words: &str) -> String {
    let quoted: Vec<String> = words.split_whitespace().map(|w| format!("'{w}'")).collect();
    format!("@({})", quoted.join(","))
}

#[allow(clippy::too_many_lines)]
fn generate_nushell(
    meta: &CmdMeta,
    formats: &str,
    ciphers: &str,
    shells: &str,
    key_kinds: &str,
) -> String {
    let top_list = nu_list(&top_commands_words(meta));
    let zip_list = nu_list(&subcommand_words(meta, &["zip"]));
    let key_list = nu_list(&subcommand_words(meta, &["key"]));
    let key_self_list = nu_list(&subcommand_words(meta, &["key", "self"]));
    let list_list = nu_list(&subcommand_words(meta, &["list"]));
    let theme_list = nu_list(&subcommand_words(meta, &["theme"]));
    let theme_set_list = nu_list(&subcommand_words(meta, &["theme", "set"]));
    let fmt_list = nu_list(formats);
    let cipher_list = nu_list(ciphers);
    let shell_list = nu_list(shells);
    let kind_list = nu_list(key_kinds);

    let global_flags = "\
    --quiet(-q)\n    \
    --no-progress\n    \
    --db: path\n    \
    --help(-h)";

    format!(
        r#"# Nushell completion for vcrypt

def "nu-complete vcrypt subcommands" [] {{
    {top_list}
}}

def "nu-complete vcrypt zip subcommands" [] {{
    {zip_list}
}}

def "nu-complete vcrypt key subcommands" [] {{
    {key_list}
}}

def "nu-complete vcrypt key self subcommands" [] {{
    {key_self_list}
}}

def "nu-complete vcrypt list subcommands" [] {{
    {list_list}
}}

def "nu-complete vcrypt theme subcommands" [] {{
    {theme_list}
}}

def "nu-complete vcrypt theme set subcommands" [] {{
    {theme_set_list}
}}

def "nu-complete vcrypt formats" [] {{
    {fmt_list}
}}

def "nu-complete vcrypt ciphers" [] {{
    {cipher_list}
}}

def "nu-complete vcrypt shells" [] {{
    {shell_list}
}}

def "nu-complete vcrypt key-kinds" [] {{
    {kind_list}
}}

def "nu-complete vcrypt extract-db" [context: string] {{
    let dq = ($context | parse --regex '--db(?:=|\s+)"([^"]+)"' | get -o 0.capture0)
    if ($dq | is-not-empty) {{
        return $dq
    }}
    let sq = ($context | parse --regex "--db(?:=|\\s+)'([^']+)'" | get -o 0.capture0)
    if ($sq | is-not-empty) {{
        return $sq
    }}
    $context | parse --regex '--db(?:=|\s+)(\S+)' | get -o 0.capture0 | default ""
}}

def "nu-complete vcrypt contacts" [context: string] {{
    let db = (nu-complete vcrypt extract-db $context)
    if ($db | is-empty) {{
        ^vcrypt __complete contacts -- "" | lines
    }} else {{
        ^vcrypt __complete contacts --db $db -- "" | lines
    }}
}}

def "nu-complete vcrypt forge-accounts" [context: string] {{
    let db = (nu-complete vcrypt extract-db $context)
    if ($db | is-empty) {{
        ^vcrypt __complete forge-accounts -- "" | lines
    }} else {{
        ^vcrypt __complete forge-accounts --db $db -- "" | lines
    }}
}}

def "nu-complete vcrypt lists" [context: string] {{
    let db = (nu-complete vcrypt extract-db $context)
    if ($db | is-empty) {{
        ^vcrypt __complete lists -- "" | lines
    }} else {{
        ^vcrypt __complete lists --db $db -- "" | lines
    }}
}}

def "nu-complete vcrypt list-members" [context: string] {{
    let list_name = ($context | parse --regex '(?:^|\s)(?:list|group)\s+(?:remove|rm)\s+"?([^"\s]+)"?' | get -o 0.capture0 | default "")
    if ($list_name | is-empty) {{
        return []
    }}
    let db = (nu-complete vcrypt extract-db $context)
    if ($db | is-empty) {{
        ^vcrypt __complete list-members --list $list_name -- "" | lines
    }} else {{
        ^vcrypt __complete list-members --db $db --list $list_name -- "" | lines
    }}
}}

export extern "vcrypt" [
    subcommand?: string@"nu-complete vcrypt subcommands"
    {global_flags}
    --version(-V)
]

export extern "vcrypt encrypt" [
    input: path
    --format(-f): string@"nu-complete vcrypt formats"
    --cipher: string@"nu-complete vcrypt ciphers"
    --chunk-size: int
    --public-metadata
    --mime: string
    --to(-r): string@"nu-complete vcrypt contacts"
    --list(-g): string@"nu-complete vcrypt lists"
    --group: string@"nu-complete vcrypt lists"
    --passphrase(-p)
    --add-recovery-key
    --recovery-key-file: path
    --armor(-a)
    --no-self
    --pqc-only
    --no-pq-warn
    --output(-o): path
    {global_flags}
]

export extern "vcrypt decrypt" [
    input: path
    --identity(-i): path
    --passphrase(-p)
    --recovery-key-file: path
    --recovery-key
    --pqc-only
    --no-pq-warn
    --output(-o): path
    {global_flags}
]

export extern "vcrypt inspect" [
    input: path
    --json
    {global_flags}
]

export extern "vcrypt export-age" [
    input: path
    --identity(-i): path
    --passphrase(-p)
    --recovery-key-file: path
    --recovery-key
    --to(-r): string@"nu-complete vcrypt contacts"
    --list(-g): string@"nu-complete vcrypt lists"
    --group: string@"nu-complete vcrypt lists"
    --export-passphrase
    --armor(-a)
    --no-self
    --pqc-only
    --no-pq-warn
    --output(-o): path
    {global_flags}
]

export extern "vcrypt archive" [
    ...paths: path
    --flat
    --format(-f): string@"nu-complete vcrypt formats"
    --cipher: string@"nu-complete vcrypt ciphers"
    --chunk-size: int
    --to(-r): string@"nu-complete vcrypt contacts"
    --list(-g): string@"nu-complete vcrypt lists"
    --group: string@"nu-complete vcrypt lists"
    --passphrase(-p)
    --armor(-a)
    --no-self
    --pqc-only
    --no-pq-warn
    --output(-o): path
    {global_flags}
]

export extern "vcrypt extract" [
    input: path
    --identity(-i): path
    --passphrase(-p)
    --recovery-key-file: path
    --recovery-key
    --pqc-only
    --no-pq-warn
    --output(-o): path
    {global_flags}
]

export extern "vcrypt zip" [
    subcommand?: string@"nu-complete vcrypt zip subcommands"
    {global_flags}
]

export extern "vcrypt zip create" [
    ...files: path
    --to(-r): string@"nu-complete vcrypt contacts"
    --list(-g): string@"nu-complete vcrypt lists"
    --group: string@"nu-complete vcrypt lists"
    --no-self
    --show-password
    --pqc-only
    --no-pq-warn
    --output(-o): path
    {global_flags}
]

export extern "vcrypt key" [
    subcommand?: string@"nu-complete vcrypt key subcommands"
    {global_flags}
]

export extern "vcrypt key add" [
    target: string
    public_key?: string
    --name: string
    --append
    --preview
    --json
    {global_flags}
]

export extern "vcrypt key show" [
    target: string@"nu-complete vcrypt contacts"
    --json
    {global_flags}
]

export extern "vcrypt key list" [
    --search: string
    --raw
    --json
    {global_flags}
]

export extern "vcrypt key ls" [
    --search: string
    --raw
    --json
    {global_flags}
]

export extern "vcrypt key remove" [
    target: string@"nu-complete vcrypt contacts"
    --key: string
    --yes(-y)
    {global_flags}
]

export extern "vcrypt key rm" [
    target: string@"nu-complete vcrypt contacts"
    --key: string
    --yes(-y)
    {global_flags}
]

export extern "vcrypt key rename" [
    old: string@"nu-complete vcrypt contacts"
    new: string
    {global_flags}
]

export extern "vcrypt key refresh" [
    account: string@"nu-complete vcrypt forge-accounts"
    --preview
    --json
    {global_flags}
]

export extern "vcrypt key generate" [
    kind?: string@"nu-complete vcrypt key-kinds"
    --classic
    --pqc-only
    --no-pq-warn
    --output(-o): path
    {global_flags}
]

export extern "vcrypt key public" [
    identity_file: path
    {global_flags}
]

export extern "vcrypt key self" [
    subcommand?: string@"nu-complete vcrypt key self subcommands"
    {global_flags}
]

export extern "vcrypt key self set" [
    public_key: string
    --pqc-only
    --no-pq-warn
    {global_flags}
]

export extern "vcrypt key self show" [
    {global_flags}
]

export extern "vcrypt key self clear" [
    {global_flags}
]

export extern "vcrypt list" [
    subcommand?: string@"nu-complete vcrypt list subcommands"
    {global_flags}
]

export extern "vcrypt group" [
    subcommand?: string@"nu-complete vcrypt list subcommands"
    {global_flags}
]

export extern "vcrypt list create" [
    name: string
    {global_flags}
]

export extern "vcrypt list add" [
    name: string@"nu-complete vcrypt lists"
    ...members: string@"nu-complete vcrypt contacts"
    {global_flags}
]

export extern "vcrypt list remove" [
    name: string@"nu-complete vcrypt lists"
    ...members: string@"nu-complete vcrypt list-members"
    {global_flags}
]

export extern "vcrypt list rm" [
    name: string@"nu-complete vcrypt lists"
    ...members: string@"nu-complete vcrypt list-members"
    {global_flags}
]

export extern "vcrypt list delete" [
    name: string@"nu-complete vcrypt lists"
    {global_flags}
]

export extern "vcrypt list rename" [
    old: string@"nu-complete vcrypt lists"
    new: string
    {global_flags}
]

export extern "vcrypt list show" [
    name: string@"nu-complete vcrypt lists"
    --raw-members
    --json
    {global_flags}
]

export extern "vcrypt list list" [
    --json
    {global_flags}
]

export extern "vcrypt list ls" [
    --json
    {global_flags}
]

export extern "vcrypt list resolve" [
    ...names: string@"nu-complete vcrypt lists"
    --json
    {global_flags}
]

export extern "vcrypt completion" [
    shell: string@"nu-complete vcrypt shells"
    {global_flags}
]

export extern "vcrypt theme" [
    subcommand?: string@"nu-complete vcrypt theme subcommands"
    {global_flags}
]

export extern "vcrypt theme show" [
    --json
    {global_flags}
]

export extern "vcrypt theme set" [
    mode?: string@"nu-complete vcrypt theme set subcommands"
    {global_flags}
]

export extern "vcrypt theme set plain" [
    {global_flags}
]

export extern "vcrypt theme set light" [
    {global_flags}
]

export extern "vcrypt theme set dark" [
    {global_flags}
]

export extern "vcrypt theme set custom" [
    --text: string
    --background: string
    {global_flags}
]
"#
    )
}

fn nu_list(words: &str) -> String {
    let quoted: Vec<String> = words
        .split_whitespace()
        .map(|w| format!("\"{w}\""))
        .collect();
    format!("[{}]", quoted.join(" "))
}
