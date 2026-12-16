//! Hybrid dynamic tab completion: static command structure from `Cli::command()`
//! combined with read-only `vcrypt __complete` candidate lookup (`--db` aware).

#![forbid(unsafe_code)]

use std::{
    fmt::Write as _,
    io::{self, Write as _},
    path::Path,
};

use clap::Command;
use vaelcrypt::{CompletionTarget, completion_candidates_readonly};

use crate::cli::{CompleteTargetArg, CompletionArgs, InternalCompleteArgs, ShellArg, build_cli};

/// Prints the ready-to-source completion script for `args.shell` to stdout.
pub(crate) fn run_generate(args: &CompletionArgs) -> io::Result<()> {
    let cmd = build_cli();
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

struct CmdMeta {
    name: String,
    aliases: Vec<String>,
    flags: Vec<String>,
    subs: Vec<CmdMeta>,
}

fn collect_meta(cmd: &Command) -> CmdMeta {
    let mut flags = Vec::new();
    for arg in cmd.get_arguments() {
        if arg.is_hide_set() {
            continue;
        }
        if let Some(short) = arg.get_short() {
            flags.push(format!("-{short}"));
        }
        if let Some(long) = arg.get_long() {
            flags.push(format!("--{long}"));
        }
        if let Some(aliases) = arg.get_visible_aliases() {
            for alias in aliases {
                flags.push(format!("--{alias}"));
            }
        }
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

fn subcommand_words(meta: &CmdMeta, name: &str) -> String {
    let Some(sub) = meta.subs.iter().find(|s| s.name == name) else {
        return String::new();
    };
    let mut words = Vec::new();
    for nested in &sub.subs {
        words.push(nested.name.clone());
        words.extend(nested.aliases.iter().cloned());
    }
    words.join(" ")
}

fn subcommand_flags(meta: &CmdMeta, path: &[&str]) -> String {
    let mut current = meta;
    for segment in path {
        let Some(next) = current.subs.iter().find(|s| s.name == *segment) else {
            return String::new();
        };
        current = next;
    }
    let mut all = current.flags.clone();
    all.extend(meta.flags.iter().cloned());
    all.sort();
    all.dedup();
    all.join(" ")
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
    let key_subs = subcommand_words(meta, "key");
    let list_subs = subcommand_words(meta, "list");
    let zip_subs = subcommand_words(meta, "zip");
    let theme_subs = subcommand_words(meta, "theme");
    let theme_set_subs = meta.subs.iter().find(|s| s.name == "theme").map_or_else(
        || "plain light dark custom".to_owned(),
        |t| subcommand_words(t, "set"),
    );

    let encrypt_flags = subcommand_flags(meta, &["encrypt"]);
    let decrypt_flags = subcommand_flags(meta, &["decrypt"]);
    let inspect_flags = subcommand_flags(meta, &["inspect"]);
    let export_flags = subcommand_flags(meta, &["export-age"]);
    let archive_flags = subcommand_flags(meta, &["archive"]);
    let extract_flags = subcommand_flags(meta, &["extract"]);
    let zip_create_flags = subcommand_flags(meta, &["zip", "create"]);
    let key_add_flags = subcommand_flags(meta, &["key", "add"]);
    let key_show_flags = subcommand_flags(meta, &["key", "show"]);
    let key_list_flags = subcommand_flags(meta, &["key", "list"]);
    let key_remove_flags = subcommand_flags(meta, &["key", "remove"]);
    let key_rename_flags = subcommand_flags(meta, &["key", "rename"]);
    let key_refresh_flags = subcommand_flags(meta, &["key", "refresh"]);
    let key_gen_flags = subcommand_flags(meta, &["key", "generate"]);
    let key_pub_flags = subcommand_flags(meta, &["key", "public"]);
    let key_self_flags = subcommand_flags(meta, &["key", "self"]);
    let list_create_flags = subcommand_flags(meta, &["list", "create"]);
    let list_add_flags = subcommand_flags(meta, &["list", "add"]);
    let list_remove_flags = subcommand_flags(meta, &["list", "remove"]);
    let list_delete_flags = subcommand_flags(meta, &["list", "delete"]);
    let list_rename_flags = subcommand_flags(meta, &["list", "rename"]);
    let list_show_flags = subcommand_flags(meta, &["list", "show"]);
    let list_list_flags = subcommand_flags(meta, &["list", "list"]);
    let list_resolve_flags = subcommand_flags(meta, &["list", "resolve"]);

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
            -f|--format|--cipher|--chunk-size|--mime|-r|--to|-g|--list|--group|--recovery-key-file|-o|--output|-i|--identity|--name|--search|--key|--text|--background)
                expect_val=1
                ;;
            --*)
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
    esac

    local cmd=""
    local sub=""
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
                mapfile -t COMPREPLY < <(compgen -W "{zip_subs}" -- "$cur")
            elif [[ "$cur" == -* ]]; then
                mapfile -t COMPREPLY < <(compgen -W "{zip_create_flags}" -- "$cur")
            else
                mapfile -t COMPREPLY < <(compgen -f -- "$cur")
            fi
            ;;
        key)
            if [[ -z "$sub" ]]; then
                mapfile -t COMPREPLY < <(compgen -W "{key_subs}" -- "$cur")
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
                    self) mapfile -t COMPREPLY < <(compgen -W "{key_self_flags}" -- "$cur") ;;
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
                        mapfile -t COMPREPLY < <(compgen -W "set show clear" -- "$cur")
                    fi
                    ;;
            esac
            ;;
        list)
            if [[ -z "$sub" ]]; then
                mapfile -t COMPREPLY < <(compgen -W "{list_subs}" -- "$cur")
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
                mapfile -t COMPREPLY < <(compgen -W "{root_flags}" -- "$cur")
            else
                mapfile -t COMPREPLY < <(compgen -W "{shells}" -- "$cur")
            fi
            ;;
        theme)
            if [[ -z "$sub" ]]; then
                mapfile -t COMPREPLY < <(compgen -W "{theme_subs}" -- "$cur")
            elif [[ "$sub" == "set" && ${{#pos[@]}} -eq 2 ]]; then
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
    let key_subs = subcommand_words(meta, "key");
    let list_subs = subcommand_words(meta, "list");
    let zip_subs = subcommand_words(meta, "zip");
    let theme_subs = subcommand_words(meta, "theme");
    let root_flags = meta.flags.join(" ");
    let encrypt_flags = subcommand_flags(meta, &["encrypt"]);
    let decrypt_flags = subcommand_flags(meta, &["decrypt"]);
    let inspect_flags = subcommand_flags(meta, &["inspect"]);
    let export_flags = subcommand_flags(meta, &["export-age"]);
    let archive_flags = subcommand_flags(meta, &["archive"]);
    let extract_flags = subcommand_flags(meta, &["extract"]);
    let zip_create_flags = subcommand_flags(meta, &["zip", "create"]);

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
            -f|--format|--cipher|--chunk-size|--mime|-r|--to|-g|--list|--group|--recovery-key-file|-o|--output|-i|--identity|--name|--search|--key|--text|--background)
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
    esac

    local cmd="" sub=""
    (( ${{#pos[@]}} >= 1 )) && cmd="${{pos[1]}}"
    [[ "$cmd" == "group" ]] && cmd="list"
    (( ${{#pos[@]}} >= 2 )) && sub="${{pos[2]}}"
    case "$cmd:$sub" in
        key:ls|list:ls) sub="list" ;;
        key:rm|list:rm) sub="remove" ;;
    esac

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
                compadd -- {zip_subs}
            elif [[ "$cur" == -* ]]; then
                compadd -- {zip_create_flags}
            else
                _files
            fi
            ;;
        key)
            if [[ -z "$sub" ]]; then
                compadd -- {key_subs}
                return 0
            fi
            case "$sub" in
                show|remove|rename) _vcrypt_dyn contacts "$cur" "${{db_args[@]}}" ;;
                refresh) _vcrypt_dyn forge-accounts "$cur" "${{db_args[@]}}" ;;
                generate) compadd -- {key_kinds} ;;
                public) _files ;;
                self) compadd -- set show clear ;;
            esac
            ;;
        list)
            if [[ -z "$sub" ]]; then
                compadd -- {list_subs}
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
        completion) compadd -- {shells} ;;
        theme)
            if [[ -z "$sub" ]]; then
                compadd -- {theme_subs}
            elif [[ "$sub" == "set" ]]; then
                compadd -- plain light dark custom
            fi
            ;;
    esac
}}

compdef _vcrypt vcrypt
"#
    )
}

fn generate_fish(
    meta: &CmdMeta,
    formats: &str,
    ciphers: &str,
    shells: &str,
    key_kinds: &str,
) -> String {
    let mut out = String::from("# fish completion for vcrypt\n\n");
    out.push_str(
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

function __vcrypt_dyn
    set -l target $argv[1]
    set -l db_args (__vcrypt_db_args)
    vcrypt __complete $target $db_args -- (commandline -ct) 2>/dev/null
end

function __vcrypt_dyn_members
    set -l db_args (__vcrypt_db_args)
    set -l tokens (commandline -opc)
    set -l list_name ""
    for i in (seq 1 (count $tokens))
        if test "$tokens[$i]" = "remove" -o "$tokens[$i]" = "rm"
            set -l next (math $i + 1)
            if test $next -le (count $tokens)
                set list_name $tokens[$next]
            end
            break
        end
    end
    if test -n "$list_name"
        vcrypt __complete list-members $db_args --list "$list_name" -- (commandline -ct) 2>/dev/null
    end
end

"#,
    );

    let _ = writeln!(
        out,
        "complete -c vcrypt -n '__fish_use_subcommand' -f -a '{}'",
        top_commands_words(meta)
    );
    for sub in &meta.subs {
        let mut cond = format!("__fish_seen_subcommand_from {}", sub.name);
        for alias in &sub.aliases {
            let _ = write!(cond, " {alias}");
        }
        if !sub.subs.is_empty() {
            let sub_names = subcommand_words(meta, &sub.name);
            let _ = writeln!(
                out,
                "complete -c vcrypt -n '{cond}; and not __fish_seen_subcommand_from {sub_names}' -f -a '{sub_names}'"
            );
        }
    }

    let _ = writeln!(
        out,
        "complete -c vcrypt -s f -l format -x -a '{formats}'\n\
         complete -c vcrypt -l cipher -x -a '{ciphers}'\n\
         complete -c vcrypt -s r -l to -x -a '(__vcrypt_dyn contacts)'\n\
         complete -c vcrypt -s g -l list -x -a '(__vcrypt_dyn lists)'\n\
         complete -c vcrypt -l group -x -a '(__vcrypt_dyn lists)'\n\
         complete -c vcrypt -l db -r -F\n\
         complete -c vcrypt -s i -l identity -r -F\n\
         complete -c vcrypt -s o -l output -r -F\n\
         complete -c vcrypt -l recovery-key-file -r -F\n\
         complete -c vcrypt -n '__fish_seen_subcommand_from completion' -f -a '{shells}'\n\
         complete -c vcrypt -n '__fish_seen_subcommand_from key; and __fish_seen_subcommand_from generate' -f -a '{key_kinds}'\n\
         complete -c vcrypt -n '__fish_seen_subcommand_from key; and __fish_seen_subcommand_from show remove rm rename' -f -a '(__vcrypt_dyn contacts)'\n\
         complete -c vcrypt -n '__fish_seen_subcommand_from key; and __fish_seen_subcommand_from refresh' -f -a '(__vcrypt_dyn forge-accounts)'\n\
         complete -c vcrypt -n '__fish_seen_subcommand_from list group; and __fish_seen_subcommand_from show delete rename resolve add remove rm' -f -a '(__vcrypt_dyn lists)'\n\
         complete -c vcrypt -n '__fish_seen_subcommand_from list group; and __fish_seen_subcommand_from remove rm' -f -a '(__vcrypt_dyn_members)'\n\
         complete -c vcrypt -n '__fish_seen_subcommand_from theme; and __fish_seen_subcommand_from set' -f -a 'plain light dark custom'"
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
    let key_subs = ps_array(&subcommand_words(meta, "key"));
    let list_subs = ps_array(&subcommand_words(meta, "list"));
    let zip_subs = ps_array(&subcommand_words(meta, "zip"));
    let theme_subs = ps_array(&subcommand_words(meta, "theme"));
    let format_arr = ps_array(formats);
    let cipher_arr = ps_array(ciphers);
    let shell_arr = ps_array(shells);
    let kind_arr = ps_array(key_kinds);
    let root_flags = ps_array(&meta.flags.join(" "));

    format!(
        r#"# PowerShell completion for vcrypt (native Register-ArgumentCompleter)
Register-ArgumentCompleter -Native -CommandName vcrypt -ScriptBlock {{
    param($wordToComplete, $commandAst, $cursorPosition)

    $elements = @($commandAst.CommandElements | ForEach-Object {{ $_.ToString() }})
    $dbArgs = @()
    $pos = @()
    $expectVal = $false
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
        if ($tok -in @('-f','--format','--cipher','--chunk-size','--mime','-r','--to','-g','--list','--group','--recovery-key-file','-o','--output','-i','--identity','--name','--search','--key','--text','--background')) {{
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
    }}

    $cmd = if ($pos.Count -ge 1) {{ $pos[0] }} else {{ '' }}
    if ($cmd -eq 'group') {{ $cmd = 'list' }}
    $sub = if ($pos.Count -ge 2) {{ $pos[1] }} else {{ '' }}
    if ($cmd -in @('key','list') -and $sub -eq 'ls') {{ $sub = 'list' }}
    if ($cmd -in @('key','list') -and $sub -eq 'rm') {{ $sub = 'remove' }}

    if (-not $cmd) {{
        if ($wordToComplete.StartsWith('-')) {{
            & $emit {root_flags}
        }} else {{
            & $emit {top_cmds}
        }}
        return
    }}

    switch ($cmd) {{
        'zip' {{
            if (-not $sub) {{ & $emit {zip_subs} }}
        }}
        'key' {{
            if (-not $sub) {{ & $emit {key_subs}; return }}
            switch ($sub) {{
                {{ $_ -in @('show','remove','rename') }} {{ & $dyn 'contacts' @() }}
                'refresh' {{ & $dyn 'forge-accounts' @() }}
                'generate' {{ & $emit {kind_arr} }}
                'self' {{ & $emit @('set','show','clear') }}
            }}
        }}
        'list' {{
            if (-not $sub) {{ & $emit {list_subs}; return }}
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
        'completion' {{ & $emit {shell_arr} }}
        'theme' {{
            if (-not $sub) {{ & $emit {theme_subs} }}
            elseif ($sub -eq 'set') {{ & $emit @('plain','light','dark','custom') }}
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

fn generate_nushell(
    meta: &CmdMeta,
    formats: &str,
    ciphers: &str,
    shells: &str,
    key_kinds: &str,
) -> String {
    let top_list = nu_list(&top_commands_words(meta));
    let fmt_list = nu_list(formats);
    let cipher_list = nu_list(ciphers);
    let shell_list = nu_list(shells);
    let kind_list = nu_list(key_kinds);

    format!(
        r#"# Nushell completion for vcrypt

def "nu-complete vcrypt subcommands" [] {{
    {top_list}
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

def "nu-complete vcrypt contacts" [context: string] {{
    let db = ($context | parse --regex '--db(?:=|\s+)(\S+)' | get -i 0.capture0)
    if ($db | is-empty) {{
        ^vcrypt __complete contacts -- "" | lines
    }} else {{
        ^vcrypt __complete contacts --db $db -- "" | lines
    }}
}}

def "nu-complete vcrypt forge-accounts" [context: string] {{
    let db = ($context | parse --regex '--db(?:=|\s+)(\S+)' | get -i 0.capture0)
    if ($db | is-empty) {{
        ^vcrypt __complete forge-accounts -- "" | lines
    }} else {{
        ^vcrypt __complete forge-accounts --db $db -- "" | lines
    }}
}}

def "nu-complete vcrypt lists" [context: string] {{
    let db = ($context | parse --regex '--db(?:=|\s+)(\S+)' | get -i 0.capture0)
    if ($db | is-empty) {{
        ^vcrypt __complete lists -- "" | lines
    }} else {{
        ^vcrypt __complete lists --db $db -- "" | lines
    }}
}}

export extern "vcrypt" [
    subcommand?: string@"nu-complete vcrypt subcommands"
    --quiet(-q)
    --no-progress
    --db: path
    --help(-h)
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
    --passphrase(-p)
    --add-recovery-key
    --recovery-key-file: path
    --armor(-a)
    --no-self
    --pqc-only
    --no-pq-warn
    --output(-o): path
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
]

export extern "vcrypt key generate" [
    kind?: string@"nu-complete vcrypt key-kinds"
    --classic
    --pqc-only
    --no-pq-warn
    --output(-o): path
]

export extern "vcrypt key refresh" [
    account: string@"nu-complete vcrypt forge-accounts"
]

export extern "vcrypt completion" [
    shell: string@"nu-complete vcrypt shells"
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
