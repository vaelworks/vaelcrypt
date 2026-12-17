//! Dynamic tab completion and shell script generation tests.

use std::{
    fs,
    io::Write as _,
    path::Path,
    process::{Command, Stdio},
};

use tempfile::TempDir;

const VCRYPT: &str = env!("CARGO_BIN_EXE_vcrypt");

fn run_vcrypt(home: &Path, args: &[&str]) -> std::process::Output {
    Command::new(VCRYPT)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("HOME", home)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn all_shells_generate_cleanly_and_powershell_avoids_invoke_expression() {
    let tmp = TempDir::new().unwrap();
    for shell in ["bash", "zsh", "fish", "powershell", "nushell"] {
        let out = run_vcrypt(tmp.path(), &["completion", shell]);
        assert!(out.status.success(), "completion {shell} failed");
        let script = String::from_utf8(out.stdout).unwrap();
        assert!(!script.is_empty(), "{shell} completion script is empty");
        assert!(
            script.contains("__complete"),
            "{shell} script should invoke __complete"
        );
        assert!(
            !script.contains("self-cmd"),
            "{shell} script leaked `self-cmd`"
        );
        assert!(
            script.contains("self"),
            "{shell} script missing `self` subcommand"
        );
        for required in [
            "encrypt",
            "decrypt",
            "inspect",
            "export-age",
            "archive",
            "extract",
            "zip",
            "key",
            "list",
            "group",
            "completion",
            "theme",
        ] {
            assert!(
                script.contains(required),
                "{shell} completion missing `{required}`"
            );
        }
        let flag_prefix = if shell == "fish" { "-l " } else { "--" };
        for flag in [
            "text",
            "background",
            "json",
            "preview",
            "quiet",
            "no-progress",
            "db",
            "pqc-only",
            "no-pq-warn",
        ] {
            let expected = format!("{flag_prefix}{flag}");
            assert!(
                script.contains(&expected),
                "{shell} completion missing `{expected}`"
            );
        }
        if shell == "powershell" {
            assert!(script.contains("Register-ArgumentCompleter"));
            assert!(!script.contains("Invoke-Expression"));
            assert!(!script.contains(" iex "));
            assert!(!script.contains("\niex "));
        }
        if shell == "nushell" {
            assert!(script.contains("get -o"));
            assert!(!script.contains("get -i"));
        }
        if shell == "fish" {
            assert!(script.contains("__fish_seen_subcommand_from"));
            assert!(script.contains("__vcrypt_pos_eq 2"));
            assert!(script.contains("__vcrypt_pos_ge 3"));
            assert!(!script.contains("complete -c vcrypt -s f -l format"));
        }
        if shell == "bash"
            && Command::new("bash")
                .arg("--version")
                .output()
                .is_ok_and(|out| out.status.success())
        {
            let mut child = Command::new("bash")
                .arg("-n")
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(script.as_bytes())
                .unwrap();
            let check = child.wait_with_output().unwrap();
            assert!(
                check.status.success(),
                "bash -n syntax error: {}",
                String::from_utf8_lossy(&check.stderr)
            );
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn internal_complete_returns_readonly_candidates_and_never_creates_missing_db() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    // Missing DB: returns empty, exits 0, and creates nothing.
    let missing_db = tmp.path().join("nonexistent/keybook.sqlite3");
    let empty_out = run_vcrypt(
        &home,
        &[
            "__complete",
            "contacts",
            "--db",
            missing_db.to_str().unwrap(),
            "--",
            "a",
        ],
    );
    assert!(empty_out.status.success());
    assert_eq!(empty_out.stdout, b"");
    assert!(!missing_db.exists());
    assert!(!missing_db.parent().unwrap().exists());

    // Populate an explicit DB in a private 0700 dir and query contacts, lists, and list-members.
    let db_dir = tmp.path().join("private-kb");
    fs::create_dir_all(&db_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&db_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let db_dir = db_dir.canonicalize().unwrap();
    let db = db_dir.join("comp.sqlite3");
    let db_str = db.to_str().unwrap();
    let pubkey = if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        let key_path = tmp.path().join("k1.key");
        let gen_out = run_vcrypt(
            &home,
            &["key", "generate", "age", "-o", key_path.to_str().unwrap()],
        );
        assert!(gen_out.status.success());
        String::from_utf8(gen_out.stdout).unwrap().trim().to_owned()
    } else {
        vaelcrypt::generate_key(vaelcrypt::KeyGenKind::AgePq)
            .unwrap()
            .public
            .as_str()
            .to_owned()
    };

    assert!(
        run_vcrypt(&home, &["--db", db_str, "key", "add", "alice", &pubkey])
            .status
            .success()
    );
    assert!(
        run_vcrypt(&home, &["--db", db_str, "key", "add", "alex", &pubkey])
            .status
            .success()
    );
    assert!(
        run_vcrypt(&home, &["--db", db_str, "key", "add", "bob", &pubkey])
            .status
            .success()
    );
    assert!(
        run_vcrypt(&home, &["--db", db_str, "list", "create", "eng"])
            .status
            .success()
    );
    assert!(
        run_vcrypt(&home, &["--db", db_str, "list", "create", "ops"])
            .status
            .success()
    );
    assert!(
        run_vcrypt(
            &home,
            &["--db", db_str, "list", "add", "eng", "alice", "@ops"]
        )
        .status
        .success()
    );

    let contacts = run_vcrypt(
        &home,
        &["__complete", "contacts", "--db", db_str, "--", "al"],
    );
    assert!(contacts.status.success());
    assert_eq!(String::from_utf8(contacts.stdout).unwrap(), "alex\nalice\n");

    let lists = run_vcrypt(&home, &["__complete", "lists", "--db", db_str, "--", "e"]);
    assert!(lists.status.success());
    assert_eq!(String::from_utf8(lists.stdout).unwrap(), "eng\n");

    let members = run_vcrypt(
        &home,
        &[
            "__complete",
            "list-members",
            "--db",
            db_str,
            "--list",
            "eng",
            "--",
            "",
        ],
    );
    assert!(members.status.success());
    let members_str = String::from_utf8(members.stdout).unwrap();
    assert_eq!(members_str, "@ops\nalice\n");

    let shells = run_vcrypt(&home, &["__complete", "shells", "--", "p"]);
    assert!(shells.status.success());
    assert_eq!(String::from_utf8(shells.stdout).unwrap(), "powershell\n");

    let kinds = run_vcrypt(&home, &["__complete", "key-kinds", "--", ""]);
    assert!(kinds.status.success());
    assert_eq!(
        String::from_utf8(kinds.stdout).unwrap(),
        "age\nssh-ed25519\n"
    );

    // Path with spaces for --db works safely.
    let spaced_dir = tmp.path().join("dir with spaces");
    fs::create_dir_all(&spaced_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&spaced_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let spaced_dir = spaced_dir.canonicalize().unwrap();
    let spaced_db = spaced_dir.join("spaced keybook.sqlite3");
    let spaced_db_str = spaced_db.to_str().unwrap();
    assert!(
        run_vcrypt(
            &home,
            &["--db", spaced_db_str, "key", "add", "zoe", &pubkey]
        )
        .status
        .success()
    );
    let spaced_contacts = run_vcrypt(
        &home,
        &["__complete", "contacts", "--db", spaced_db_str, "--", "z"],
    );
    assert!(spaced_contacts.status.success());
    assert_eq!(String::from_utf8(spaced_contacts.stdout).unwrap(), "zoe\n");
}
