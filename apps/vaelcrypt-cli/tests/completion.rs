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
        if shell == "powershell" {
            assert!(script.contains("Register-ArgumentCompleter"));
            assert!(!script.contains("Invoke-Expression"));
            assert!(!script.contains(" iex "));
            assert!(!script.contains("\niex "));
        }
        if shell == "bash" && Command::new("bash").arg("--version").output().is_ok() {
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
    let db = db_dir.join("comp.sqlite3");
    let db_str = db.to_str().unwrap();
    let key_path = tmp.path().join("k1.key");
    let gen_out = run_vcrypt(
        &home,
        &["key", "generate", "age", "-o", key_path.to_str().unwrap()],
    );
    assert!(gen_out.status.success());
    let pubkey = String::from_utf8(gen_out.stdout).unwrap().trim().to_owned();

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
}
