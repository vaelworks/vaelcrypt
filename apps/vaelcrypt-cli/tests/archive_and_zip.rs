//! Archive (`--flat` and tree), extract, and `zip create` CLI integration tests.

#![cfg(target_os = "linux")]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use tempfile::TempDir;

#[cfg(unix)]
fn private_dir() -> TempDir {
    use std::os::unix::fs::PermissionsExt as _;
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .expect("HOME must be set for private archive tests");
    let dir = tempfile::Builder::new()
        .prefix(".vaelcrypt-cli-test-")
        .tempdir_in(home)
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

#[cfg(not(unix))]
fn private_dir() -> TempDir {
    TempDir::new().unwrap()
}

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

fn gen_pq(home: &Path, dir: &Path) -> (PathBuf, String) {
    let id = dir.join("id.key");
    let out = run_vcrypt(
        home,
        &["key", "generate", "age", "-o", id.to_str().unwrap()],
    );
    assert!(out.status.success());
    (id, String::from_utf8(out.stdout).unwrap().trim().to_owned())
}

#[test]
fn archive_tree_flat_and_extract_roundtrip() {
    let tmp = private_dir();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let (id, pubkey) = gen_pq(&home, tmp.path());

    let tree = tmp.path().join("tree");
    fs::create_dir_all(tree.join("sub")).unwrap();
    fs::write(tree.join("sub/one.txt"), b"one").unwrap();
    let extra = tmp.path().join("two.txt");
    fs::write(&extra, b"two").unwrap();

    // Default .tar.zst.vcrypt tree archive + extract
    let vcrypt_arc = tmp.path().join("backup.tar.zst.vcrypt");
    let arc_res = run_vcrypt(
        &home,
        &[
            "archive",
            "--no-self",
            "--to",
            &pubkey,
            "-o",
            vcrypt_arc.to_str().unwrap(),
            tree.to_str().unwrap(),
            extra.to_str().unwrap(),
        ],
    );
    assert!(
        arc_res.status.success(),
        "{}",
        String::from_utf8_lossy(&arc_res.stderr)
    );

    let extracted = tmp.path().join("out-tree");
    let ext_res = run_vcrypt(
        &home,
        &[
            "extract",
            "-i",
            id.to_str().unwrap(),
            "-o",
            extracted.to_str().unwrap(),
            vcrypt_arc.to_str().unwrap(),
        ],
    );
    assert!(
        ext_res.status.success(),
        "{}",
        String::from_utf8_lossy(&ext_res.stderr)
    );
    assert_eq!(
        fs::read(extracted.join("tree/sub/one.txt")).unwrap(),
        b"one"
    );
    assert_eq!(fs::read(extracted.join("two.txt")).unwrap(), b"two");

    // --flat with --format age
    let flat_age = tmp.path().join("flat.tar.zst.age");
    let flat_res = run_vcrypt(
        &home,
        &[
            "archive",
            "--flat",
            "--format",
            "age",
            "--no-self",
            "--to",
            &pubkey,
            "-o",
            flat_age.to_str().unwrap(),
            tree.join("sub/one.txt").to_str().unwrap(),
            extra.to_str().unwrap(),
        ],
    );
    assert!(
        flat_res.status.success(),
        "{}",
        String::from_utf8_lossy(&flat_res.stderr)
    );

    let extracted_flat = tmp.path().join("out-flat");
    let ext_flat = run_vcrypt(
        &home,
        &[
            "extract",
            "-i",
            id.to_str().unwrap(),
            "-o",
            extracted_flat.to_str().unwrap(),
            flat_age.to_str().unwrap(),
        ],
    );
    assert!(ext_flat.status.success());
    assert_eq!(fs::read(extracted_flat.join("one.txt")).unwrap(), b"one");
    assert_eq!(fs::read(extracted_flat.join("two.txt")).unwrap(), b"two");
}

#[test]
fn zip_create_writes_archive_and_password_age() {
    let tmp = private_dir();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let (id, pubkey) = gen_pq(&home, tmp.path());

    let f1 = tmp.path().join("alpha.txt");
    fs::write(&f1, b"zip-payload-alpha").unwrap();

    let zip_dir = tmp.path().join("handoff");
    let out = run_vcrypt(
        &home,
        &[
            "zip",
            "create",
            "--no-self",
            "--to",
            &pubkey,
            "-o",
            zip_dir.to_str().unwrap(),
            f1.to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(zip_dir.join("archive.zip").is_file());
    assert!(zip_dir.join("password.age").is_file());

    // Decrypt password.age with vcrypt and test archive.zip with 7z if present.
    let pw_file = tmp.path().join("pw.txt");
    let dec = run_vcrypt(
        &home,
        &[
            "decrypt",
            "-i",
            id.to_str().unwrap(),
            "-o",
            pw_file.to_str().unwrap(),
            zip_dir.join("password.age").to_str().unwrap(),
        ],
    );
    assert!(dec.status.success());
    let pw_text = fs::read_to_string(&pw_file).unwrap();
    let pw = pw_text
        .lines()
        .find_map(|line| line.strip_prefix("password:"))
        .expect("missing password line");

    if let Ok(mut child) = Command::new("7z")
        .args([
            "t",
            "-bd",
            "--",
            zip_dir.join("archive.zip").to_str().unwrap(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        use std::io::Write as _;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{pw}\n").as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }
}
