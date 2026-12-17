//! End-to-end CLI workflows: .vcrypt v1, .age interop, recovery keys, keybook CRUD, lists, and `OsString` paths.

use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use tempfile::TempDir;

const VCRYPT: &str = env!("CARGO_BIN_EXE_vcrypt");

fn clean_env(home: &Path) -> Vec<(&'static str, PathBuf)> {
    vec![
        ("XDG_CONFIG_HOME", home.join("config")),
        ("XDG_DATA_HOME", home.join("data")),
        ("HOME", home.to_path_buf()),
    ]
}

fn run_vcrypt(home: &Path, args: &[&str]) -> std::process::Output {
    let mut cmd = Command::new(VCRYPT);
    for (k, v) in clean_env(home) {
        cmd.env(k, v);
    }
    cmd.args(args).output().unwrap()
}

fn generate_identity(
    home: &Path,
    dir: &Path,
    name: &str,
    kind: vaelcrypt::KeyGenKind,
    cli_args: &[&str],
) -> (PathBuf, String) {
    let id_path = dir.join(name);
    let mut args = vec!["key", "generate"];
    args.extend_from_slice(cli_args);
    args.push("-o");
    args.push(id_path.to_str().unwrap());
    let out = run_vcrypt(home, &args);
    if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        assert!(
            out.status.success(),
            "key generate failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let pubkey = String::from_utf8(out.stdout).unwrap().trim().to_owned();
        (id_path, pubkey)
    } else {
        assert!(
            !out.status.success(),
            "expected key generate -o to fail closed when PRIVATE_OUTPUT_AVAILABLE is false"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("VCRYPT_E_PRIVATE_OUTPUT_UNSUPPORTED"),
            "expected VCRYPT_E_PRIVATE_OUTPUT_UNSUPPORTED in stderr, got: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!id_path.exists());
        let generated = vaelcrypt::generate_key(kind).unwrap();
        let mut bytes = generated.private_pem_or_bech32.expose().to_vec();
        if !bytes.ends_with(b"\n") {
            bytes.push(b'\n');
        }
        fs::write(&id_path, &bytes).unwrap();
        (id_path, generated.public.as_str().to_owned())
    }
}

fn generate_pq_identity(home: &Path, dir: &Path, name: &str) -> (PathBuf, String) {
    let (id_path, pubkey) =
        generate_identity(home, dir, name, vaelcrypt::KeyGenKind::AgePq, &["age"]);
    assert!(pubkey.starts_with("age1pq1"));
    (id_path, pubkey)
}

fn generate_classic_identity(home: &Path, dir: &Path, name: &str) -> (PathBuf, String) {
    let (id_path, pubkey) = generate_identity(
        home,
        dir,
        name,
        vaelcrypt::KeyGenKind::AgeClassic,
        &["age", "--classic", "--no-pq-warn"],
    );
    assert!(pubkey.starts_with("age1") && !pubkey.starts_with("age1pq1"));
    (id_path, pubkey)
}

#[test]
#[allow(clippy::too_many_lines)]
fn default_vcrypt_encrypt_inspect_decrypt_and_export_age_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let (alice_id, alice_pub) = generate_pq_identity(&home, tmp.path(), "alice.key");
    let (bob_id, bob_pub) = generate_pq_identity(&home, tmp.path(), "bob.key");

    let plain = tmp.path().join("report.bin");
    let payload = b"vaelcrypt alpha0 roundtrip payload \x00\xff\xfe".repeat(128);
    fs::write(&plain, &payload).unwrap();

    // Default encrypt creates <INPUT>.vcrypt with --public-metadata and --add-recovery-key.
    let enc = run_vcrypt(
        &home,
        &[
            "encrypt",
            "--no-self",
            "--public-metadata",
            "--mime",
            "application/octet-stream",
            "--to",
            &alice_pub,
            "--add-recovery-key",
            plain.to_str().unwrap(),
        ],
    );
    assert!(
        enc.status.success(),
        "encrypt failed: {}",
        String::from_utf8_lossy(&enc.stderr)
    );
    let enc_stderr = String::from_utf8(enc.stderr).unwrap();
    let rec_line = enc_stderr
        .lines()
        .find(|line| line.contains("VCR1"))
        .expect("expected generated VCR1 recovery key on stderr");
    let recovery_key = rec_line
        .split_whitespace()
        .find(|tok| tok.starts_with("VCR1"))
        .unwrap()
        .to_owned();

    let vcrypt_path = tmp.path().join("report.bin.vcrypt");
    assert!(vcrypt_path.is_file());

    // Keyless inspect (--json)
    let insp = run_vcrypt(&home, &["inspect", "--json", vcrypt_path.to_str().unwrap()]);
    assert!(insp.status.success());
    let json: serde_json::Value = serde_json::from_slice(&insp.stdout).unwrap();
    assert_eq!(json["format"], "vcrypt-v1");
    assert_eq!(json["pqc_assessment"], "post-quantum");
    assert_eq!(json["slot_count"], 2);
    assert_eq!(json["public_metadata"]["unverified"], true);
    assert_eq!(
        json["public_metadata"]["mime_type"],
        "application/octet-stream"
    );

    // Decrypt using recovery key file
    let rk_file = tmp.path().join("recovery.txt");
    fs::write(&rk_file, format!("{recovery_key}\n")).unwrap();
    let dec_rk = tmp.path().join("from-recovery.bin");
    let dec = run_vcrypt(
        &home,
        &[
            "decrypt",
            "--recovery-key-file",
            rk_file.to_str().unwrap(),
            "-o",
            dec_rk.to_str().unwrap(),
            vcrypt_path.to_str().unwrap(),
        ],
    );
    if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        assert!(
            dec.status.success(),
            "decrypt with recovery key failed: {}",
            String::from_utf8_lossy(&dec.stderr)
        );
        assert_eq!(fs::read(&dec_rk).unwrap(), payload);
    } else {
        assert!(!dec.status.success());
        assert!(
            String::from_utf8_lossy(&dec.stderr).contains("VCRYPT_E_PRIVATE_OUTPUT_UNSUPPORTED")
        );
        assert!(!dec_rk.exists());
        let dec_stdout = run_vcrypt(
            &home,
            &[
                "decrypt",
                "--recovery-key-file",
                rk_file.to_str().unwrap(),
                "-o",
                "-",
                vcrypt_path.to_str().unwrap(),
            ],
        );
        assert!(
            dec_stdout.status.success(),
            "decrypt -o - with recovery key failed: {}",
            String::from_utf8_lossy(&dec_stdout.stderr)
        );
        assert_eq!(dec_stdout.stdout, payload);
    }

    // Default decrypt strips .vcrypt suffix (to non-existing path)
    fs::remove_file(&plain).unwrap();
    let dec_default = run_vcrypt(
        &home,
        &[
            "decrypt",
            "-i",
            alice_id.to_str().unwrap(),
            vcrypt_path.to_str().unwrap(),
        ],
    );
    if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        assert!(dec_default.status.success());
        assert_eq!(fs::read(&plain).unwrap(), payload);
    } else {
        assert!(!dec_default.status.success());
        assert!(
            String::from_utf8_lossy(&dec_default.stderr)
                .contains("VCRYPT_E_PRIVATE_OUTPUT_UNSUPPORTED")
        );
        assert!(!plain.exists());
        let dec_stdout = run_vcrypt(
            &home,
            &[
                "decrypt",
                "-i",
                alice_id.to_str().unwrap(),
                "-o",
                "-",
                vcrypt_path.to_str().unwrap(),
            ],
        );
        assert!(dec_stdout.status.success());
        assert_eq!(dec_stdout.stdout, payload);
    }

    // Export .vcrypt v1 directly to .age for Bob
    let exported = tmp.path().join("for-bob.age");
    let exp = run_vcrypt(
        &home,
        &[
            "export-age",
            "-i",
            alice_id.to_str().unwrap(),
            "--no-self",
            "--to",
            &bob_pub,
            "-a",
            "-o",
            exported.to_str().unwrap(),
            vcrypt_path.to_str().unwrap(),
        ],
    );
    assert!(
        exp.status.success(),
        "export-age failed: {}",
        String::from_utf8_lossy(&exp.stderr)
    );
    assert!(
        fs::read_to_string(&exported)
            .unwrap()
            .starts_with("-----BEGIN AGE ENCRYPTED FILE-----")
    );

    // Decrypt exported .age with Bob's key
    let bob_out = tmp.path().join("bob-plain.bin");
    let dec_bob = run_vcrypt(
        &home,
        &[
            "decrypt",
            "-i",
            bob_id.to_str().unwrap(),
            "-o",
            bob_out.to_str().unwrap(),
            exported.to_str().unwrap(),
        ],
    );
    if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        assert!(dec_bob.status.success());
        assert_eq!(fs::read(&bob_out).unwrap(), payload);
    } else {
        assert!(!dec_bob.status.success());
        assert!(
            String::from_utf8_lossy(&dec_bob.stderr)
                .contains("VCRYPT_E_PRIVATE_OUTPUT_UNSUPPORTED")
        );
        assert!(!bob_out.exists());
        let dec_bob_stdout = run_vcrypt(
            &home,
            &[
                "decrypt",
                "-i",
                bob_id.to_str().unwrap(),
                "-o",
                "-",
                exported.to_str().unwrap(),
            ],
        );
        assert!(dec_bob_stdout.status.success());
        assert_eq!(dec_bob_stdout.stdout, payload);
    }
}

#[test]
fn format_age_armored_and_binary_interop_with_system_age() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    // Generate a classical X25519 key for stock `age` interop.
    let (id_path, pubkey) = generate_classic_identity(&home, tmp.path(), "classic.key");

    let plain = tmp.path().join("msg.txt");
    fs::write(&plain, b"hello stock age").unwrap();

    // Default output with --format age --armor is still <INPUT>.age
    let enc = run_vcrypt(
        &home,
        &[
            "encrypt",
            "--format",
            "age",
            "--armor",
            "--no-self",
            "--no-pq-warn",
            "--to",
            &pubkey,
            plain.to_str().unwrap(),
        ],
    );
    assert!(enc.status.success());
    let age_path = tmp.path().join("msg.txt.age");
    assert!(age_path.is_file());

    // Decrypt using system `age` binary if installed
    if let Ok(age_out) = Command::new("age")
        .args([
            "--decrypt",
            "-i",
            id_path.to_str().unwrap(),
            age_path.to_str().unwrap(),
        ])
        .output()
    {
        assert!(age_out.status.success());
        assert_eq!(age_out.stdout, b"hello stock age");
    }

    // Encrypt with system `age`, decrypt with `vcrypt`
    if Command::new("age").arg("--version").output().is_ok() {
        let sys_age_file = tmp.path().join("from-age.age");
        let sys_enc = Command::new("age")
            .args([
                "-r",
                &pubkey,
                "-o",
                sys_age_file.to_str().unwrap(),
                plain.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(sys_enc.status.success());

        if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
            let vcrypt_dec = tmp.path().join("from-age.txt");
            let dec = run_vcrypt(
                &home,
                &[
                    "decrypt",
                    "--no-pq-warn",
                    "-i",
                    id_path.to_str().unwrap(),
                    "-o",
                    vcrypt_dec.to_str().unwrap(),
                    sys_age_file.to_str().unwrap(),
                ],
            );
            assert!(dec.status.success());
            assert_eq!(fs::read(&vcrypt_dec).unwrap(), b"hello stock age");
        } else {
            let dec = run_vcrypt(
                &home,
                &[
                    "decrypt",
                    "--no-pq-warn",
                    "-i",
                    id_path.to_str().unwrap(),
                    "-o",
                    "-",
                    sys_age_file.to_str().unwrap(),
                ],
            );
            assert!(dec.status.success());
            assert_eq!(dec.stdout, b"hello stock age");
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn key_and_list_crud_and_resolve_with_group_alias() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let db = tmp.path().canonicalize().unwrap().join("keybook.sqlite3");
    let db_str = db.to_str().unwrap();

    let (_, alice_pq) = generate_pq_identity(&home, tmp.path(), "alice.key");
    let (_, alice_pq_2) = generate_pq_identity(&home, tmp.path(), "alice2.key");
    let (_, bob_classic) = generate_classic_identity(&home, tmp.path(), "bob.key");

    // Positional add + --append + --name form
    assert!(
        run_vcrypt(&home, &["--db", db_str, "key", "add", "alice", &alice_pq])
            .status
            .success()
    );
    assert!(
        run_vcrypt(
            &home,
            &[
                "--db",
                db_str,
                "key",
                "add",
                "alice",
                &alice_pq_2,
                "--append"
            ]
        )
        .status
        .success()
    );
    assert!(
        run_vcrypt(
            &home,
            &["--db", db_str, "key", "add", "--name", "bob", &bob_classic]
        )
        .status
        .success()
    );

    // key show --json
    let show = run_vcrypt(&home, &["--db", db_str, "key", "show", "--json", "alice"]);
    assert!(show.status.success());
    let show_json: serde_json::Value = serde_json::from_slice(&show.stdout).unwrap();
    assert_eq!(show_json["name"], "alice");
    assert_eq!(show_json["keys"].as_array().unwrap().len(), 2);
    let fp2 = show_json["keys"][1]["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();

    // Remove one key by fingerprint (--yes)
    assert!(
        run_vcrypt(
            &home,
            &[
                "--db", db_str, "key", "remove", "alice", "--key", &fp2, "--yes"
            ]
        )
        .status
        .success()
    );

    // key rename + list alias `group`
    assert!(
        run_vcrypt(
            &home,
            &["--db", db_str, "key", "rename", "alice", "alice-renamed"]
        )
        .status
        .success()
    );
    assert!(
        run_vcrypt(&home, &["--db", db_str, "group", "create", "core"])
            .status
            .success()
    );
    assert!(
        run_vcrypt(&home, &["--db", db_str, "list", "create", "eng"])
            .status
            .success()
    );
    assert!(
        run_vcrypt(
            &home,
            &["--db", db_str, "list", "add", "core", "alice-renamed"]
        )
        .status
        .success()
    );
    assert!(
        run_vcrypt(
            &home,
            &["--db", db_str, "list", "add", "eng", "@core", "bob"]
        )
        .status
        .success()
    );

    // list resolve --json
    let resolved = run_vcrypt(&home, &["--db", db_str, "list", "resolve", "--json", "eng"]);
    assert!(resolved.status.success());
    let res_json: serde_json::Value = serde_json::from_slice(&resolved.stdout).unwrap();
    assert_eq!(res_json["pqc_assessment"], "mixed-classical");
    assert_eq!(res_json["recipients"].as_array().unwrap().len(), 2);

    // list rename + variadic remove + delete
    assert!(
        run_vcrypt(
            &home,
            &["--db", db_str, "list", "rename", "eng", "platform"]
        )
        .status
        .success()
    );
    assert!(
        run_vcrypt(
            &home,
            &["--db", db_str, "list", "remove", "platform", "@core", "bob"]
        )
        .status
        .success()
    );
    let list_show = run_vcrypt(
        &home,
        &["--db", db_str, "list", "show", "--json", "platform"],
    );
    assert!(list_show.status.success());
    let ls_json: serde_json::Value = serde_json::from_slice(&list_show.stdout).unwrap();
    assert_eq!(ls_json["members"].as_array().unwrap().len(), 0);

    assert!(
        run_vcrypt(&home, &["--db", db_str, "list", "delete", "platform"])
            .status
            .success()
    );
    assert!(
        run_vcrypt(&home, &["--db", db_str, "key", "rm", "bob", "--yes"])
            .status
            .success()
    );
}

#[test]
fn stdin_stdout_and_non_utf8_osstring_paths_work() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let (id_path, pubkey) = generate_pq_identity(&home, tmp.path(), "id.key");

    // Stdin -> stdout -> stdin -> file
    let mut enc = Command::new(VCRYPT);
    for (k, v) in clean_env(&home) {
        enc.env(k, v);
    }
    let mut child = enc
        .args(["encrypt", "--no-self", "--to", &pubkey, "-o", "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"piped-data")
        .unwrap();
    let enc_out = child.wait_with_output().unwrap();
    assert!(enc_out.status.success());

    let mut dec = Command::new(VCRYPT);
    for (k, v) in clean_env(&home) {
        dec.env(k, v);
    }
    let mut dec_child = dec
        .args(["decrypt", "-i", id_path.to_str().unwrap(), "-o", "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    dec_child
        .stdin
        .take()
        .unwrap()
        .write_all(&enc_out.stdout)
        .unwrap();
    let dec_out = dec_child.wait_with_output().unwrap();
    assert!(dec_out.status.success());
    assert_eq!(dec_out.stdout, b"piped-data");

    #[cfg(target_os = "linux")]
    {
        use std::{ffi::OsString, os::unix::ffi::OsStringExt};

        let bad_utf8_name = OsString::from_vec(b"file-\xff-name.bin".to_vec());
        let bad_path = tmp.path().join(bad_utf8_name);
        fs::write(&bad_path, b"non-utf8 path bytes").unwrap();

        let mut enc_cmd = Command::new(VCRYPT);
        for (k, v) in clean_env(&home) {
            enc_cmd.env(k, v);
        }
        let enc_status = enc_cmd
            .arg("encrypt")
            .arg("--no-self")
            .arg("--to")
            .arg(&pubkey)
            .arg(&bad_path)
            .status()
            .unwrap();
        assert!(enc_status.success());

        let mut expected_vcrypt = bad_path.as_os_str().to_os_string();
        expected_vcrypt.push(".vcrypt");
        let expected_vcrypt = PathBuf::from(expected_vcrypt);
        assert!(expected_vcrypt.is_file());

        fs::remove_file(&bad_path).unwrap();
        let mut dec_cmd = Command::new(VCRYPT);
        for (k, v) in clean_env(&home) {
            dec_cmd.env(k, v);
        }
        let dec_status = dec_cmd
            .arg("decrypt")
            .arg("-i")
            .arg(&id_path)
            .arg(&expected_vcrypt)
            .status()
            .unwrap();
        assert!(dec_status.success());
        assert_eq!(fs::read(&bad_path).unwrap(), b"non-utf8 path bytes");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn key_self_lifecycle_works() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let (self_id, self_pub) = generate_pq_identity(&home, tmp.path(), "self.key");
    let (_peer_id, peer_pub) = generate_pq_identity(&home, tmp.path(), "peer.key");

    // Initially unconfigured
    let show0 = run_vcrypt(&home, &["key", "self", "show"]);
    assert!(show0.status.success());
    assert!(
        String::from_utf8(show0.stdout)
            .unwrap()
            .contains("No own public key configured.")
    );

    // Set, show, encrypt (self included automatically), decrypt with self identity, clear
    let set = run_vcrypt(&home, &["key", "self", "set", &self_pub]);
    assert!(set.status.success());
    let show1 = run_vcrypt(&home, &["key", "self", "show"]);
    assert!(show1.status.success());
    assert_eq!(String::from_utf8(show1.stdout).unwrap().trim(), self_pub);

    let plain = tmp.path().join("self-msg.txt");
    fs::write(&plain, b"self-inclusion works").unwrap();
    let sealed = tmp.path().join("self-msg.vcrypt");
    let enc = run_vcrypt(
        &home,
        &[
            "encrypt",
            "--to",
            &peer_pub,
            "-o",
            sealed.to_str().unwrap(),
            plain.to_str().unwrap(),
        ],
    );
    assert!(enc.status.success());

    let recovered = tmp.path().join("self-msg.out");
    let dec = run_vcrypt(
        &home,
        &[
            "decrypt",
            "-i",
            self_id.to_str().unwrap(),
            "-o",
            recovered.to_str().unwrap(),
            sealed.to_str().unwrap(),
        ],
    );
    assert!(dec.status.success());
    assert_eq!(fs::read(&recovered).unwrap(), b"self-inclusion works");

    let clear = run_vcrypt(&home, &["key", "self", "clear"]);
    assert!(clear.status.success());
    let show2 = run_vcrypt(&home, &["key", "self", "show"]);
    assert!(show2.status.success());
    assert!(
        String::from_utf8(show2.stdout)
            .unwrap()
            .contains("No own public key configured.")
    );
}

#[test]
fn encrypted_ssh_key_public_and_preview_rejection_work() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let (_peer_id, peer_pub) = generate_pq_identity(&home, tmp.path(), "peer.key");

    // `vcrypt key public` extracts unverified SSH public key from passphrase-protected OpenSSH PEM.
    let encrypted_ssh_pem = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABD7udyyi1
bNnh7c1xKI63yDAAAAEAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIMbJbh4dkewV8RWg
0jrF4IgvPWB704u0P7wzsqW3CUEZAAAAkEabC6oPCD572LITu2AoJ86FQhVPXws/yP7p6X
YjGdOjt2OaCyBZ2S+oQJg3soKL1ZoTJi/lT8DgO8wRd8JAAPb5h/PsA+MdkZtgtpWYXZqy
azfkgLSPsRmzBqXlNZyyuwZZCNJI7ykLxgrgWYVrQ0Nd89piZ5npCw7BaBd5LwRWi2EoD/
IkIsGSBwty6h0cBQ==
-----END OPENSSH PRIVATE KEY-----
";
    let ssh_pem_path = tmp.path().join("enc_ed25519");
    fs::write(&ssh_pem_path, encrypted_ssh_pem).unwrap();
    let pub_out = run_vcrypt(&home, &["key", "public", ssh_pem_path.to_str().unwrap()]);
    assert!(
        pub_out.status.success(),
        "key public failed on encrypted SSH PEM: {}",
        String::from_utf8_lossy(&pub_out.stderr)
    );
    let ssh_pub = String::from_utf8(pub_out.stdout).unwrap();
    assert!(ssh_pub.trim().starts_with("ssh-ed25519 "));

    // `--preview` is rejected on local `key add <name> <key>`.
    let db = tmp.path().canonicalize().unwrap().join("preview.sqlite3");
    let bad_preview = run_vcrypt(
        &home,
        &[
            "--db",
            db.to_str().unwrap(),
            "key",
            "add",
            "--preview",
            "alice",
            &peer_pub,
        ],
    );
    assert!(!bad_preview.status.success());
    assert!(!db.exists());
}
