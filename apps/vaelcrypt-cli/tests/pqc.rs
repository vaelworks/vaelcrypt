//! Post-quantum warning and fail-closed enforcement tests.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use tempfile::TempDir;

const VCRYPT: &str = env!("CARGO_BIN_EXE_vcrypt");

fn cmd_in(home: &Path) -> Command {
    let mut cmd = Command::new(VCRYPT);
    cmd.env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_DATA_HOME", home.join("data"))
        .env("HOME", home)
        .env_remove("VCRYPT_PQC_REQUIRED")
        .env_remove("VCRYPT_PQC_WARNINGS")
        .env_remove("AGE_PQC_REQUIRED")
        .env_remove("AGE_PQC_WARNINGS");
    cmd
}

fn pqc_stderr(stderr: &[u8]) -> String {
    let text = String::from_utf8(stderr.to_vec()).unwrap();
    #[cfg(windows)]
    {
        text.lines()
            .filter(|line| {
                !line.starts_with(
                    "vcrypt: warning: ciphertext was published, but its durability is unconfirmed",
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
    #[cfg(not(windows))]
    {
        text
    }
}

fn gen_key(home: &Path, dir: &Path, name: &str, args: &[&str]) -> (PathBuf, String) {
    let path = dir.join(name);
    if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        let mut cmd = cmd_in(home);
        cmd.args(["key", "generate"])
            .args(args)
            .args(["-o", path.to_str().unwrap()]);
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let pubkey = String::from_utf8(out.stdout).unwrap().trim().to_owned();
        (path, pubkey)
    } else {
        let kind = if args.contains(&"ssh-ed25519") {
            vaelcrypt::KeyGenKind::SshEd25519
        } else if args.contains(&"--classic") {
            vaelcrypt::KeyGenKind::AgeClassic
        } else {
            vaelcrypt::KeyGenKind::AgePq
        };
        let generated = vaelcrypt::generate_key(kind).unwrap();
        let mut bytes = generated.private_pem_or_bech32.expose().to_vec();
        if !bytes.ends_with(b"\n") {
            bytes.push(b'\n');
        }
        fs::write(&path, &bytes).unwrap();
        (path, generated.public.as_str().to_owned())
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn pq_encryption_is_silent_and_classical_warns_to_stderr() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let (pq_id, pq_pub) = gen_key(&home, tmp.path(), "pq.key", &["age"]);
    let (ssh_id, ssh_pub) = gen_key(
        &home,
        tmp.path(),
        "ssh.key",
        &["ssh-ed25519", "--no-pq-warn"],
    );

    let input = tmp.path().join("data.bin");
    fs::write(&input, b"hndl-check").unwrap();

    // Pure PQ encryption: silent on stdout & stderr.
    let pq_out = tmp.path().join("pq.vcrypt");
    let pq_res = cmd_in(&home)
        .args([
            "encrypt",
            "--no-self",
            "--to",
            &pq_pub,
            "-o",
            pq_out.to_str().unwrap(),
            input.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(pq_res.status.success());
    assert_eq!(pq_res.stdout, b"");
    assert_eq!(pqc_stderr(&pq_res.stderr), "");

    // Decrypting PQ file: also silent.
    let pq_dec = tmp.path().join("pq.dec");
    let pq_dec_arg = if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        pq_dec.to_str().unwrap()
    } else {
        "-"
    };
    let dec_pq_res = cmd_in(&home)
        .args([
            "decrypt",
            "-i",
            pq_id.to_str().unwrap(),
            "-o",
            pq_dec_arg,
            pq_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(dec_pq_res.status.success());
    assert_eq!(dec_pq_res.stderr, b"");
    if !vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        assert_eq!(dec_pq_res.stdout, b"hndl-check");
    }

    // Classical ssh-ed25519 recipient (even mixed with PQ): exact stderr HNDL warning.
    let ssh_out = tmp.path().join("ssh.vcrypt");
    let ssh_res = cmd_in(&home)
        .args([
            "encrypt",
            "--no-self",
            "--to",
            &pq_pub,
            "--to",
            &ssh_pub,
            "-o",
            ssh_out.to_str().unwrap(),
            input.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ssh_res.status.success());
    assert_eq!(ssh_res.stdout, b"");
    let stderr = pqc_stderr(&ssh_res.stderr);
    assert_eq!(
        stderr.trim(),
        "warning: encrypting to classical recipient(s) (ssh-ed25519); files may be decrypted by a future quantum computer (harvest-now-decrypt-later). Generate a post-quantum key with 'vcrypt key generate age' (age1pq1...), or suppress with --no-pq-warn / --quiet / VCRYPT_PQC_WARNINGS=off."
    );

    // Suppression via --no-pq-warn, --quiet, VCRYPT_PQC_WARNINGS=off, AGE_PQC_WARNINGS
    for (idx, (flag, env_pair)) in [
        (Some("--no-pq-warn"), None),
        (Some("--quiet"), None),
        (None, Some(("VCRYPT_PQC_WARNINGS", "off"))),
        (
            None,
            Some(("AGE_PQC_WARNINGS", "SILENCE_I_KNOW_ITS_NOT_SAFE")),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let out_file = tmp.path().join(format!("suppressed-{idx}.vcrypt"));
        let mut cmd = cmd_in(&home);
        cmd.args(["encrypt", "--no-self", "--to", &ssh_pub]);
        if let Some(f) = flag {
            cmd.arg(f);
        }
        if let Some((k, v)) = env_pair {
            cmd.env(k, v);
        }
        cmd.args(["-o", out_file.to_str().unwrap(), input.to_str().unwrap()]);
        let res = cmd.output().unwrap();
        assert!(res.status.success());
        assert_eq!(
            pqc_stderr(&res.stderr),
            "",
            "suppression failed for case {idx}"
        );
    }

    // Classical-only file emits `note:` on decrypt.
    let classic_only = tmp.path().join("classic-only.vcrypt");
    assert!(
        cmd_in(&home)
            .args([
                "encrypt",
                "--no-self",
                "--no-pq-warn",
                "--to",
                &ssh_pub,
                "-o",
                classic_only.to_str().unwrap(),
                input.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    let dec_classic = tmp.path().join("classic.dec");
    let dec_classic_arg = if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        dec_classic.to_str().unwrap()
    } else {
        "-"
    };
    let dec_res = cmd_in(&home)
        .args([
            "decrypt",
            "-i",
            ssh_id.to_str().unwrap(),
            "-o",
            dec_classic_arg,
            classic_only.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(dec_res.status.success());
    if !vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        assert_eq!(dec_res.stdout, b"hndl-check");
    }
    assert_eq!(
        String::from_utf8(dec_res.stderr).unwrap().trim(),
        "note: input was encrypted without post-quantum protection (ssh-ed25519); re-encrypt with an age1pq1... key for long-term confidentiality."
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn pqc_only_and_env_precedence_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let (ssh_id, ssh_pub) = gen_key(
        &home,
        tmp.path(),
        "ssh.key",
        &["ssh-ed25519", "--no-pq-warn"],
    );
    let input = tmp.path().join("data.bin");
    fs::write(&input, b"strict-pqc").unwrap();

    let classic_out = tmp.path().join("classic.vcrypt");
    assert!(
        cmd_in(&home)
            .args([
                "encrypt",
                "--no-self",
                "--no-pq-warn",
                "--to",
                &ssh_pub,
                "-o",
                classic_out.to_str().unwrap(),
                input.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );

    // --pqc-only rejects classical encrypt even with --no-pq-warn
    let blocked = tmp.path().join("blocked.vcrypt");
    let res = cmd_in(&home)
        .args([
            "encrypt",
            "--no-self",
            "--pqc-only",
            "--no-pq-warn",
            "--to",
            &ssh_pub,
            "-o",
            blocked.to_str().unwrap(),
            input.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!res.status.success());
    assert!(!blocked.exists());
    assert!(String::from_utf8_lossy(&res.stderr).contains("PQC_REQUIRED"));

    // VCRYPT_PQC_REQUIRED=yes rejects classical decrypt; ALLOW_ONLY_DECRYPT allows decrypt with note.
    let dec_blocked = tmp.path().join("dec-blocked");
    let dec_blocked_arg = if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        dec_blocked.to_str().unwrap()
    } else {
        "-"
    };
    let res_yes = cmd_in(&home)
        .env("VCRYPT_PQC_REQUIRED", "yes")
        .args([
            "decrypt",
            "-i",
            ssh_id.to_str().unwrap(),
            "-o",
            dec_blocked_arg,
            classic_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!res_yes.status.success());
    assert!(!dec_blocked.exists());
    assert!(String::from_utf8_lossy(&res_yes.stderr).contains("PQC_REQUIRED"));

    // CLI --pqc-only overrides AGE_PQC_REQUIRED=ALLOW_ONLY_DECRYPT
    let res_cli_override = cmd_in(&home)
        .env("AGE_PQC_REQUIRED", "ALLOW_ONLY_DECRYPT")
        .args([
            "decrypt",
            "--pqc-only",
            "-i",
            ssh_id.to_str().unwrap(),
            "-o",
            dec_blocked_arg,
            classic_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!res_cli_override.status.success());
    assert!(String::from_utf8_lossy(&res_cli_override.stderr).contains("PQC_REQUIRED"));

    // ALLOW_ONLY_DECRYPT permits decrypt with note
    let dec_ok = tmp.path().join("dec-ok");
    let dec_ok_arg = if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        dec_ok.to_str().unwrap()
    } else {
        "-"
    };
    let res_allow = cmd_in(&home)
        .env("AGE_PQC_REQUIRED", "ALLOW_ONLY_DECRYPT")
        .args([
            "decrypt",
            "-i",
            ssh_id.to_str().unwrap(),
            "-o",
            dec_ok_arg,
            classic_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(res_allow.status.success());
    assert!(String::from_utf8_lossy(&res_allow.stderr).contains("note: input was encrypted"));

    // Classical key generate & key self set obey --pqc-only
    let gen_blocked = tmp.path().join("gen-blocked.key");
    let gen_res = cmd_in(&home)
        .args([
            "key",
            "generate",
            "age",
            "--classic",
            "--pqc-only",
            "-o",
            gen_blocked.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!gen_res.status.success());
    assert!(!gen_blocked.exists());
    assert!(String::from_utf8_lossy(&gen_res.stderr).contains("PQC_REQUIRED"));

    // `key self set` uses `ProjectDirs::config_dir()`, which ignores `XDG_CONFIG_HOME` on macOS/Windows.
    #[cfg(target_os = "linux")]
    {
        let self_res = cmd_in(&home)
            .args(["key", "self", "set", "--pqc-only", &ssh_pub])
            .output()
            .unwrap();
        assert!(!self_res.status.success());
        assert!(String::from_utf8_lossy(&self_res.stderr).contains("PQC_REQUIRED"));
    }
    #[cfg(not(target_os = "linux"))]
    let _ = &ssh_pub;
}

#[test]
fn mixed_classical_and_pq_rejects_pqc_only_decrypt_and_warns_on_inspect() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();

    let (pq_id, pq_pub) = gen_key(&home, tmp.path(), "pq.key", &["age"]);
    let (_ssh_id, ssh_pub) = gen_key(
        &home,
        tmp.path(),
        "ssh.key",
        &["ssh-ed25519", "--no-pq-warn"],
    );

    let input = tmp.path().join("mixed.bin");
    fs::write(&input, b"mixed-classical-and-pq").unwrap();

    let mixed_vcrypt = tmp.path().join("mixed.vcrypt");
    let enc = cmd_in(&home)
        .args([
            "encrypt",
            "--no-self",
            "--no-pq-warn",
            "--to",
            &pq_pub,
            "--to",
            &ssh_pub,
            "-o",
            mixed_vcrypt.to_str().unwrap(),
            input.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(enc.status.success());

    // `vcrypt inspect` MUST emit advisory on MixedClassical (never skip mixed containers).
    let inspect_res = cmd_in(&home)
        .args(["inspect", "--json", mixed_vcrypt.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(inspect_res.status.success());
    let json: serde_json::Value = serde_json::from_slice(&inspect_res.stdout).unwrap();
    assert_eq!(json["pqc_assessment"], "mixed-classical");
    let inspect_stderr = String::from_utf8(inspect_res.stderr).unwrap();
    assert!(
        inspect_stderr.starts_with("note:") && inspect_stderr.contains("ssh-ed25519"),
        "expected MixedClassical advisory note on inspect stderr, got: {inspect_stderr}"
    );

    // `--pqc-only` MUST reject decrypting a mixed classical+PQ container even with a PQ identity.
    let blocked_out = tmp.path().join("mixed-blocked.bin");
    let blocked_arg = if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        blocked_out.to_str().unwrap()
    } else {
        "-"
    };
    let dec_blocked = cmd_in(&home)
        .args([
            "decrypt",
            "--pqc-only",
            "-i",
            pq_id.to_str().unwrap(),
            "-o",
            blocked_arg,
            mixed_vcrypt.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!dec_blocked.status.success());
    assert!(!blocked_out.exists());
    assert!(String::from_utf8_lossy(&dec_blocked.stderr).contains("PQC_REQUIRED"));

    // Standard decrypt emits MixedClassical advisory note, and --quiet suppresses it.
    let allowed_out = tmp.path().join("mixed-allowed.bin");
    let allowed_arg = if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        allowed_out.to_str().unwrap()
    } else {
        "-"
    };
    let dec_allowed = cmd_in(&home)
        .args([
            "decrypt",
            "-i",
            pq_id.to_str().unwrap(),
            "-o",
            allowed_arg,
            mixed_vcrypt.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(dec_allowed.status.success());
    if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        assert_eq!(fs::read(&allowed_out).unwrap(), b"mixed-classical-and-pq");
    } else {
        assert_eq!(dec_allowed.stdout, b"mixed-classical-and-pq");
    }
    let dec_stderr = String::from_utf8(dec_allowed.stderr).unwrap();
    assert!(
        dec_stderr.starts_with("note:") && dec_stderr.contains("ssh-ed25519"),
        "expected MixedClassical advisory note on decrypt stderr, got: {dec_stderr}"
    );

    let quiet_inspect = cmd_in(&home)
        .args(["--quiet", "inspect", mixed_vcrypt.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(quiet_inspect.status.success());
    assert_eq!(quiet_inspect.stderr, b"");
}
