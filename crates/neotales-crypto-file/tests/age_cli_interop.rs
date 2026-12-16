//! Live bidirectional interoperability tests against system `age` / `age-keygen` (`1.3.2`).

use std::{
    fs,
    io::Cursor,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use neotales_crypto_file::{
    ContainerFormat, DecryptOptions, EncryptOptions, ExportToAgeOptions, Identity, KeyGenKind,
    OpenLimits, PassphraseKdf, PqcAssessment, RecoveryKey, ScryptParams, SealTarget, SecretBytes,
    UnlockCredential, export_to_age_stream, generate_key, inspect_stream, open_stream, seal_stream,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).expect("getrandom");
        let mut hex = String::with_capacity(16);
        for b in rnd {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{hex}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn age_binaries_available() -> bool {
    Command::new("age")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
        && Command::new("age-keygen")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

fn age_supports_pq(dir: &TempDir) -> bool {
    let probe = dir.join("pq-probe.key");
    let supported = Command::new("age-keygen")
        .args(["-pq", "-o"])
        .arg(&probe)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let _ = fs::remove_file(&probe);
    supported
}

#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, bytes).expect("write private file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write private file");
}

#[test]
#[allow(clippy::too_many_lines)]
fn live_age_cli_bidirectional_pq_classic_and_ssh() {
    if !age_binaries_available() {
        eprintln!("skipping age_cli_interop: age / age-keygen not on PATH");
        return;
    }

    let dir = TempDir::new("vcrypt-age-interop");
    let payload: Vec<u8> = (0..150_000usize)
        .map(|i| u8::try_from((i * 13 + 5) & 0xff).unwrap_or(0))
        .collect();
    let plain_path = dir.join("plain.bin");
    fs::write(&plain_path, &payload).expect("write plain");

    // 1. & 2. PQ bidirectional tests when installed `age-keygen` supports `-pq` (`age >= 1.3.0`).
    let pq_target = if age_supports_pq(&dir) {
        // 1. Generate PQ key via `age-keygen -pq` -> encrypt in Rust -> decrypt with `age -d`.
        let pq_key_path = dir.join("age-pq.key");
        let out = Command::new("age-keygen")
            .args(["-pq", "-o"])
            .arg(&pq_key_path)
            .output()
            .expect("run age-keygen -pq");
        assert!(out.status.success(), "age-keygen -pq failed: {out:?}");

        let pq_key_bytes = fs::read(&pq_key_path).expect("read pq key");
        let pq_ids =
            Identity::read(pq_key_bytes.as_slice(), None).expect("parse age-keygen -pq key");
        assert_eq!(pq_ids.len(), 1);
        let pq_pub = pq_ids[0].public_recipient().expect("pq public");
        assert!(pq_pub.is_post_quantum());

        for armor in [false, true] {
            let mut ct = Vec::new();
            seal_stream(
                Cursor::new(&payload),
                &mut ct,
                &[SealTarget::Recipient(&pq_pub)],
                EncryptOptions {
                    format: ContainerFormat::Age,
                    armor,
                    ..Default::default()
                },
            )
            .expect("seal age pq");

            let ct_path = dir.join(if armor {
                "rust-pq.age.asc"
            } else {
                "rust-pq.age"
            });
            let pt_path = dir.join("rust-pq.out");
            fs::write(&ct_path, &ct).expect("write ct");

            let dec = Command::new("age")
                .arg("-d")
                .arg("-i")
                .arg(&pq_key_path)
                .arg("-o")
                .arg(&pt_path)
                .arg(&ct_path)
                .output()
                .expect("age -d");
            assert!(
                dec.status.success(),
                "age -d PQ failed (armor={armor}): {dec:?}"
            );
            assert_eq!(fs::read(&pt_path).expect("read pt"), payload);
        }

        // 2. Generate PQ key in Rust -> encrypt with `age -r <age1pq1...> [-a]` -> inspect + open in Rust.
        let rust_pq = generate_key(KeyGenKind::AgePq).expect("rust pq keygen");
        let rust_pq_id =
            Identity::parse_age(rust_pq.private_pem_or_bech32.as_str().unwrap()).unwrap();

        for armor in [false, true] {
            let cli_ct_path = dir.join(if armor {
                "cli-pq.age.asc"
            } else {
                "cli-pq.age"
            });
            let mut cmd = Command::new("age");
            cmd.arg("-r").arg(rust_pq.public.as_str());
            if armor {
                cmd.arg("-a");
            }
            cmd.arg("-o").arg(&cli_ct_path).arg(&plain_path);
            let enc = cmd.output().expect("age -e pq");
            assert!(enc.status.success(), "age -e PQ failed: {enc:?}");

            let cli_ct = fs::read(&cli_ct_path).expect("read cli ct");
            let inspected = inspect_stream(Cursor::new(&cli_ct), &OpenLimits::default()).unwrap();
            assert_eq!(inspected.format, ContainerFormat::Age);
            assert_eq!(inspected.armored, armor);
            assert_eq!(inspected.pqc_assessment, PqcAssessment::PostQuantum);

            let mut decrypted = Vec::new();
            open_stream(
                Cursor::new(&cli_ct),
                &mut decrypted,
                &[UnlockCredential::Identity(&rust_pq_id)],
                DecryptOptions::default(),
            )
            .expect("open_stream cli pq");
            assert_eq!(decrypted, payload);
        }

        Some((pq_key_path, pq_pub))
    } else {
        eprintln!("skipping PQ age-cli subtests: installed age-keygen lacks -pq support");
        None
    };

    // 3. Classical X25519 bidirectional with `age-keygen` & `age`.
    let classic_key_path = dir.join("age-classic.key");
    let out_cl = Command::new("age-keygen")
        .arg("-o")
        .arg(&classic_key_path)
        .output()
        .expect("age-keygen");
    assert!(out_cl.status.success());
    let cl_ids = Identity::read(fs::read(&classic_key_path).unwrap().as_slice(), None).unwrap();
    let cl_pub = cl_ids[0].public_recipient().unwrap();
    assert!(!cl_pub.is_post_quantum());

    let cli_cl_path = dir.join("cli-classic.age");
    let enc_cl = Command::new("age")
        .arg("-r")
        .arg(cl_pub.as_str())
        .arg("-o")
        .arg(&cli_cl_path)
        .arg(&plain_path)
        .output()
        .expect("age classic");
    assert!(enc_cl.status.success());
    let mut pt_cl = Vec::new();
    let rep_cl = open_stream(
        Cursor::new(fs::read(&cli_cl_path).unwrap()),
        &mut pt_cl,
        &[UnlockCredential::Identity(&cl_ids[0])],
        DecryptOptions::default(),
    )
    .unwrap();
    assert_eq!(rep_cl.pqc.assessment, PqcAssessment::ClassicalOnly);
    assert_eq!(pt_cl, payload);

    // 4. SSH Ed25519 generated by Rust -> encrypted by `age`, decrypted by Rust AND vice versa!
    let ssh_key = generate_key(KeyGenKind::SshEd25519).unwrap();
    let ssh_id = Identity::read(ssh_key.private_pem_or_bech32.expose(), None)
        .unwrap()
        .pop()
        .unwrap();
    let ssh_priv_path = dir.join("id_ed25519");
    write_private_file(&ssh_priv_path, ssh_key.private_pem_or_bech32.expose());

    let cli_ssh_ct = dir.join("cli-ssh.age");
    let enc_ssh = Command::new("age")
        .arg("-r")
        .arg(ssh_key.public.as_str())
        .arg("-o")
        .arg(&cli_ssh_ct)
        .arg(&plain_path)
        .output()
        .expect("age -r ssh-ed25519");
    assert!(enc_ssh.status.success(), "age -r ssh failed: {enc_ssh:?}");
    let mut pt_ssh = Vec::new();
    open_stream(
        Cursor::new(fs::read(&cli_ssh_ct).unwrap()),
        &mut pt_ssh,
        &[UnlockCredential::Identity(&ssh_id)],
        DecryptOptions::default(),
    )
    .expect("open_stream ssh");
    assert_eq!(pt_ssh, payload);

    let mut rust_ssh_ct = Vec::new();
    seal_stream(
        Cursor::new(&payload),
        &mut rust_ssh_ct,
        &[SealTarget::Recipient(&ssh_key.public)],
        EncryptOptions {
            format: ContainerFormat::Age,
            ..Default::default()
        },
    )
    .unwrap();
    let rust_ssh_path = dir.join("rust-ssh.age");
    let rust_ssh_out = dir.join("rust-ssh.out");
    fs::write(&rust_ssh_path, &rust_ssh_ct).unwrap();
    let dec_ssh = Command::new("age")
        .arg("-d")
        .arg("-i")
        .arg(&ssh_priv_path)
        .arg("-o")
        .arg(&rust_ssh_out)
        .arg(&rust_ssh_path)
        .output()
        .expect("age -d -i ssh");
    assert!(dec_ssh.status.success(), "age -d ssh failed: {dec_ssh:?}");
    assert_eq!(fs::read(&rust_ssh_out).unwrap(), payload);

    // 5. .vcrypt v1 -> export_to_age_stream -> `age -d` verifies end-to-end streaming export!
    let rk = RecoveryKey::generate().unwrap();
    let mut vcrypt_ct = Vec::new();
    seal_stream(
        Cursor::new(&payload),
        &mut vcrypt_ct,
        &[SealTarget::RecoveryKey(&rk)],
        EncryptOptions::default(),
    )
    .unwrap();

    let (export_recipient, export_key_path) = pq_target
        .as_ref()
        .map_or((&cl_pub, &classic_key_path), |(path, pub_key)| {
            (pub_key, path)
        });
    let mut exported = Vec::new();
    export_to_age_stream(
        Cursor::new(&vcrypt_ct),
        &mut exported,
        &[UnlockCredential::RecoveryKey(&rk)],
        &[SealTarget::Recipient(export_recipient)],
        ExportToAgeOptions {
            armor: true,
            ..Default::default()
        },
    )
    .unwrap();

    let exp_path = dir.join("exported.age.asc");
    let exp_out = dir.join("exported.out");
    fs::write(&exp_path, &exported).unwrap();
    let dec_exp = Command::new("age")
        .arg("-d")
        .arg("-i")
        .arg(export_key_path)
        .arg("-o")
        .arg(&exp_out)
        .arg(&exp_path)
        .output()
        .expect("age -d exported");
    assert!(
        dec_exp.status.success(),
        "age -d exported failed: {dec_exp:?}"
    );
    assert_eq!(fs::read(&exp_out).unwrap(), payload);

    // 6. Passphrase .age encrypted by Rust -> decrypted by `age -d` via PTY (if python3 is present).
    if Command::new("python3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        let pass = SecretBytes::from_slice(b"interop-passphrase-123");
        let mut pass_ct = Vec::new();
        seal_stream(
            Cursor::new(b"passphrase-interop-payload"),
            &mut pass_ct,
            &[SealTarget::Passphrase {
                passphrase: &pass,
                kdf: PassphraseKdf::Scrypt(ScryptParams {
                    log_n: 10,
                    r: 8,
                    p: 1,
                }),
            }],
            EncryptOptions {
                format: ContainerFormat::Age,
                ..Default::default()
            },
        )
        .unwrap();
        let pass_ct_path = dir.join("pass.age");
        let pass_pt_path = dir.join("pass.out");
        fs::write(&pass_ct_path, &pass_ct).unwrap();

        let py_script = r#"
import fcntl, os, pty, select, subprocess, sys, termios, time
master, slave = pty.openpty()
def setup_ctty():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
proc = subprocess.Popen(
    ["age", "-d", "-o", sys.argv[2], sys.argv[1]],
    stdin=slave, stdout=slave, stderr=slave, preexec_fn=setup_ctty, close_fds=True
)
os.close(slave)
buf = b""
deadline = time.time() + 10.0
sent = False
while proc.poll() is None and time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.05)
    if master in r:
        try:
            chunk = os.read(master, 1024)
            if not chunk:
                break
            buf += chunk
            if not sent and b":" in buf:
                os.write(master, b"interop-passphrase-123\n")
                sent = True
        except OSError:
            break
rc = proc.wait(timeout=5)
os.close(master)
if rc != 0:
    sys.stderr.write(buf.decode(errors="replace"))
sys.exit(rc)
"#;
        let pty_res = Command::new("python3")
            .args(["-c", py_script])
            .arg(&pass_ct_path)
            .arg(&pass_pt_path)
            .output()
            .expect("python3 pty age -d");
        assert!(
            pty_res.status.success(),
            "age -d passphrase failed: {}",
            String::from_utf8_lossy(&pty_res.stderr)
        );
        assert_eq!(
            fs::read(&pass_pt_path).unwrap(),
            b"passphrase-interop-payload"
        );

        // Also test `age --passphrase` -> Rust `open_stream`!
        let cli_pass_ct = dir.join("cli-pass.age");
        let py_enc_script = r#"
import fcntl, os, pty, select, subprocess, sys, termios, time
master, slave = pty.openpty()
def setup_ctty():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
proc = subprocess.Popen(
    ["age", "--passphrase", "-o", sys.argv[2], sys.argv[1]],
    stdin=slave, stdout=slave, stderr=slave, preexec_fn=setup_ctty, close_fds=True
)
os.close(slave)
buf = b""
deadline = time.time() + 10.0
prompts_answered = 0
while proc.poll() is None and time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.05)
    if master in r:
        try:
            chunk = os.read(master, 1024)
            if not chunk:
                break
            buf += chunk
            while buf.count(b":") > prompts_answered:
                os.write(master, b"interop-passphrase-123\n")
                prompts_answered += 1
        except OSError:
            break
rc = proc.wait(timeout=5)
os.close(master)
if rc != 0:
    sys.stderr.write(buf.decode(errors="replace"))
sys.exit(rc)
"#;
        let pty_enc = Command::new("python3")
            .args(["-c", py_enc_script])
            .arg(&plain_path)
            .arg(&cli_pass_ct)
            .output()
            .expect("python3 pty age --passphrase");
        assert!(
            pty_enc.status.success(),
            "age --passphrase failed: {}",
            String::from_utf8_lossy(&pty_enc.stderr)
        );
        let mut pt_cli_pass = Vec::new();
        open_stream(
            Cursor::new(fs::read(&cli_pass_ct).unwrap()),
            &mut pt_cli_pass,
            &[UnlockCredential::Passphrase(&pass)],
            DecryptOptions::default(),
        )
        .expect("open_stream cli passphrase");
        assert_eq!(pt_cli_pass, payload);
    }
}
