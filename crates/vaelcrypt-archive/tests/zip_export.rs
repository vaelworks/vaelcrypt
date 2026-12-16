//! Encrypted `WinZip` AES-256 AE-2 export and `password.age` envelope tests.

#![cfg(target_os = "linux")]

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Stdio};

use neotales_crypto_file::{
    ContainerFormat, DecryptOptions, ErrorCode as CryptoErrorCode, Identity, KeyGenKind,
    PqcEnforcement, PqcPolicy, ProgressEvent, UnlockCredential, generate_key, open_stream,
};
use sha2::{Digest, Sha256};
use vaelcrypt_archive::{
    ErrorCode, Publication, ZipExportOptions, ZipHandoff, create_encrypted_zip,
};

fn seven_zip_tests(archive: &Path, password: &str) -> bool {
    let mut child = Command::new("7z")
        .args(["t", "-bd", "--"])
        .arg(archive)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("7-Zip CLI required");
    writeln!(child.stdin.take().unwrap(), "{password}").unwrap();
    child.wait().unwrap().success()
}

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::home_dir().unwrap())
        .unwrap()
}

#[test]
fn bad_sources_and_destinations_leave_no_output() {
    let dir = private_dir();
    let file = dir.path().join("report.txt");
    let duplicate = dir.path().join("REPORT.txt");
    let reserved = dir.path().join("NUL.txt");
    let link = dir.path().join("link.txt");
    let out = dir.path().join("out");
    for source in [&file, &duplicate, &reserved] {
        fs::write(source, b"fixture").unwrap();
    }
    symlink(&file, &link).unwrap();
    for inputs in [
        vec![],
        vec![link.clone()],
        vec![file.clone(), link.clone()],
        vec![file.clone(), duplicate],
        vec![reserved],
        vec![dir.path().to_owned()],
    ] {
        let err = create_encrypted_zip(
            &inputs,
            &out,
            ZipHandoff::DisplayPassword,
            ZipExportOptions::default(),
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ZipInput);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 4);
    }

    let inputs = &[file];
    let err = create_encrypted_zip(
        inputs,
        &out,
        ZipHandoff::Recipients(&[]),
        ZipExportOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Crypto);
    assert_eq!(
        err.crypto_error().unwrap().code(),
        CryptoErrorCode::NoRecipients
    );

    let key = generate_key(KeyGenKind::AgePq).unwrap();
    let recipients = [key.public];

    let untrusted = dir.path().join("untrusted");
    fs::create_dir(&untrusted).unwrap();
    fs::set_permissions(&untrusted, fs::Permissions::from_mode(0o770)).unwrap();
    let linked_parent = dir.path().join("linked-parent");
    symlink(dir.path(), &linked_parent).unwrap();
    for parent in [&untrusted, &linked_parent] {
        let err = create_encrypted_zip(
            inputs,
            &parent.join("out"),
            ZipHandoff::Recipients(&recipients),
            ZipExportOptions::default(),
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ZipDestination);
    }

    let err = create_encrypted_zip(
        inputs,
        &out.join("."),
        ZipHandoff::Recipients(&recipients),
        ZipExportOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ZipDestination);

    symlink(&inputs[0], &out).unwrap();
    let err = create_encrypted_zip(
        inputs,
        &out,
        ZipHandoff::Recipients(&recipients),
        ZipExportOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::OutputExists);
    assert_eq!(fs::read(&out).unwrap(), b"fixture");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 7);
    assert_eq!(fs::read_dir(&untrusted).unwrap().count(), 0);
}

#[test]
fn zip_rejects_shared_ancestry_public_parent_and_nonportable_leaf_before_publishing() {
    let private = private_dir();
    let shared = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let public = private.path().join("public");
    fs::create_dir(&public).unwrap();
    fs::set_permissions(&public, fs::Permissions::from_mode(0o755)).unwrap();

    for destination in [
        shared.path().join("bundle"),
        public.join("bundle"),
        private.path().join("CONOUT$.zip"),
        private.path().join("bad:leaf"),
        private.path().join("bad."),
    ] {
        let err = create_encrypted_zip(
            &["source.txt".into()],
            &destination,
            ZipHandoff::DisplayPassword,
            ZipExportOptions::default(),
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ZipDestination);
        assert!(!destination.exists());
    }
    assert_eq!(shared.path().read_dir().unwrap().count(), 0);
    assert_eq!(public.read_dir().unwrap().count(), 0);
    assert_eq!(private.path().read_dir().unwrap().count(), 1);
}

#[test]
fn recipient_pq_and_display_password_modes_verify_envelope_and_7z() {
    let dir = private_dir();
    let file = dir.path().join("source.txt");
    fs::write(&file, b"zip-export fixture payload").unwrap();

    // 1. DisplayPassword (--show-password) mode
    let out_show = dir.path().join("show_bundle");
    let report = create_encrypted_zip(
        std::slice::from_ref(&file),
        &out_show,
        ZipHandoff::DisplayPassword,
        ZipExportOptions::default(),
    )
    .unwrap();
    assert_eq!(report.publication, Publication::Synced);
    assert!(report.seal_report.is_none());
    let password = report.display_password.as_ref().unwrap();
    assert_eq!(password.len(), 43);
    assert!(seven_zip_tests(
        &out_show.join("archive.zip"),
        password.as_str().unwrap()
    ));
    assert_eq!(fs::read_dir(&out_show).unwrap().count(), 1);

    // 2. PQ age1pq1... recipient mode
    let pq_key = generate_key(KeyGenKind::AgePq).unwrap();
    let pq_id = Identity::parse_age(pq_key.private_pem_or_bech32.as_str().unwrap()).unwrap();
    let out_pq = dir.path().join("pq_bundle");
    let pq_report = create_encrypted_zip(
        std::slice::from_ref(&file),
        &out_pq,
        ZipHandoff::Recipients(std::slice::from_ref(&pq_key.public)),
        ZipExportOptions {
            pqc: PqcPolicy::new(PqcEnforcement::StrictAll),
            ..ZipExportOptions::default()
        },
    )
    .unwrap();
    assert_eq!(pq_report.publication, Publication::Synced);
    assert!(pq_report.display_password.is_none());
    let seal = pq_report.seal_report.unwrap();
    assert_eq!(seal.format, ContainerFormat::Age);
    assert!(seal.classical_warning.is_none());

    // Decrypt password.age and verify contract + sha256 + 7z
    let mut envelope = Vec::new();
    open_stream(
        File::open(out_pq.join("password.age")).unwrap(),
        &mut envelope,
        &[UnlockCredential::Identity(&pq_id)],
        DecryptOptions::default(),
    )
    .unwrap();
    let env_text = String::from_utf8(envelope).unwrap();
    let mut lines = env_text.lines();
    assert_eq!(lines.next(), Some("vaelcrypt-zip-password-v1"));
    let sha_line = lines.next().unwrap();
    let pass_line = lines.next().unwrap();
    assert!(lines.next().is_none());

    let zip_bytes = fs::read(out_pq.join("archive.zip")).unwrap();
    let actual_digest: [u8; 32] = Sha256::digest(&zip_bytes).into();
    let mut expected_hex = String::from("sha256:");
    for b in actual_digest {
        use std::fmt::Write as _;
        let _ = write!(expected_hex, "{b:02x}");
    }
    assert_eq!(sha_line, expected_hex);

    let zip_password = pass_line.strip_prefix("password:").unwrap();
    assert_eq!(zip_password.len(), 43);
    assert!(seven_zip_tests(&out_pq.join("archive.zip"), zip_password));

    // 3. Classical recipient rejected under StrictAll, warned under WarnClassical
    let classic = generate_key(KeyGenKind::AgeClassic).unwrap();
    let err = create_encrypted_zip(
        std::slice::from_ref(&file),
        &dir.path().join("rejected_classic"),
        ZipHandoff::Recipients(std::slice::from_ref(&classic.public)),
        ZipExportOptions {
            pqc: PqcPolicy::new(PqcEnforcement::StrictAll),
            ..ZipExportOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Crypto);
    assert_eq!(
        err.crypto_error().unwrap().code(),
        CryptoErrorCode::PqcPolicyRejected
    );
    assert!(!dir.path().join("rejected_classic").exists());

    let warned = create_encrypted_zip(
        std::slice::from_ref(&file),
        &dir.path().join("warned_classic"),
        ZipHandoff::Recipients(&[classic.public]),
        ZipExportOptions::default(),
    )
    .unwrap();
    assert!(warned.seal_report.unwrap().classical_warning.is_some());
}

#[test]
#[ignore = "streams 4 GiB twice; run in release profile"]
fn zip64_sparse_member_streams_through_7zip() {
    let dir = private_dir();
    let input = dir.path().join("sparse.dat");
    let out = dir.path().join("out");
    let size = (1u64 << 32) + 123;
    File::create(&input).unwrap().set_len(size).unwrap();
    let mut input_bytes = 0;
    let report = create_encrypted_zip(
        &[input],
        &out,
        ZipHandoff::DisplayPassword,
        ZipExportOptions {
            progress: Some(&mut |event| {
                if let ProgressEvent::Bytes(bytes) = event {
                    input_bytes = bytes;
                }
            }),
            ..ZipExportOptions::default()
        },
    )
    .unwrap();
    assert_eq!(input_bytes, size);
    let password = report.display_password.unwrap();
    let archive = out.join("archive.zip");
    let archive_len = fs::metadata(&archive).unwrap().len();
    assert!(archive_len < 64 * 1024 * 1024);
    let mut reader = zip::ZipArchive::new(File::open(&archive).unwrap()).unwrap();
    assert_eq!(
        reader
            .by_index_decrypt(0, password.expose())
            .unwrap()
            .size(),
        size
    );
    assert!(seven_zip_tests(&archive, password.as_str().unwrap()));
}
