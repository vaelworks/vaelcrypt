//! End-to-end integration tests for the `vaelcrypt` high-level facade.

#![forbid(unsafe_code)]

use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

use sha2::{Digest, Sha256};
use vaelcrypt::{
    ArchiveCreateReport, ArchiveExtractReport, ArchiveOptions, CipherPreference, ContactSummary,
    ContainerFormat, DecryptOptions, EncryptOptions, ErrorCode, ExportToAgeOptions, Identity,
    KeyGenKind, Keybook, Member, OpenLimits, PassphraseKdf, PqcAssessment, PqcEnforcement,
    PqcPolicy, ProgressEvent, PublicMetadata, Publication, RecipientTargetSpec, RecoveryKey,
    ResolvedRecipientSummary, SealTarget, SecretBytes, SenderSettings, UnlockCredential,
    ZipExportOptions, ZipHandoff, create_archive, create_encrypted_zip, decrypt_file, encrypt_file,
    export_file_to_age, export_to_age_stream, extract_archive, extract_unverified_ssh_public_key,
    fetch_keys, generate_key, inspect_file, inspect_stream, open_stream, seal_stream,
};

#[cfg(unix)]
fn private_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let home = std::env::home_dir().expect("home directory");
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(home)
        .unwrap()
}

#[cfg(not(unix))]
fn private_dir() -> tempfile::TempDir {
    tempfile::TempDir::new().unwrap()
}

fn assert_expected_ciphertext_publication(publication: Publication) {
    if cfg!(unix) {
        assert_eq!(publication, Publication::Synced);
    } else {
        assert_eq!(publication, Publication::DurabilityUnconfirmed);
    }
}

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

#[test]
#[allow(clippy::too_many_lines)]
fn end_to_end_vcrypt_v1_parallel_multislot_inspect_export_age_and_age_variants() {
    let dir = private_dir();

    // > 1 MiB payload to exercise rayon parallel chunking and known_total_bytes progress.
    let mut payload = Vec::with_capacity(1_500_000);
    for idx in 0..1_500_000usize {
        payload.push(u8::try_from((idx * 31 + 7) % 251).unwrap());
    }
    let input_path = dir.path().join("big.bin");
    fs::write(&input_path, &payload).unwrap();

    let pq_key = generate_key(KeyGenKind::AgePq).unwrap();
    let pq_id = Identity::parse_age(pq_key.private_pem_or_bech32.as_str().unwrap()).unwrap();
    let passphrase = SecretBytes::from_slice(b"correct-horse-battery-staple");
    let recovery = RecoveryKey::generate().unwrap();
    let recovery_text = recovery.to_bech32m().unwrap();
    let recovery_parsed = RecoveryKey::parse(recovery_text.as_str().unwrap()).unwrap();

    let vcrypt_path = dir.path().join("big.bin.vcrypt");
    let mut total_events = Vec::new();
    let seal_report = encrypt_file(
        &input_path,
        &vcrypt_path,
        &[
            SealTarget::Recipient(&pq_key.public),
            SealTarget::Passphrase {
                passphrase: &passphrase,
                kdf: PassphraseKdf::default(),
            },
            SealTarget::RecoveryKey(&recovery),
        ],
        EncryptOptions {
            format: ContainerFormat::VcryptV1,
            cipher: CipherPreference::Auto,
            public_metadata: Some(
                PublicMetadata::new()
                    .with_created_unix_secs(1_700_000_000)
                    .with_mime_type("application/octet-stream"),
            ),
            progress: Some(&mut |ev| total_events.push(ev)),
            ..EncryptOptions::default()
        },
    )
    .unwrap();

    assert_expected_ciphertext_publication(seal_report.publication);
    assert_eq!(seal_report.input_bytes, payload.len() as u64);
    assert_eq!(seal_report.seal.format, ContainerFormat::VcryptV1);
    assert!(seal_report.seal.classical_warning.is_none());
    assert!(total_events.contains(&ProgressEvent::TotalBytes(payload.len() as u64)));
    assert_eq!(total_events.last(), Some(&ProgressEvent::Finalizing));

    // Never overwrite existing output.
    let err = encrypt_file(
        &input_path,
        &vcrypt_path,
        &[SealTarget::Recipient(&pq_key.public)],
        EncryptOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::OutputExists);

    // Inspect .vcrypt v1 header.
    let inspection = inspect_file(&vcrypt_path, &OpenLimits::default()).unwrap();
    assert_eq!(inspection.format, ContainerFormat::VcryptV1);
    assert_eq!(inspection.slots.len(), 3);
    assert_eq!(inspection.pqc_assessment, PqcAssessment::PostQuantum);
    let meta = inspection.public_metadata.unwrap();
    assert_eq!(meta.created_unix_secs, Some(1_700_000_000));
    assert_eq!(meta.mime_type.as_deref(), Some("application/octet-stream"));

    if !vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        let blocked = dir.path().join("unsupported-out.bin");
        let err = decrypt_file(
            &vcrypt_path,
            &blocked,
            &[UnlockCredential::Identity(&pq_id)],
            DecryptOptions::default(),
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PrivateOutputUnsupported);
        assert!(!blocked.exists());
    }

    // Decrypt using each of the 3 heterogeneous credentials (PQ identity, passphrase, VCR1 recovery).
    for (label, cred) in [
        ("pq", UnlockCredential::Identity(&pq_id)),
        ("pass", UnlockCredential::Passphrase(&passphrase)),
        ("recovery", UnlockCredential::RecoveryKey(&recovery_parsed)),
    ] {
        let mut dec_events = Vec::new();
        if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
            let out_path = dir.path().join(format!("restored-{label}.bin"));
            let open_report = decrypt_file(
                &vcrypt_path,
                &out_path,
                &[cred],
                DecryptOptions {
                    progress: Some(&mut |ev| dec_events.push(ev)),
                    ..DecryptOptions::default()
                },
            )
            .unwrap();
            assert_eq!(open_report.open.format, ContainerFormat::VcryptV1);
            assert_eq!(open_report.open.pqc.assessment, PqcAssessment::PostQuantum);
            assert_eq!(fs::read(&out_path).unwrap(), payload);
        } else {
            let ct_len = fs::metadata(&vcrypt_path).unwrap().len();
            let mut opened = Vec::new();
            let open_report = open_stream(
                fs::File::open(&vcrypt_path).unwrap(),
                &mut opened,
                &[cred],
                DecryptOptions {
                    known_ciphertext_bytes: Some(ct_len),
                    progress: Some(&mut |ev| dec_events.push(ev)),
                    ..DecryptOptions::default()
                },
            )
            .unwrap();
            assert_eq!(open_report.format, ContainerFormat::VcryptV1);
            assert_eq!(open_report.pqc.assessment, PqcAssessment::PostQuantum);
            assert_eq!(opened, payload);
        }
        assert!(
            dec_events
                .iter()
                .any(|e| matches!(e, ProgressEvent::TotalBytes(_)))
        );
    }

    // Tampered .vcrypt never publishes partial plaintext.
    let mut tampered = fs::read(&vcrypt_path).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    let tampered_path = dir.path().join("tampered.vcrypt");
    fs::write(&tampered_path, tampered).unwrap();
    if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
        let bad_out = dir.path().join("should-not-exist.bin");
        let err = decrypt_file(
            &tampered_path,
            &bad_out,
            &[UnlockCredential::Identity(&pq_id)],
            DecryptOptions::default(),
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthenticationFailed);
        assert!(!bad_out.exists());
    } else {
        let err = open_stream(
            fs::File::open(&tampered_path).unwrap(),
            &mut Vec::new(),
            &[UnlockCredential::Identity(&pq_id)],
            DecryptOptions::default(),
        )
        .unwrap_err();
        assert_eq!(
            err.code(),
            vaelcrypt::crypto::ErrorCode::AuthenticationFailed
        );
    }

    // Stream .vcrypt v1 -> standard .age (binary and armored) with zero plaintext staging.
    let export_key = generate_key(KeyGenKind::AgePq).unwrap();
    let export_id =
        Identity::parse_age(export_key.private_pem_or_bech32.as_str().unwrap()).unwrap();
    for (armor, name) in [(false, "exported.age"), (true, "exported.armored.age")] {
        let exported_path = dir.path().join(name);
        let export_report = export_file_to_age(
            &vcrypt_path,
            &exported_path,
            &[UnlockCredential::Identity(&pq_id)],
            &[SealTarget::Recipient(&export_key.public)],
            ExportToAgeOptions {
                armor,
                ..ExportToAgeOptions::default()
            },
        )
        .unwrap();
        assert_expected_ciphertext_publication(export_report.publication);
        assert_eq!(export_report.seal.format, ContainerFormat::Age);

        let inspect_age = inspect_file(&exported_path, &OpenLimits::default()).unwrap();
        assert_eq!(inspect_age.format, ContainerFormat::Age);
        assert_eq!(inspect_age.armored, armor);

        if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
            let dec_path = dir.path().join(format!("{name}.dec"));
            decrypt_file(
                &exported_path,
                &dec_path,
                &[UnlockCredential::Identity(&export_id)],
                DecryptOptions::default(),
            )
            .unwrap();
            assert_eq!(fs::read(&dec_path).unwrap(), payload);
        } else {
            let mut opened = Vec::new();
            open_stream(
                fs::File::open(&exported_path).unwrap(),
                &mut opened,
                &[UnlockCredential::Identity(&export_id)],
                DecryptOptions::default(),
            )
            .unwrap();
            assert_eq!(opened, payload);
        }
    }

    // Direct .age encrypt + decrypt (binary and armored).
    let small_path = dir.path().join("small.txt");
    fs::write(&small_path, b"direct age check").unwrap();
    for armor in [false, true] {
        let out_age = dir.path().join(format!("direct-{armor}.age"));
        let rep = encrypt_file(
            &small_path,
            &out_age,
            &[SealTarget::Recipient(&pq_key.public)],
            EncryptOptions {
                format: ContainerFormat::Age,
                armor,
                ..EncryptOptions::default()
            },
        )
        .unwrap();
        assert_eq!(rep.seal.format, ContainerFormat::Age);
        if vaelcrypt::PRIVATE_OUTPUT_AVAILABLE {
            let out_plain = dir.path().join(format!("direct-{armor}.txt"));
            decrypt_file(
                &out_age,
                &out_plain,
                &[UnlockCredential::Identity(&pq_id)],
                DecryptOptions::default(),
            )
            .unwrap();
            assert_eq!(fs::read(&out_plain).unwrap(), b"direct age check");
        } else {
            let mut out_plain = Vec::new();
            open_stream(
                fs::File::open(&out_age).unwrap(),
                &mut out_plain,
                &[UnlockCredential::Identity(&pq_id)],
                DecryptOptions::default(),
            )
            .unwrap();
            assert_eq!(out_plain, b"direct age check");
        }
    }
}

#[test]
fn recipient_target_spec_resolves_contacts_nested_lists_self_and_enforces_pqc_policy() {
    let dir = private_dir();
    let db_path = dir.path().join("keybook.sqlite3");
    let mut kb = Keybook::open(&db_path).unwrap();

    let alice_key = generate_key(KeyGenKind::AgePq).unwrap();
    let bob_key = generate_key(KeyGenKind::AgePq).unwrap();
    let ssh_classic = generate_key(KeyGenKind::SshEd25519).unwrap();
    let self_key = generate_key(KeyGenKind::AgePq).unwrap();
    let inline_key = generate_key(KeyGenKind::AgePq).unwrap();

    kb.add_local_contact("alice", &alice_key.public).unwrap();
    kb.add_local_contact("bob", &bob_key.public).unwrap();
    kb.add_local_contact("legacy", &ssh_classic.public).unwrap();

    kb.create_group("core").unwrap();
    kb.add_group_members("core", &[Member::Contact("alice".to_owned())])
        .unwrap();
    kb.create_group("eng").unwrap();
    kb.add_group_members(
        "eng",
        &[
            Member::Group("core".to_owned()),
            Member::Contact("bob".to_owned()),
        ],
    )
    .unwrap();

    let sender = SenderSettings::at(dir.path().join("sender-recipient"));
    sender.set(&self_key.public).unwrap();

    // Resolve inline key + duplicate contact + nested list + self.
    let spec = RecipientTargetSpec::new()
        .with_to("alice")
        .with_to(inline_key.public.as_str())
        .with_list("eng")
        .with_include_self(true);
    let resolved = spec.resolve(&kb, Some(&sender)).unwrap();
    assert!(resolved.included_self);
    assert!(resolved.is_post_quantum());
    assert_eq!(resolved.pqc_assessment, PqcAssessment::PostQuantum);
    // Deduplicated: alice + bob + inline_key + self_key = 4 unique keys.
    assert_eq!(resolved.recipients.len(), 4);
    assert_eq!(resolved.attributions.len(), 4);

    // Check attribution chain for self and nested list member bob.
    let self_attr = resolved
        .attributions
        .iter()
        .find(|a| a.recipient == self_key.public)
        .unwrap();
    assert!(
        self_attr
            .attribution_chains
            .contains(&vec!["self".to_owned()])
    );

    let bob_attr = resolved
        .attributions
        .iter()
        .find(|a| a.recipient == bob_key.public)
        .unwrap();
    assert!(
        bob_attr
            .attribution_chains
            .iter()
            .any(|c| c.first().map(String::as_str) == Some("@eng"))
    );

    // Resolve with classical SSH Ed25519 mixed in -> MixedClassical, rejected by StrictAll.
    let mixed_spec = RecipientTargetSpec::new()
        .with_to("alice")
        .with_to("legacy")
        .with_include_self(false);
    let mixed = mixed_spec.resolve(&kb, Some(&sender)).unwrap();
    assert!(!mixed.is_post_quantum());
    assert_eq!(mixed.pqc_assessment, PqcAssessment::MixedClassical);

    let msg = dir.path().join("secret.txt");
    fs::write(&msg, b"classified").unwrap();
    let err = encrypt_file(
        &msg,
        &dir.path().join("rejected.vcrypt"),
        &mixed.seal_targets(),
        EncryptOptions {
            pqc: PqcPolicy::new(PqcEnforcement::StrictAll),
            ..EncryptOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::PqcPolicyRejected);
    assert!(!dir.path().join("rejected.vcrypt").exists());
}

#[test]
fn facade_archive_tree_and_flat_roundtrips_for_vcrypt_and_age() {
    let dir = private_dir();
    let tree = dir.path().join("project");
    fs::create_dir_all(tree.join("sub")).unwrap();
    fs::write(tree.join("readme.md"), b"# project\n").unwrap();
    fs::write(tree.join("sub/data.bin"), [1, 2, 3, 4]).unwrap();

    let key = generate_key(KeyGenKind::AgePq).unwrap();
    let id = Identity::parse_age(key.private_pem_or_bech32.as_str().unwrap()).unwrap();

    for (format, flat, label) in [
        (ContainerFormat::VcryptV1, false, "tree-vcrypt"),
        (ContainerFormat::Age, false, "tree-age"),
        (ContainerFormat::VcryptV1, true, "flat-vcrypt"),
        (ContainerFormat::Age, true, "flat-age"),
    ] {
        let arc_path = dir.path().join(format!("{label}.arc"));
        let inputs = if flat {
            vec![tree.join("readme.md"), tree.join("sub/data.bin")]
        } else {
            vec![tree.clone()]
        };
        let created = create_archive(
            &inputs,
            &arc_path,
            &[SealTarget::Recipient(&key.public)],
            ArchiveOptions {
                format,
                flat,
                ..ArchiveOptions::default()
            },
        )
        .unwrap();
        assert_expected_ciphertext_publication(created.publication);
        assert_eq!(created.seal.format, format);

        let out_dir = dir.path().join(format!("out-{label}"));
        if vaelcrypt::ARCHIVE_OUTPUT_AVAILABLE {
            let extracted = extract_archive(
                fs::File::open(&arc_path).unwrap(),
                &out_dir,
                &[UnlockCredential::Identity(&id)],
                DecryptOptions::default(),
            )
            .unwrap();
            assert_eq!(extracted.publication, Publication::Synced);
            assert_eq!(extracted.open.format, format);

            if flat {
                assert_eq!(fs::read(out_dir.join("readme.md")).unwrap(), b"# project\n");
                assert_eq!(fs::read(out_dir.join("data.bin")).unwrap(), [1, 2, 3, 4]);
            } else {
                assert_eq!(
                    fs::read(out_dir.join("project/readme.md")).unwrap(),
                    b"# project\n"
                );
                assert_eq!(
                    fs::read(out_dir.join("project/sub/data.bin")).unwrap(),
                    [1, 2, 3, 4]
                );
            }
        } else {
            let err = extract_archive(
                fs::File::open(&arc_path).unwrap(),
                &out_dir,
                &[UnlockCredential::Identity(&id)],
                DecryptOptions::default(),
            )
            .unwrap_err();
            assert_eq!(err.code(), ErrorCode::ArchiveUnsupported);
            assert!(!out_dir.exists());
        }
    }
}

#[test]
fn facade_winzip_export_pq_envelope_verification() {
    let dir = private_dir();
    let doc = dir.path().join("invoice.pdf");
    fs::write(&doc, b"%PDF-1.7 synthetic").unwrap();

    let pq = generate_key(KeyGenKind::AgePq).unwrap();
    let pq_id = Identity::parse_age(pq.private_pem_or_bech32.as_str().unwrap()).unwrap();

    let out_dir = dir.path().join("zip-bundle");
    if !vaelcrypt::ARCHIVE_OUTPUT_AVAILABLE {
        let err = create_encrypted_zip(
            &[doc],
            &out_dir,
            ZipHandoff::Recipients(std::slice::from_ref(&pq.public)),
            ZipExportOptions {
                pqc: PqcPolicy::new(PqcEnforcement::StrictAll),
                ..ZipExportOptions::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ZipError);
        assert!(!out_dir.exists());
        return;
    }
    let report = create_encrypted_zip(
        &[doc],
        &out_dir,
        ZipHandoff::Recipients(std::slice::from_ref(&pq.public)),
        ZipExportOptions {
            pqc: PqcPolicy::new(PqcEnforcement::StrictAll),
            ..ZipExportOptions::default()
        },
    )
    .unwrap();
    assert_eq!(report.publication, Publication::Synced);
    assert!(report.display_password.is_none());
    let seal = report.seal_report.unwrap();
    assert_eq!(seal.format, ContainerFormat::Age);
    assert!(seal.classical_warning.is_none());

    let pass_plain = dir.path().join("password.txt");
    decrypt_file(
        &out_dir.join("password.age"),
        &pass_plain,
        &[UnlockCredential::Identity(&pq_id)],
        DecryptOptions::default(),
    )
    .unwrap();
    let env_text = fs::read_to_string(&pass_plain).unwrap();
    let mut lines = env_text.lines();
    assert_eq!(lines.next(), Some("vaelcrypt-zip-password-v1"));
    let sha_line = lines.next().unwrap();
    let pass_line = lines.next().unwrap();
    assert!(lines.next().is_none());

    let zip_bytes = fs::read(out_dir.join("archive.zip")).unwrap();
    let digest: [u8; 32] = Sha256::digest(&zip_bytes).into();
    let mut expected_sha = String::from("sha256:");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(expected_sha, "{b:02x}");
    }
    assert_eq!(sha_line, expected_sha);

    let zip_pw = pass_line.strip_prefix("password:").unwrap();
    assert_eq!(zip_pw.len(), 43);
    assert!(seven_zip_tests(&out_dir.join("archive.zip"), zip_pw));
}

#[test]
fn facade_root_exports_and_sorted_self_inclusion_order() {
    // Verify newly re-exported items are reachable at `vaelcrypt::` root.
    assert_ne!(std::any::type_name::<ContactSummary>(), "");
    assert_ne!(std::any::type_name::<ResolvedRecipientSummary>(), "");
    assert_ne!(std::any::type_name::<ArchiveCreateReport>(), "");
    assert_ne!(std::any::type_name::<ArchiveExtractReport>(), "");
    let key = generate_key(KeyGenKind::AgePq).unwrap();
    let id = Identity::parse_age(key.private_pem_or_bech32.as_str().unwrap()).unwrap();
    let mut sealed = Vec::new();
    let seal_rep = seal_stream(
        b"facade-stream".as_slice(),
        &mut sealed,
        &[SealTarget::Recipient(&key.public)],
        EncryptOptions::default(),
    )
    .unwrap();
    assert_eq!(seal_rep.format, ContainerFormat::VcryptV1);
    let info = inspect_stream(sealed.as_slice(), &OpenLimits::default()).unwrap();
    assert_eq!(info.format, ContainerFormat::VcryptV1);
    let mut opened = Vec::new();
    let open_rep = open_stream(
        sealed.as_slice(),
        &mut opened,
        &[UnlockCredential::Identity(&id)],
        DecryptOptions::default(),
    )
    .unwrap();
    assert_eq!(open_rep.format, ContainerFormat::VcryptV1);
    assert_eq!(opened, b"facade-stream");
    let mut exported = Vec::new();
    let export_rep = export_to_age_stream(
        sealed.as_slice(),
        &mut exported,
        &[UnlockCredential::Identity(&id)],
        &[SealTarget::Recipient(&key.public)],
        ExportToAgeOptions::default(),
    )
    .unwrap();
    assert_eq!(export_rep.format, ContainerFormat::Age);
    assert_ne!(std::any::type_name_of_val(&fetch_keys), "");
    assert!(
        extract_unverified_ssh_public_key(b"".as_slice())
            .unwrap()
            .is_none()
    );

    let err = RecipientTargetSpec::new()
        .resolve_optional(None, None)
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::NoRecipients);
    assert!(!err.to_string().contains("--to"));

    let dir = private_dir();
    let mut pairs = [
        generate_key(KeyGenKind::AgePq).unwrap().public,
        generate_key(KeyGenKind::AgePq).unwrap().public,
    ];
    pairs.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    let self_rec = &pairs[0];
    let other_rec = &pairs[1];

    let sender_path = dir.path().join("sender.toml");
    let sender = SenderSettings::at(sender_path);
    sender.set(self_rec).unwrap();

    let resolved = RecipientTargetSpec::new()
        .with_to(other_rec.as_str())
        .with_include_self(true)
        .resolve_optional(None, Some(&sender))
        .unwrap();
    assert!(resolved.included_self);
    assert_eq!(resolved.recipients.len(), 2);
    assert_eq!(resolved.recipients[0].as_str(), self_rec.as_str());
    assert_eq!(resolved.recipients[1].as_str(), other_rec.as_str());
    assert_eq!(
        resolved.attributions[0].recipient.as_str(),
        self_rec.as_str()
    );
    assert_eq!(
        resolved.attributions[1].recipient.as_str(),
        other_rec.as_str()
    );
}
