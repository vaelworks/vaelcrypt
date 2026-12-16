//! Progress observer tests for `create_archive` and `extract_archive`.

#![cfg(target_os = "linux")]

use std::{fs, os::unix::fs::PermissionsExt};

use neotales_crypto_file::{
    ContainerFormat, DecryptOptions, Identity, KeyGenKind, ProgressEvent, SealTarget,
    UnlockCredential, generate_key,
};
use vaelcrypt_archive::{ArchiveOptions, create_archive, extract_archive};

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::home_dir().unwrap())
        .unwrap()
}

fn assert_monotonic_bytes(events: &[ProgressEvent], expect_unlock: bool) {
    assert_eq!(events.first(), Some(&ProgressEvent::Preparing));
    assert_eq!(events.last(), Some(&ProgressEvent::Finalizing));
    if expect_unlock {
        assert!(events.contains(&ProgressEvent::Unlocking));
    }
    let mut total = 0;
    for event in events {
        if let ProgressEvent::Bytes(bytes) = *event {
            assert!(bytes >= total, "cumulative bytes must not decrease");
            total = bytes;
        }
    }
    assert!(total > 0, "expected nonzero ProgressEvent::Bytes");
}

#[test]
fn archive_and_extract_observers_report_ordered_events_for_vcrypt_and_age() {
    let dir = private_dir();
    let inputs = [
        dir.path().join("first.bin"),
        dir.path().join("empty.bin"),
        dir.path().join("last.bin"),
    ];
    fs::write(&inputs[0], vec![1u8; 258 * 1024 + 17]).unwrap();
    fs::write(&inputs[1], []).unwrap();
    fs::write(&inputs[2], vec![2u8; 1024]).unwrap();

    let key = generate_key(KeyGenKind::AgePq).unwrap();
    let identity = Identity::parse_age(key.private_pem_or_bech32.as_str().unwrap()).unwrap();

    for (idx, format) in [ContainerFormat::VcryptV1, ContainerFormat::Age]
        .into_iter()
        .enumerate()
    {
        let archive_path = dir.path().join(format!("bundle-{idx}.arc"));
        let mut sealed = Vec::new();
        let created = create_archive(
            &inputs,
            &archive_path,
            &[SealTarget::Recipient(&key.public)],
            ArchiveOptions {
                format,
                flat: true,
                progress: Some(&mut |event| sealed.push(event)),
                ..ArchiveOptions::default()
            },
        )
        .unwrap();
        assert_eq!(created.publication, vaelcrypt_archive::Publication::Synced);
        assert_monotonic_bytes(&sealed, false);

        let dest = dir.path().join(format!("restored-{idx}"));
        let mut opened = Vec::new();
        let extracted = extract_archive(
            fs::File::open(&archive_path).unwrap(),
            &dest,
            &[UnlockCredential::Identity(&identity)],
            DecryptOptions {
                progress: Some(&mut |event| opened.push(event)),
                ..DecryptOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            extracted.publication,
            vaelcrypt_archive::Publication::Synced
        );
        assert_monotonic_bytes(&opened, true);
        assert_eq!(
            fs::read(dest.join("first.bin")).unwrap().len(),
            258 * 1024 + 17
        );
    }
}
