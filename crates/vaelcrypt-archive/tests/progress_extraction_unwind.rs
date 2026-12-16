//! Panic-unwind cleanup and extraction slot release tests.

#![cfg(target_os = "linux")]

use std::{fs, os::unix::fs::PermissionsExt, panic};

use neotales_crypto_file::{
    DecryptOptions, Identity, KeyGenKind, ProgressEvent, SealTarget, UnlockCredential, generate_key,
};
use vaelcrypt_archive::{ArchiveOptions, ErrorCode, Publication, create_archive, extract_archive};

// This binary has only one test so a broken extraction slot cannot poison
// unrelated cases. The retry below deliberately runs in the same process.
#[test]
fn observer_panic_unwinds_cleans_staging_and_releases_extraction_slot() {
    let temp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::home_dir().unwrap())
        .unwrap();
    let root = temp.path();
    let key = generate_key(KeyGenKind::AgePq).unwrap();
    let load_id = || Identity::parse_age(key.private_pem_or_bech32.as_str().unwrap()).unwrap();
    let source = root.join("source");
    fs::write(&source, b"payload").unwrap();
    let archive = root.join("archive.tar.zst.vcrypt");
    let created = create_archive(
        &[source],
        &archive,
        &[SealTarget::Recipient(&key.public)],
        ArchiveOptions::default(),
    )
    .unwrap();
    assert_eq!(created.publication, Publication::Synced);
    let ciphertext = fs::read(archive).unwrap();
    let destination = root.join("destination");
    let competing = root.join("competing");

    let caught = panic::catch_unwind(|| {
        let id = load_id();
        let result = extract_archive(
            ciphertext.as_slice(),
            &destination,
            &[UnlockCredential::Identity(&id)],
            DecryptOptions {
                progress: Some(&mut |event| match event {
                    ProgressEvent::Unlocking => {
                        let attempt = extract_archive(
                            ciphertext.as_slice(),
                            &competing,
                            &[UnlockCredential::Identity(&id)],
                            DecryptOptions::default(),
                        );
                        assert_eq!(attempt.unwrap_err().code(), ErrorCode::LimitExceeded);
                    }
                    ProgressEvent::Finalizing => panic::panic_any("test observer panic"),
                    _ => {}
                }),
                ..DecryptOptions::default()
            },
        );
        panic!("did not propagate the observer panic: {result:?}");
    });
    assert_eq!(
        caught.unwrap_err().downcast_ref::<&str>(),
        Some(&"test observer panic")
    );
    assert!(!destination.exists() && !competing.exists());
    assert!(!fs::read_dir(root).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".vaelcrypt-stage-")
    }));

    let id = load_id();
    let extracted = extract_archive(
        ciphertext.as_slice(),
        &destination,
        &[UnlockCredential::Identity(&id)],
        DecryptOptions::default(),
    )
    .unwrap();
    assert_eq!(extracted.publication, Publication::Synced);
    assert_eq!(fs::read(destination.join("source")).unwrap(), b"payload");
}
