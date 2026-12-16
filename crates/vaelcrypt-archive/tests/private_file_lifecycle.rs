//! Private file staging lifecycle, process termination, and collision tests.

#![cfg(any(
    target_os = "linux",
    all(
        feature = "experimental-private-output",
        any(target_os = "macos", windows)
    )
))]

use std::{
    fs,
    io::{Read, Seek, Write},
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

use vaelcrypt_archive::{ErrorCode, write_new_file};

#[test]
fn private_writer_can_rewind_and_read_back_before_publication() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("verified");
    let fixture = b"read/write staging fixture";
    write_new_file(&path, |file| {
        file.write_all(fixture)?;
        file.rewind()?;
        let mut read_back = Vec::new();
        file.read_to_end(&mut read_back)?;
        assert_eq!(read_back, fixture);
        assert!(!path.exists());
        Ok(())
    })
    .unwrap();
    assert_eq!(fs::read(path).unwrap(), fixture);
}

#[test]
fn a_failed_writer_leaves_no_final_file_or_private_stage() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("result");
    let result = write_new_file(&path, |file| {
        file.write_all(b"unpublished fixture")?;
        Err(std::io::Error::from(std::io::ErrorKind::StorageFull).into())
    });
    let err = result.unwrap_err();
    assert_eq!(err.code(), ErrorCode::Io);
    assert_eq!(
        err.io_error().unwrap().kind(),
        std::io::ErrorKind::StorageFull
    );
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn current_process_exit_releases_unpublished_stage() {
    const STAGE_TEST: &str = "VAELCRYPT_STAGE_TEST_DIRECTORY";
    if let Some(root) = std::env::var_os(STAGE_TEST) {
        let root = Path::new(&root);
        write_new_file(&root.join("private").join("result"), |file| {
            file.write_all(b"unpublished fixture")?;
            file.sync_all()?;
            fs::write(root.join("ready"), [])?;
            loop {
                std::thread::park();
            }
        })
        .unwrap();
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let private = root.join("private");
    fs::create_dir(&private).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "current_process_exit_releases_unpublished_stage"])
        .env(STAGE_TEST, root)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let ready = loop {
        if child.try_wait().unwrap().is_some() || Instant::now() >= deadline {
            break false;
        }
        if root.join("ready").exists() {
            break true;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let entries = fs::read_dir(&private)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    let target_existed = private.join("result").exists();
    #[cfg(windows)]
    let staging_inaccessible = entries.len() == 1
        && entries[0]
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(".vaelcrypt-private-")
        && fs::read(&entries[0]).is_err();
    let _ = child.kill();
    assert!(!child.wait().unwrap().success());
    assert!(ready, "writer never reached the staging checkpoint");
    assert!(!target_existed);
    #[cfg(unix)]
    assert!(entries.is_empty(), "Unix plaintext must remain unnamed");
    #[cfg(windows)]
    assert!(
        staging_inaccessible,
        "Windows stage must reject shared data reads"
    );
    assert_eq!(fs::read_dir(&private).unwrap().count(), 0);
}

#[test]
fn termination_after_publication_keeps_only_the_completed_file() {
    const STAGE_TEST: &str = "VAELCRYPT_AFTER_COMMIT_TEST_DIRECTORY";
    if let Some(root) = std::env::var_os(STAGE_TEST) {
        let root = Path::new(&root);
        write_new_file(&root.join("result"), |file| {
            file.write_all(b"completed fixture")?;
            Ok(())
        })
        .unwrap();
        fs::write(root.join("ready"), []).unwrap();
        loop {
            std::thread::park();
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "termination_after_publication_keeps_only_the_completed_file",
        ])
        .env(STAGE_TEST, root)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let ready = loop {
        if child.try_wait().unwrap().is_some() || Instant::now() >= deadline {
            break false;
        }
        if root.join("ready").exists() {
            break true;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let _ = child.kill();
    assert!(!child.wait().unwrap().success());
    assert!(ready, "writer never reached the committed checkpoint");
    assert_eq!(fs::read(root.join("result")).unwrap(), b"completed fixture");
    assert_eq!(fs::read_dir(root).unwrap().count(), 2);
}

#[test]
fn late_collision_keeps_the_competing_file_and_cleans_the_stage() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("résultat.txt");
    let outcome = write_new_file(&path, |file| {
        file.write_all(b"discard me")?;
        fs::write(&path, b"keep me")?;
        Ok(())
    });
    assert_eq!(outcome.unwrap_err().code(), ErrorCode::OutputExists);
    assert_eq!(fs::read(&path).unwrap(), b"keep me");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}
