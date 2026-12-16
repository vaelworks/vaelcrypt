// Unit test rationale (code-ergonomics.md case 1 & 2): exercises crate-private
// `native_archive::pack` / `native_archive::extract` / `Stage` error and boundary paths
// alongside public archive pipeline invariants.
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use neotales_crypto_file::{
    ContainerFormat, DecryptOptions, EncryptOptions, Identity, KeyGenKind, SealTarget,
    UnlockCredential, generate_key, open_stream, seal_stream,
};
use tempfile::TempDir;

use super::error::ArchiveError;
use super::extract::{self, ExtractOptions, ExtractSummary};
use super::{ArchiveOptions, create_archive, extract_archive};
use crate::{ErrorCode, Publication};

static EXTRACT_TEST_LOCK: Mutex<()> = Mutex::new(());

fn lock_extract_test() -> MutexGuard<'static, ()> {
    EXTRACT_TEST_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn tempdir() -> std::io::Result<TempDir> {
    use std::os::unix::fs::PermissionsExt;
    let home = std::env::home_dir().expect("a home directory for private extraction tests");
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(home)
}

fn extract(
    input: impl Read,
    dest: &Path,
    options: &ExtractOptions,
) -> Result<ExtractSummary, ArchiveError> {
    extract::extract(input, dest, options, || Ok(()))
}

fn write_tree(root: &Path) {
    fs::create_dir_all(root.join("nested")).unwrap();
    fs::create_dir_all(root.join("empty")).unwrap();
    fs::write(root.join("a.txt"), b"hello\n").unwrap();
    fs::write(root.join("nested/b.bin"), [0, 1, 2, 3, 255]).unwrap();
    fs::write(root.join("zero.bin"), []).unwrap();
    fs::write(root.join("héllo.txt"), "unicode\n").unwrap();
}

fn pack_vec(inputs: &[PathBuf]) -> Vec<u8> {
    let mut out = Vec::new();
    pack(&mut out, inputs).unwrap();
    out
}

fn pack(writer: impl Write, inputs: &[PathBuf]) -> Result<super::pack::PackSummary, ArchiveError> {
    super::pack::pack(writer, inputs, None)
}

fn gen_pq_pair() -> (neotales_crypto_file::Recipient, Identity) {
    let key = generate_key(KeyGenKind::AgePq).unwrap();
    let id = Identity::parse_age(key.private_pem_or_bech32.as_str().unwrap()).unwrap();
    (key.public, id)
}

#[test]
fn pack_rejects_an_input_alias_of_the_open_staging_file() {
    let temp = tempdir().unwrap();
    let stage = tempfile::NamedTempFile::new_in(temp.path()).unwrap();
    let source = temp.path().join("tree");
    fs::create_dir(&source).unwrap();
    fs::hard_link(stage.path(), source.join("alias")).unwrap();
    let err = super::pack::pack(
        std::io::sink(),
        &[source],
        Some(&stage.as_file().metadata().unwrap()),
    )
    .unwrap_err();
    assert!(matches!(err, ArchiveError::StagingInInput));
}

fn zstd(bytes: &[u8]) -> Vec<u8> {
    zstd::encode_all(bytes, 3).unwrap()
}

#[test]
fn roundtrip_preserves_files_and_empty_directories() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);

    let archive = pack_vec(std::slice::from_ref(&source));
    assert_ne!(archive.len(), 0);

    let dest = temp.path().join("out");
    let summary = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap();

    assert_eq!(summary.files, 4);
    assert_eq!(summary.directories, 3);
    assert_eq!(fs::read(dest.join("tree/a.txt")).unwrap(), b"hello\n");
    assert_eq!(
        fs::read(dest.join("tree/nested/b.bin")).unwrap(),
        [0, 1, 2, 3, 255]
    );
    assert_eq!(fs::read(dest.join("tree/zero.bin")).unwrap(), b"");
    assert_eq!(
        fs::read_to_string(dest.join("tree/héllo.txt")).unwrap(),
        "unicode\n"
    );
    assert!(dest.join("tree/empty").is_dir());
}

#[test]
fn pack_rejects_duplicate_root_basenames() {
    let temp = tempdir().unwrap();
    fs::create_dir_all(temp.path().join("a/tree")).unwrap();
    fs::create_dir_all(temp.path().join("b/tree")).unwrap();
    fs::write(temp.path().join("a/tree/one.txt"), b"one").unwrap();
    fs::write(temp.path().join("b/tree/two.txt"), b"two").unwrap();

    let mut sink = Vec::new();
    let err = pack(
        &mut sink,
        &[temp.path().join("a/tree"), temp.path().join("b/tree")],
    )
    .unwrap_err();
    assert_eq!(err.code(), "path_conflict");
}

#[cfg(unix)]
#[test]
fn pack_rejects_symlink_inputs() {
    use std::os::unix::fs::symlink;

    let temp = tempdir().unwrap();
    fs::write(temp.path().join("real.txt"), b"real").unwrap();
    symlink("real.txt", temp.path().join("link.txt")).unwrap();

    let mut sink = Vec::new();
    let err = pack(&mut sink, &[temp.path().join("link.txt")]).unwrap_err();
    assert_eq!(err.code(), "unsupported_input");
}

#[cfg(unix)]
#[test]
fn pack_rejects_symlink_inside_a_tree() {
    use std::os::unix::fs::symlink;

    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("real.txt"), b"real").unwrap();
    symlink("real.txt", source.join("link.txt")).unwrap();

    let mut sink = Vec::new();
    let err = pack(&mut sink, std::slice::from_ref(&source)).unwrap_err();
    assert_eq!(err.code(), "unsupported_input");
}

#[cfg(unix)]
#[test]
fn pack_rejects_case_only_collisions() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("A.txt"), b"upper").unwrap();
    fs::write(source.join("a.txt"), b"lower").unwrap();

    let mut sink = Vec::new();
    let err = pack(&mut sink, std::slice::from_ref(&source)).unwrap_err();
    assert_eq!(err.code(), "path_conflict");
}

#[test]
fn rejects_parent_traversal() {
    let temp = tempdir().unwrap();
    let dest = temp.path().join("dest");
    let archive = zstd_tar_entry("../escaped.txt", b'0', "", b"pwn");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();

    assert_eq!(err.code(), "unsafe_path");
    assert!(!temp.path().join("escaped.txt").exists());
    assert!(!dest.exists());
}

#[test]
fn rejects_absolute_drive_and_backslash_paths() {
    let temp = tempdir().unwrap();
    let dest = temp.path().join("dest");

    for name in [
        "/etc/passwd",
        "C:/evil",
        "..\\evil",
        "a/../../b",
        "CON",
        "bad:name",
    ] {
        let archive = zstd_tar_entry(name, b'0', "", b"pwn");
        let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
        assert_eq!(err.code(), "unsafe_path", "name {name:?} was not rejected");
    }
}

#[test]
fn accepts_dot_prefixed_paths() {
    let temp = tempdir().unwrap();
    let archive = zstd_tar_entry("./ok.txt", b'0', "", b"ok");
    let dest = temp.path().join("dest");

    let summary = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap();

    assert_eq!(summary.files, 1);
    assert_eq!(fs::read(dest.join("ok.txt")).unwrap(), b"ok");
}

#[test]
fn rejects_links_and_special_entries() {
    let temp = tempdir().unwrap();
    let dest = temp.path().join("dest");

    let cases = [
        ("link", b'2', "/etc/passwd"),
        ("hard", b'1', "target"),
        ("fifo", b'6', ""),
        ("char", b'3', ""),
    ];

    for (name, kind, target) in cases {
        let archive = zstd_tar_entry(name, kind, target, b"");
        let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
        assert_eq!(
            err.code(),
            "unsupported_entry",
            "entry {name:?} kind {kind:?} was not rejected"
        );
        assert!(!dest.join(name).exists());
    }
}

#[test]
fn refuses_to_clobber_existing_output_file() {
    let temp = tempdir().unwrap();
    fs::write(temp.path().join("known.txt"), b"new").unwrap();
    let archive = pack_vec(&[temp.path().join("known.txt")]);

    let dest = temp.path().join("dest");
    fs::create_dir_all(&dest).unwrap();
    fs::write(dest.join("known.txt"), b"original").unwrap();

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();

    assert_eq!(err.code(), "output_exists");
    assert_eq!(fs::read(dest.join("known.txt")).unwrap(), b"original");
}

#[test]
fn refuses_duplicate_entries_without_clobbering() {
    let temp = tempdir().unwrap();
    let mut tar = Vec::new();
    tar.extend(tar_with_entry("dup.txt", b'0', "", b"first"));
    tar.extend(tar_with_entry("dup.txt", b'0', "", b"second"));
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);

    let dest = temp.path().join("dest");
    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();

    assert_eq!(err.code(), "path_conflict");
    assert!(!dest.exists());
}

#[cfg(unix)]
#[test]
fn rejects_symlink_in_output_parent_chain() {
    use std::os::unix::fs::symlink;

    let temp = tempdir().unwrap();
    let outside = temp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let linked_parent = temp.path().join("linked-parent");
    symlink(&outside, &linked_parent).unwrap();
    let dest = linked_parent.join("out");

    let archive = zstd_tar_entry("sub/pwn.txt", b'0', "", b"pwn");
    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();

    assert_eq!(err.code(), "unsafe_destination");
    assert!(!outside.join("out").exists());
}

#[test]
fn enforces_byte_and_entry_limits() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);
    let archive = pack_vec(&[source]);

    let dest = temp.path().join("out");
    let err = extract(
        archive.as_slice(),
        &dest,
        &ExtractOptions {
            max_entries: 100,
            max_total_bytes: 1,
            ..ExtractOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), "limit_exceeded");

    let dest = temp.path().join("out2");
    let err = extract(
        archive.as_slice(),
        &dest,
        &ExtractOptions {
            max_entries: 1,
            max_total_bytes: 1 << 30,
            ..ExtractOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), "limit_exceeded");
}

#[test]
fn vcrypt_and_age_roundtrip_over_the_archive_stream() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);
    let archive = pack_vec(&[source]);

    let (recipient, identity) = gen_pq_pair();
    for format in [ContainerFormat::VcryptV1, ContainerFormat::Age] {
        let mut ciphertext = Vec::new();
        seal_stream(
            archive.as_slice(),
            &mut ciphertext,
            &[SealTarget::Recipient(&recipient)],
            EncryptOptions {
                format,
                ..EncryptOptions::default()
            },
        )
        .unwrap();

        let mut decrypted = Vec::new();
        open_stream(
            ciphertext.as_slice(),
            &mut decrypted,
            &[UnlockCredential::Identity(&identity)],
            DecryptOptions::default(),
        )
        .unwrap();
        assert_eq!(decrypted, archive);

        let dest = temp.path().join(format!("out-{format:?}"));
        extract(decrypted.as_slice(), &dest, &ExtractOptions::default()).unwrap();
        assert_eq!(fs::read(dest.join("tree/a.txt")).unwrap(), b"hello\n");
    }
}

#[test]
fn long_paths_roundtrip_through_gnu_long_names() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    let long = "x".repeat(150);
    fs::create_dir_all(source.join(&long)).unwrap();
    fs::write(source.join(&long).join("long.txt"), b"long\n").unwrap();

    let archive = pack_vec(std::slice::from_ref(&source));
    let dest = temp.path().join("out");
    extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap();

    assert_eq!(
        fs::read(dest.join("tree").join(&long).join("long.txt")).unwrap(),
        b"long\n"
    );
}

#[test]
fn rejects_directory_entry_with_data() {
    let temp = tempdir().unwrap();
    let archive = zstd_tar_entry("d", b'5', "", b"x");
    let err = extract(
        archive.as_slice(),
        &temp.path().join("out"),
        &ExtractOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), "malformed_entry");
}

#[test]
fn rejects_symlink_destination() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let temp = tempdir().unwrap();
        let dest = temp.path().join("dest");
        let outside = temp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, &dest).unwrap();

        let archive = zstd_tar_entry("pwn.txt", b'0', "", b"pwn");
        let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
        assert_eq!(err.code(), "output_exists");
        assert!(!outside.join("pwn.txt").exists());
    }
}

fn zstd_tar_entry(name: &str, kind: u8, linkname: &str, data: &[u8]) -> Vec<u8> {
    let mut tar = tar_with_entry(name, kind, linkname, data);
    tar.extend([0u8; 1024]);
    zstd(&tar)
}

#[test]
fn truncated_zstd_publishes_nothing() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);
    let mut archive = pack_vec(std::slice::from_ref(&source));
    archive.truncate(archive.len().saturating_sub(4));

    let dest = temp.path().join("out");
    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert!(matches!(err.code(), "io" | "malformed_entry"), "{err}");
    assert!(!dest.exists());
}

#[test]
fn trailing_bytes_after_zstd_frame_publish_nothing() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);
    let mut archive = pack_vec(std::slice::from_ref(&source));
    archive.extend_from_slice(b"trailing");

    let dest = temp.path().join("out");
    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "malformed_entry");
    assert!(!dest.exists());
}

#[test]
fn missing_tar_terminator_publishes_nothing() {
    let temp = tempdir().unwrap();
    let archive = zstd(&tar_with_entry("only.txt", b'0', "", b"only"));
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "malformed_entry");
    assert!(!dest.exists());
}

#[test]
fn oversized_extension_is_bounded_before_allocation() {
    let temp = tempdir().unwrap();
    let mut tar = tar_with_entry("././@LongLink", b'L', "", &vec![b'x'; 4096]);
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);
    let dest = temp.path().join("out");

    let err = extract(
        archive.as_slice(),
        &dest,
        &ExtractOptions {
            max_extension_bytes: 1024,
            ..ExtractOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), "limit_exceeded");
    assert!(!dest.exists());
}

#[test]
fn unsupported_type_is_rejected_before_its_data_is_read() {
    let temp = tempdir().unwrap();
    let mut tar = raw_header("huge", b'S', "", 4 * 1024 * 1024 * 1024).to_vec();
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "unsupported_entry");
    assert!(!dest.exists());
}

#[test]
fn metadata_and_depth_budgets_publish_nothing() {
    let temp = tempdir().unwrap();
    let archive = zstd(&{
        let mut tar = tar_with_entry("deep/leaf.txt", b'0', "", b"x");
        tar.extend([0u8; 1024]);
        tar
    });

    let dest = temp.path().join("out-meta");
    let err = extract(
        archive.as_slice(),
        &dest,
        &ExtractOptions {
            max_metadata_bytes: 100,
            ..ExtractOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), "limit_exceeded");
    assert!(!dest.exists());

    let dest = temp.path().join("out-depth");
    let err = extract(
        archive.as_slice(),
        &dest,
        &ExtractOptions {
            max_path_depth: 1,
            ..ExtractOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), "limit_exceeded");
    assert!(!dest.exists());
}

#[cfg(unix)]
#[test]
fn extracted_modes_are_private_not_archive_selected() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);
    let archive = pack_vec(std::slice::from_ref(&source));

    let dest = temp.path().join("out");
    extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap();

    let file_mode = fs::metadata(dest.join("tree/a.txt"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let dir_mode = fs::metadata(dest.join("tree"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(file_mode, 0o600);
    assert_eq!(dir_mode, 0o700);
}

#[test]
fn untrusted_path_text_is_escaped_in_errors() {
    let temp = tempdir().unwrap();
    let archive = zstd_tar_entry("bad\x1b[31m.txt", b'0', "", b"x");
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "unsafe_path");
    assert!(!err.to_string().contains('\x1b'));
    assert!(!dest.exists());
}

#[test]
fn zstd_window_limit_is_enforced() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);
    let archive = pack_vec(std::slice::from_ref(&source));
    let dest = temp.path().join("out");

    let err = extract(
        archive.as_slice(),
        &dest,
        &ExtractOptions {
            max_window_log: 10,
            ..ExtractOptions::default()
        },
    )
    .unwrap_err();
    assert!(!dest.exists());
    let _ = err;
}

#[test]
fn large_file_body_streams_through_staging() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    fs::create_dir_all(&source).unwrap();
    let payload = vec![0xAB; 16 * 1024 * 1024];
    fs::write(source.join("large.bin"), &payload).unwrap();
    let archive = pack_vec(std::slice::from_ref(&source));

    let dest = temp.path().join("out");
    extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap();
    assert_eq!(fs::read(dest.join("tree/large.bin")).unwrap(), payload);
}

#[cfg(unix)]
#[test]
fn authentication_failure_publishes_nothing() {
    let _guard = lock_extract_test();
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    write_tree(&source);
    let archive = pack_vec(std::slice::from_ref(&source));

    let (recipient, identity) = gen_pq_pair();
    let mut ciphertext = Vec::new();
    seal_stream(
        archive.as_slice(),
        &mut ciphertext,
        &[SealTarget::Recipient(&recipient)],
        EncryptOptions::default(),
    )
    .unwrap();
    ciphertext.pop();

    let dest = temp.path().join("out");
    let err = extract_archive(
        ciphertext.as_slice(),
        &dest,
        &[UnlockCredential::Identity(&identity)],
        DecryptOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Crypto);
    assert!(!dest.exists(), "destination published despite auth failure");
}

#[cfg(unix)]
#[test]
fn refuses_a_group_writable_destination_parent() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempdir().unwrap();
    let parent = temp.path().join("shared");
    fs::create_dir_all(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();

    let archive = zstd_tar_entry("x.txt", b'0', "", b"x");
    let dest = parent.join("out");
    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "unsafe_destination");
    assert!(!dest.exists());
}

#[test]
fn case_only_ancestor_aliases_are_rejected() {
    let temp = tempdir().unwrap();
    let mut tar = Vec::new();
    tar.extend(tar_with_entry("a/x.txt", b'0', "", b"x"));
    tar.extend(tar_with_entry("A/y.txt", b'0', "", b"y"));
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "path_conflict");
    assert!(!dest.exists());
}

#[cfg(unix)]
#[test]
fn pack_rejects_case_only_ancestor_aliases() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("tree");
    fs::create_dir_all(source.join("a")).unwrap();
    fs::create_dir_all(source.join("A")).unwrap();
    fs::write(source.join("a/x.txt"), b"x").unwrap();
    fs::write(source.join("A/y.txt"), b"y").unwrap();

    let mut sink = Vec::new();
    let err = pack(&mut sink, std::slice::from_ref(&source)).unwrap_err();
    assert_eq!(err.code(), "path_conflict");
}

#[test]
fn unicode_normalization_aliases_are_rejected() {
    let temp = tempdir().unwrap();
    let mut tar = Vec::new();
    tar.extend(tar_with_entry("caf\u{e9}.txt", b'0', "", b"nfc"));
    tar.extend(tar_with_entry("cafe\u{301}.txt", b'0', "", b"nfd"));
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "path_conflict");
    assert!(!dest.exists());
}

#[test]
fn dot_normalized_aliases_are_rejected() {
    let temp = tempdir().unwrap();
    let mut tar = Vec::new();
    tar.extend(tar_with_entry("./a.txt", b'0', "", b"one"));
    tar.extend(tar_with_entry("a.txt", b'0', "", b"two"));
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "path_conflict");
    assert!(!dest.exists());
}

#[test]
fn duplicate_directories_are_rejected() {
    let temp = tempdir().unwrap();
    let mut tar = Vec::new();
    tar.extend(tar_with_entry("d", b'5', "", b""));
    tar.extend(tar_with_entry("d", b'5', "", b""));
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "path_conflict");
    assert!(!dest.exists());
}

#[test]
fn case_only_names_are_rejected() {
    let temp = tempdir().unwrap();
    let mut tar = Vec::new();
    tar.extend(tar_with_entry("A.txt", b'0', "", b"a"));
    tar.extend(tar_with_entry("a.txt", b'0', "", b"b"));
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "path_conflict");
    assert!(!dest.exists());
}

#[test]
fn pax_size_disagreement_is_rejected() {
    let temp = tempdir().unwrap();
    let pax = pax_record("size", "3");
    let mut tar = Vec::new();
    tar.extend(raw_header("././@PaxHeader", b'x', "", pax.len() as u64));
    tar.extend(&pax);
    tar.extend(vec![0u8; padding_len(pax.len())]);
    tar.extend(raw_header("x.txt", b'0', "", 1));
    tar.extend(b"x");
    tar.extend(vec![0u8; padding_len(1)]);
    tar.extend([0u8; 1024]);
    let archive = zstd(&tar);
    let dest = temp.path().join("out");

    let err = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();
    assert_eq!(err.code(), "malformed_entry");
    assert!(!dest.exists());
}

#[test]
fn staging_is_cleaned_up_after_late_failure() {
    let temp = tempdir().unwrap();
    let mut archive = pack_vec(&[{
        let source = temp.path().join("tree");
        write_tree(&source);
        source
    }]);
    archive.truncate(archive.len().saturating_sub(4));
    let dest = temp.path().join("out");

    let _ = extract(archive.as_slice(), &dest, &ExtractOptions::default()).unwrap_err();

    assert!(!dest.exists());
    assert_eq!(stages(temp.path()).count(), 0);
}

#[test]
fn refuses_checksum_errors_and_concatenated_zstd_frames() {
    let temp = tempdir().unwrap();
    let source = temp.path().join("file");
    fs::write(&source, b"archive test").unwrap();
    let mut bad_checksum = pack_vec(&[source]);
    let valid = bad_checksum.clone();
    *bad_checksum.last_mut().unwrap() ^= 1;
    let joined = [valid.as_slice(), valid.as_slice()].concat();
    for stream in [bad_checksum, joined] {
        let dest = temp.path().join("out");
        assert!(extract(stream.as_slice(), &dest, &ExtractOptions::default()).is_err());
        assert!(!dest.exists());
        assert_eq!(stages(temp.path()).count(), 0);
    }
}

#[test]
fn enforces_directory_path_and_trailer_limits() {
    let temp = tempdir().unwrap();
    let mut tar = tar_with_entry("a/b/c", b'0', "", b"content");
    tar.extend([0; 1536]);
    let stream = zstd(&tar);
    extract(
        stream.as_slice(),
        &temp.path().join("known-good"),
        &ExtractOptions::default(),
    )
    .unwrap();
    for options in [
        ExtractOptions {
            max_directories: 1,
            ..Default::default()
        },
        ExtractOptions {
            max_path_bytes: 4,
            ..Default::default()
        },
        ExtractOptions {
            max_trailer_bytes: 512,
            ..Default::default()
        },
    ] {
        let dest = temp.path().join("out");
        assert_eq!(
            extract(stream.as_slice(), &dest, &options)
                .unwrap_err()
                .code(),
            "limit_exceeded"
        );
        assert!(!dest.exists());
        assert_eq!(stages(temp.path()).count(), 0);
    }
}

fn stages(parent: &Path) -> impl Iterator<Item = PathBuf> {
    fs::read_dir(parent)
        .unwrap()
        .map(Result::unwrap)
        .filter_map(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(".vaelcrypt-stage-")
                .then(|| entry.path())
        })
}

#[test]
#[allow(clippy::too_many_lines)]
fn public_archive_requires_late_authentication_and_refuses_last_moment_clobber() {
    struct NoRead;
    impl Read for NoRead {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            panic!("an invalid destination must be rejected before reading ciphertext")
        }
    }
    struct ObserveEof<'a, F>(&'a [u8], Option<F>);
    impl<F: FnOnce()> Read for ObserveEof<'_, F> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let count = self.0.read(buffer)?;
            if count == 0
                && let Some(action) = self.1.take()
            {
                action();
            }
            Ok(count)
        }
    }

    let _guard = lock_extract_test();
    let temp = tempdir().unwrap();
    let source = temp.path().join("payload");
    let mut seed = 0x1234_abcd_u32;
    #[allow(clippy::cast_possible_truncation)]
    let data: Vec<u8> = (0..1024 * 1024)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as u8
        })
        .collect();
    fs::write(&source, &data).unwrap();
    let (recipient, identity) = gen_pq_pair();

    // Use binary .age so chunked decryption streams into staging before EOF.
    let path = temp.path().join("encrypted.tar.zst.age");
    let created = create_archive(
        &[source],
        &path,
        &[SealTarget::Recipient(&recipient)],
        ArchiveOptions {
            format: ContainerFormat::Age,
            ..ArchiveOptions::default()
        },
    )
    .unwrap();
    assert_eq!(created.publication, Publication::Synced);
    let ciphertext = fs::read(path).unwrap();
    assert!(ciphertext.len() > 512 * 1024);
    let destination = temp.path().join("out");

    let result = extract_archive(
        NoRead,
        &temp.path().join("missing/out"),
        &[UnlockCredential::Identity(&identity)],
        DecryptOptions::default(),
    );
    assert!(result.is_err());
    assert_eq!(result.unwrap_err().code(), ErrorCode::Io);

    fs::write(&destination, b"occupied").unwrap();
    let result = extract_archive(
        NoRead,
        &destination,
        &[UnlockCredential::Identity(&identity)],
        DecryptOptions::default(),
    );
    assert_eq!(result.unwrap_err().code(), ErrorCode::OutputExists);
    assert_eq!(fs::read(&destination).unwrap(), b"occupied");
    fs::remove_file(&destination).unwrap();
    assert_eq!(stages(temp.path()).count(), 0);

    let observe_stage = || {
        let stage = stages(temp.path())
            .next()
            .expect("plaintext should be privately staged");
        assert!(fs::metadata(stage.join("payload")).unwrap().len() > 128 * 1024);
        assert!(!destination.exists());
    };
    let mut corrupt = ciphertext.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    let result = extract_archive(
        ObserveEof(&corrupt, Some(observe_stage)),
        &destination,
        &[UnlockCredential::Identity(&identity)],
        DecryptOptions::default(),
    );
    assert_eq!(result.unwrap_err().code(), ErrorCode::Crypto);
    assert!(!destination.exists());
    assert_eq!(stages(temp.path()).count(), 0);

    let moved = temp.path().join("moved-stage");
    let err = extract_archive(
        ObserveEof(
            &corrupt,
            Some(|| {
                observe_stage();
                fs::rename(stages(temp.path()).next().unwrap(), &moved).unwrap();
            }),
        ),
        &destination,
        &[UnlockCredential::Identity(&identity)],
        DecryptOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::CleanupFailed);
    assert_eq!(err.primary_error().unwrap().code(), ErrorCode::Crypto);
    assert_eq!(
        err.cleanup_error().unwrap().kind(),
        std::io::ErrorKind::NotFound
    );
    assert!(!destination.exists());
    assert_eq!(fs::read_dir(&moved).unwrap().count(), 0);

    let result = extract_archive(
        ObserveEof(
            &ciphertext,
            Some(|| {
                observe_stage();
                fs::create_dir(&destination).unwrap();
                fs::write(destination.join("keep"), b"untouched").unwrap();
            }),
        ),
        &destination,
        &[UnlockCredential::Identity(&identity)],
        DecryptOptions::default(),
    );
    assert_eq!(result.unwrap_err().code(), ErrorCode::OutputExists);
    assert_eq!(fs::read(destination.join("keep")).unwrap(), b"untouched");
    assert!(!destination.join("payload").exists());
    assert_eq!(stages(temp.path()).count(), 0);
}

#[test]
fn flat_mode_packs_regular_files_and_rejects_directories_symlinks_and_duplicates() {
    use std::os::unix::fs::symlink;

    let _guard = lock_extract_test();
    let temp = tempdir().unwrap();
    let dir_a = temp.path().join("a");
    let dir_b = temp.path().join("b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    let file1 = dir_a.join("alpha.txt");
    let file2 = dir_b.join("beta.bin");
    let dup_case = dir_b.join("ALPHA.txt");
    let link = dir_a.join("sym.txt");
    fs::write(&file1, b"one").unwrap();
    fs::write(&file2, b"two").unwrap();
    fs::write(&dup_case, b"dup").unwrap();
    symlink(&file1, &link).unwrap();

    let (recipient, identity) = gen_pq_pair();

    // Rejects directory in flat mode.
    let err = create_archive(
        std::slice::from_ref(&dir_a),
        &temp.path().join("dir.tar.zst.vcrypt"),
        &[SealTarget::Recipient(&recipient)],
        ArchiveOptions {
            flat: true,
            ..ArchiveOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArchiveInput);

    // Rejects symlink in flat mode.
    let err = create_archive(
        &[file1.clone(), link],
        &temp.path().join("link.tar.zst.vcrypt"),
        &[SealTarget::Recipient(&recipient)],
        ArchiveOptions {
            flat: true,
            ..ArchiveOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArchiveInput);

    // Rejects case-colliding basenames across directories.
    let err = create_archive(
        &[file1.clone(), dup_case],
        &temp.path().join("dup.tar.zst.vcrypt"),
        &[SealTarget::Recipient(&recipient)],
        ArchiveOptions {
            flat: true,
            ..ArchiveOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArchiveInput);

    // Rejects armor on VcryptV1.
    let err = create_archive(
        std::slice::from_ref(&file1),
        &temp.path().join("armor.tar.zst.vcrypt"),
        &[SealTarget::Recipient(&recipient)],
        ArchiveOptions {
            format: ContainerFormat::VcryptV1,
            armor: true,
            flat: true,
            ..ArchiveOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidInput);

    // Succeeds on distinct regular files with default .vcrypt v1.
    let out = temp.path().join("flat.tar.zst.vcrypt");
    let created = create_archive(
        &[file1, file2],
        &out,
        &[SealTarget::Recipient(&recipient)],
        ArchiveOptions {
            flat: true,
            ..ArchiveOptions::default()
        },
    )
    .unwrap();
    assert_eq!(created.publication, Publication::Synced);
    assert_eq!(created.seal.format, ContainerFormat::VcryptV1);

    let restored = temp.path().join("restored");
    let extracted = extract_archive(
        fs::File::open(&out).unwrap(),
        &restored,
        &[UnlockCredential::Identity(&identity)],
        DecryptOptions::default(),
    )
    .unwrap();
    assert_eq!(extracted.publication, Publication::Synced);
    assert_eq!(extracted.open.format, ContainerFormat::VcryptV1);
    assert_eq!(fs::read(restored.join("alpha.txt")).unwrap(), b"one");
    assert_eq!(fs::read(restored.join("beta.bin")).unwrap(), b"two");
}

#[test]
fn extract_archive_rejects_armored_age_raw_tar_zstd_and_zip() {
    let _guard = lock_extract_test();
    let temp = tempdir().unwrap();
    let (recipient, identity) = gen_pq_pair();
    let src = temp.path().join("item.txt");
    fs::write(&src, b"hello").unwrap();

    // Armored .age archive
    let armored_path = temp.path().join("armored.tar.zst.age");
    let created = create_archive(
        &[src],
        &armored_path,
        &[SealTarget::Recipient(&recipient)],
        ArchiveOptions {
            format: ContainerFormat::Age,
            armor: true,
            flat: true,
            ..ArchiveOptions::default()
        },
    )
    .unwrap();
    assert_eq!(created.publication, Publication::Synced);
    let err = extract_archive(
        fs::File::open(&armored_path).unwrap(),
        &temp.path().join("out-armor"),
        &[UnlockCredential::Identity(&identity)],
        DecryptOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ArchiveUnsupported);

    // Raw zstd
    let raw_zstd = zstd(b"not encrypted");
    let err = extract_archive(
        Cursor::new(raw_zstd),
        &temp.path().join("out-zstd"),
        &[UnlockCredential::Identity(&identity)],
        DecryptOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ArchiveUnsupported);

    // ZIP header
    let err = extract_archive(
        Cursor::new(b"PK\x03\x04fakezip"),
        &temp.path().join("out-zip"),
        &[UnlockCredential::Identity(&identity)],
        DecryptOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ArchiveUnsupported);

    // Raw TAR
    let raw_tar = raw_header("only.txt", b'0', "", 0);
    let err = extract_archive(
        Cursor::new(raw_tar),
        &temp.path().join("out-tar"),
        &[UnlockCredential::Identity(&identity)],
        DecryptOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ArchiveUnsupported);
}

#[test]
#[ignore = "writes more than 4 GiB of staging data; run this disk-streaming lane explicitly"]
fn streams_native_archive_larger_than_four_gib() {
    use std::io::{Seek, SeekFrom};

    let _guard = lock_extract_test();
    let temp = tempdir().unwrap();
    let source = temp.path().join("large");
    let size = 4 * 1024 * 1024 * 1024 + 513;
    let mut file = fs::File::create(&source).unwrap();
    file.seek(SeekFrom::Start(size - 3)).unwrap();
    file.write_all(b"end").unwrap();
    drop(file);

    let (recipient, identity) = gen_pq_pair();
    let path = temp.path().join("encrypted.tar.zst.vcrypt");
    let mut packed_bytes = 0;
    let created = create_archive(
        &[source],
        &path,
        &[SealTarget::Recipient(&recipient)],
        ArchiveOptions {
            progress: Some(&mut |event| {
                if let neotales_crypto_file::ProgressEvent::Bytes(bytes) = event {
                    packed_bytes = bytes;
                }
            }),
            ..ArchiveOptions::default()
        },
    )
    .unwrap();
    assert_eq!(created.publication, Publication::Synced);
    assert!(packed_bytes > 0);
    let destination = temp.path().join("out");
    let mut extracted_bytes = 0;
    let extracted = extract_archive(
        fs::File::open(path).unwrap(),
        &destination,
        &[UnlockCredential::Identity(&identity)],
        DecryptOptions {
            progress: Some(&mut |event| {
                if let neotales_crypto_file::ProgressEvent::Bytes(bytes) = event {
                    extracted_bytes = bytes;
                }
            }),
            ..DecryptOptions::default()
        },
    )
    .unwrap();
    assert_eq!(extracted.publication, Publication::Synced);
    assert!(extracted_bytes > 0);
    let mut restored = fs::File::open(destination.join("large")).unwrap();
    assert_eq!(restored.metadata().unwrap().len(), size);
    let mut marker = [0; 4];
    restored.seek(SeekFrom::End(-4)).unwrap();
    restored.read_exact(&mut marker).unwrap();
    assert_eq!(&marker, b"\0end");
}

fn tar_with_entry(name: &str, kind: u8, linkname: &str, data: &[u8]) -> Vec<u8> {
    let mut tar = Vec::new();
    tar.extend(raw_header(name, kind, linkname, data.len() as u64));
    tar.extend(data);
    let pad = (512 - data.len() % 512) % 512;
    tar.extend(std::iter::repeat_n(0u8, pad));
    tar
}

fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let body = format!(" {key}={value}\n");
    let mut length = body.len() + 1;
    loop {
        let text = length.to_string();
        let next = text.len() + body.len();
        if next == length {
            return format!("{text}{body}").into_bytes();
        }
        length = next;
    }
}

const fn padding_len(size: usize) -> usize {
    (512 - size % 512) % 512
}

fn raw_header(name: &str, kind: u8, linkname: &str, size: u64) -> [u8; 512] {
    assert!(name.len() <= 100);
    assert!(linkname.len() <= 100);
    let mut header = [0u8; 512];

    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_field = format!("{size:011o}\0");
    header[124..136].copy_from_slice(size_field.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = kind;
    header[157..157 + linkname.len()].copy_from_slice(linkname.as_bytes());
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let checksum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    let checksum_field = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(checksum_field.as_bytes());
    header
}
