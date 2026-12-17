//! Integration tests for read-only, fail-closed tab completion queries.

use std::time::{Duration, Instant};

use neotales_crypto_file::{KeyGenKind, generate_key};
use vaelcrypt_keybook::{
    CompletionTarget, Keybook, Member, RemoteSource, completion_candidates_readonly,
    parse_keys_response,
};

fn keybook_fixture() -> (tempfile::TempDir, std::path::PathBuf) {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let directory = builder.tempdir().unwrap();
    let path = directory
        .path()
        .canonicalize()
        .unwrap()
        .join("keybook.sqlite3");
    (directory, path)
}

#[test]
fn missing_db_returns_empty_without_creating_dirs_or_files() {
    let dir = tempfile::tempdir().unwrap();
    let non_existent_dir = dir.path().join("never-created");
    let missing_db = non_existent_dir.join("keybook.sqlite3");

    let out =
        completion_candidates_readonly(Some(&missing_db), CompletionTarget::Contacts, "", None);
    assert_eq!(out, Vec::<String>::new());
    assert!(!non_existent_dir.exists());
    assert!(!missing_db.exists());
}

#[test]
fn prefix_and_target_queries_including_list_members() {
    let (_dir, path) = keybook_fixture();
    let mut book = Keybook::open(&path).unwrap();
    let pq = generate_key(KeyGenKind::AgePq).unwrap().public;
    let classic = generate_key(KeyGenKind::AgeClassic).unwrap().public;

    book.add_local_contact("alice", &pq).unwrap();
    book.add_local_contact("albert", &classic).unwrap();
    book.add_local_contact("bob", &pq).unwrap();

    let source: RemoteSource = "github:octocat".parse().unwrap();
    let fetched = parse_keys_response(source, pq.as_str().as_bytes()).unwrap();
    let pin = book.preview_forge_import(fetched).unwrap();
    book.save_reviewed_forge_pins(pin).unwrap();

    book.create_group("eng").unwrap();
    book.create_group("eng-ops").unwrap();
    book.create_group("finance").unwrap();
    book.add_group_members(
        "eng",
        &[
            Member::Contact("alice".into()),
            Member::Group("eng-ops".into()),
            Member::Key(pq.clone()),
        ],
    )
    .unwrap();

    assert_eq!(
        completion_candidates_readonly(Some(&path), CompletionTarget::Contacts, "al", None),
        vec!["albert", "alice"]
    );
    assert_eq!(
        completion_candidates_readonly(Some(&path), CompletionTarget::ForgeAccounts, "git", None),
        vec!["github:octocat"]
    );
    assert_eq!(
        completion_candidates_readonly(Some(&path), CompletionTarget::Lists, "eng", None),
        vec!["eng", "eng-ops"]
    );
    assert_eq!(
        completion_candidates_readonly(Some(&path), CompletionTarget::ListMembers, "", Some("eng")),
        vec![
            "@eng-ops".to_owned(),
            pq.as_str().to_owned(),
            "alice".to_owned()
        ]
    );
    assert_eq!(
        completion_candidates_readonly(
            Some(&path),
            CompletionTarget::ListMembers,
            "@",
            Some("eng")
        ),
        vec!["@eng-ops"]
    );
    assert_eq!(
        completion_candidates_readonly(Some(&path), CompletionTarget::ListMembers, "", None),
        Vec::<String>::new()
    );
}

#[test]
fn rejects_oversized_or_control_char_prefixes_and_unsafe_db_rows() {
    let (_dir, path) = keybook_fixture();
    let mut book = Keybook::open(&path).unwrap();
    book.add_local_contact("alice", &generate_key(KeyGenKind::AgePq).unwrap().public)
        .unwrap();
    drop(book);

    // Oversized (>128) or control chars fail immediately.
    let long_prefix = "a".repeat(129);
    assert_eq!(
        completion_candidates_readonly(Some(&path), CompletionTarget::Contacts, &long_prefix, None),
        Vec::<String>::new()
    );
    assert_eq!(
        completion_candidates_readonly(Some(&path), CompletionTarget::Contacts, "al\n", None),
        Vec::<String>::new()
    );

    // Inject unsafe rows (including shell metacharacters and invalid member keys) directly into
    // SQLite and confirm completion filters them out.
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute(
        "INSERT INTO contacts VALUES ('bad;rm -rf', 1, 1), ('has space', 1, 1), ('$HOME', 1, 1), ('pipe|cat', 1, 1), ('glob*?[a]', 1, 1), ('sub(cmd)', 1, 1), ('redir>out', 1, 1)",
        [],
    )
    .unwrap();
    conn.execute("INSERT INTO groups (name) VALUES ('bad`id`'), ('eng')", [])
        .unwrap();
    conn.execute(
        "INSERT INTO members (parent, kind, value) VALUES ('eng', 'key', 'not-a-valid-recipient'), ('eng', 'key', 'age1qqq|whoami')",
        [],
    )
    .unwrap();
    drop(conn);

    assert_eq!(
        completion_candidates_readonly(Some(&path), CompletionTarget::Contacts, "", None),
        vec!["alice"]
    );
    assert_eq!(
        completion_candidates_readonly(Some(&path), CompletionTarget::Lists, "", None),
        vec!["eng"]
    );
    assert_eq!(
        completion_candidates_readonly(Some(&path), CompletionTarget::ListMembers, "", Some("eng")),
        Vec::<String>::new()
    );

    // Bare relative DB path resolves parent `.` cleanly without panicking or failing on empty parent.
    assert_eq!(
        completion_candidates_readonly(
            Some(std::path::Path::new("missing-bare-keybook.sqlite3")),
            CompletionTarget::Contacts,
            "",
            None
        ),
        Vec::<String>::new()
    );
}

#[cfg(unix)]
#[test]
fn world_readable_db_or_symlink_fails_closed() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let (dir, path) = keybook_fixture();
    let mut book = Keybook::open(&path).unwrap();
    book.add_local_contact("alice", &generate_key(KeyGenKind::AgePq).unwrap().public)
        .unwrap();
    drop(book);

    // Ensure 0700 dir + 0600 file succeeds first.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        completion_candidates_readonly(Some(&path), CompletionTarget::Contacts, "", None),
        vec!["alice"]
    );

    // World-readable DB file (0o644 -> mode & 0o077 != 0) fails closed.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        completion_candidates_readonly(Some(&path), CompletionTarget::Contacts, "", None),
        Vec::<String>::new()
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Symlink DB fails closed.
    let link_path = dir.path().join("link.sqlite3");
    symlink(&path, &link_path).unwrap();
    assert_eq!(
        completion_candidates_readonly(Some(&link_path), CompletionTarget::Contacts, "", None),
        Vec::<String>::new()
    );

    // World-readable parent dir (0o755) fails closed.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        completion_candidates_readonly(Some(&path), CompletionTarget::Contacts, "", None),
        Vec::<String>::new()
    );
}

#[test]
fn locked_db_fails_closed_promptly() {
    let (_dir, path) = keybook_fixture();
    let mut book = Keybook::open(&path).unwrap();
    book.add_local_contact("alice", &generate_key(KeyGenKind::AgePq).unwrap().public)
        .unwrap();
    drop(book);

    let locker = rusqlite::Connection::open(&path).unwrap();
    locker.execute_batch("BEGIN EXCLUSIVE;").unwrap();

    let start = Instant::now();
    let out = completion_candidates_readonly(Some(&path), CompletionTarget::Contacts, "", None);
    let elapsed = start.elapsed();

    assert_eq!(out, Vec::<String>::new());
    // Production SQLite busy_timeout is 25ms; allow up to 500ms for shared CI VM jitter
    // while still proving fail-closed behavior well below Keybook::open's 5s timeout.
    assert!(
        elapsed < Duration::from_millis(500),
        "completion took {elapsed:?} under exclusive lock"
    );
}
