//! Integration tests for keybook contacts, forge TOFU pins, recipient lists, and v1->v2 migration.

use neotales_crypto_file::{KeyGenKind, PqcAssessment, generate_key};
use vaelcrypt_keybook::{
    ErrorCode, Keybook, MAX_FORGE_BODY_BYTES, Member, Recipient, RemoteSource, assess_resolved_pqc,
    parse_keys_response,
};

fn keybook_fixture() -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory
        .path()
        .canonicalize()
        .unwrap()
        .join("keybook.sqlite3");
    (directory, path)
}

fn pq_recipient() -> Recipient {
    generate_key(KeyGenKind::AgePq).unwrap().public
}

fn classic_recipient() -> Recipient {
    generate_key(KeyGenKind::AgeClassic).unwrap().public
}

fn ssh_recipient() -> Recipient {
    generate_key(KeyGenKind::SshEd25519).unwrap().public
}

#[test]
fn contact_add_append_remove_key_rename_and_get_list() {
    let (_dir, path) = keybook_fixture();
    let mut book = Keybook::open(&path).unwrap();

    let pq = pq_recipient();
    let classic = classic_recipient();
    let ssh = ssh_recipient();
    let tag_classic: Recipient =
        "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e"
            .parse()
            .unwrap();
    let yubikey: Recipient =
        "age1yubikey1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqjrljxx"
            .parse()
            .unwrap();
    let plugin: Recipient = "age1example1qypqxpq4f8w45".parse().unwrap();

    book.add_local_contact("alice", &pq).unwrap();
    assert!(matches!(
        book.add_local_contact("alice", &classic),
        Err(ref err) if err.code() == ErrorCode::AlreadyExists
    ));

    // Appending duplicate key fails; appending distinct keys succeeds.
    assert!(matches!(
        book.add_local_key("alice", &pq),
        Err(ref err) if err.code() == ErrorCode::AlreadyExists
    ));
    book.add_local_key("alice", &classic).unwrap();
    book.add_local_key("alice", &ssh).unwrap();
    book.add_local_key("alice", &tag_classic).unwrap();
    book.add_local_key("alice", &yubikey).unwrap();
    book.add_local_key("alice", &plugin).unwrap();

    let alice = book.get_contact("alice").unwrap();
    assert_eq!(alice.keys.len(), 6);

    // Removing one key by fingerprint succeeds; removing until last key succeeds,
    // then removing the last key is rejected.
    let removed = book
        .remove_local_key("alice", classic.fingerprint().as_str())
        .unwrap();
    assert_eq!(removed, classic);
    book.remove_local_key("alice", ssh.fingerprint().as_str())
        .unwrap();
    book.remove_local_key("alice", tag_classic.fingerprint().as_str())
        .unwrap();
    book.remove_local_key("alice", yubikey.fingerprint().as_str())
        .unwrap();
    book.remove_local_key("alice", plugin.fingerprint().as_str())
        .unwrap();
    assert!(matches!(
        book.remove_local_key("alice", pq.fingerprint().as_str()),
        Err(ref err) if err.code() == ErrorCode::CannotRemoveLastKey
    ));

    // Create a group containing alice, then rename alice -> alice-new atomically.
    book.create_group("eng").unwrap();
    book.add_group_members("eng", &[Member::Contact("alice".into())])
        .unwrap();
    let stale_inspection = book.inspect_group("eng").unwrap();

    book.rename_contact("alice", "alice-new").unwrap();
    assert!(matches!(
        book.get_contact("alice"),
        Err(ref err) if err.code() == ErrorCode::NotFound
    ));
    let renamed = book.get_contact("alice-new").unwrap();
    assert_eq!(renamed.keys, vec![pq.clone()]);
    assert_eq!(
        book.group_members("eng").unwrap(),
        vec![Member::Contact("alice-new".into())]
    );
    // Group revision bumped so stale inspection fails.
    assert!(matches!(
        book.delete_inspected_group(&stale_inspection),
        Err(ref err) if err.code() == ErrorCode::StaleGroup
    ));

    // Direct remove_contact cleans pins and group membership.
    book.remove_contact("alice-new").unwrap();
    assert_eq!(book.list_contacts(None).unwrap(), Vec::new());
    assert_eq!(book.group_members("eng").unwrap(), Vec::new());
}

#[test]
fn forge_preview_pin_stale_rejection_and_offline_parse() {
    let (_dir, path) = keybook_fixture();
    let mut book = Keybook::open(&path).unwrap();
    let mut other = Keybook::open(&path).unwrap();

    let pq = pq_recipient();
    let ssh = ssh_recipient();
    let source: RemoteSource = "github:OctoCat".parse().unwrap();
    assert_eq!(source.to_string(), "github:octocat");
    assert_eq!(source.endpoint(), "https://github.com/octocat.keys");

    let body = format!(
        "# user keys\n\
         {}\n\
         {}\n\
         ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFakeKeyData1234567890\n\
         sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFakeSkKeyData1234567890\n",
        pq.as_str(),
        ssh.as_str()
    );
    let fetched = parse_keys_response(source.clone(), body.as_bytes()).unwrap();
    assert_eq!(fetched.pq_keys(), vec![&pq]);
    assert_eq!(fetched.classical_keys(), vec![&ssh]);
    assert_eq!(fetched.skipped().get("ecdsa-sha2-nistp256"), Some(&1));
    assert_eq!(
        fetched.skipped().get("sk-ssh-ed25519@openssh.com"),
        Some(&1)
    );

    let update = book.preview_forge_import(fetched.clone()).unwrap();
    assert!(update.changed());
    assert_eq!(update.added().len(), 2);
    assert_eq!(update.removed(), &[]);

    // Proposal belongs to `book`, not `other`.
    let other_update = other.preview_forge_import(fetched).unwrap();
    assert!(matches!(
        book.save_reviewed_forge_pins(other_update),
        Err(ref err) if err.code() == ErrorCode::WrongKeybook
    ));

    // Apply on `book`, then verify `other`'s stale refresh fails after concurrent write.
    book.save_reviewed_forge_pins(update).unwrap();
    let fetched2 = parse_keys_response(source.clone(), ssh.as_str().as_bytes()).unwrap();
    let stale_refresh = other.preview_forge_refresh(fetched2).unwrap();
    book.remove_contact("github:octocat").unwrap();
    assert!(matches!(
        other.save_reviewed_forge_pins(stale_refresh),
        Err(ref err) if err.code() == ErrorCode::StaleUpdate
    ));

    // Offline parser negative tests.
    let only_unsupported = b"sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFakeSkKeyData1234567890\n";
    let err = parse_keys_response(source.clone(), only_unsupported).unwrap_err();
    assert_eq!(err.code(), ErrorCode::RemoteUnsupported);
    assert_eq!(err.skipped_unsupported_count(), Some(1));

    let oversized = vec![b'a'; MAX_FORGE_BODY_BYTES + 1];
    assert_eq!(
        parse_keys_response(source.clone(), &oversized)
            .unwrap_err()
            .code(),
        ErrorCode::RemoteResponse
    );
    assert_eq!(
        parse_keys_response(source, b"not-a-valid-key-line\n")
            .unwrap_err()
            .code(),
        ErrorCode::RemoteInvalidKeys
    );
}

#[test]
fn group_variadic_remove_rename_cycle_and_resolve_with_sources() {
    let (_dir, path) = keybook_fixture();
    let mut book = Keybook::open(&path).unwrap();

    let pq = pq_recipient();
    let classic = classic_recipient();
    book.add_local_contact("alice", &pq).unwrap();
    book.add_local_contact("bob", &classic).unwrap();

    for name in ["inner", "north", "south"] {
        book.create_group(name).unwrap();
    }
    book.add_group_members("inner", &[Member::Contact("alice".into())])
        .unwrap();
    book.add_group_members(
        "north",
        &[Member::Group("inner".into()), Member::Contact("bob".into())],
    )
    .unwrap();
    book.add_group_members("south", &[Member::Group("inner".into())])
        .unwrap();

    // Cycle detection rejects inner -> north.
    assert!(matches!(
        book.add_group_members("inner", &[Member::Group("north".into())]),
        Err(ref err) if err.code() == ErrorCode::GroupCycle
    ));

    // Rename inner -> core atomically updates groups and nested references.
    let north_inspection = book.inspect_group("north").unwrap();
    book.rename_group("inner", "core").unwrap();
    assert!(matches!(
        book.delete_inspected_group(&north_inspection),
        Err(ref err) if err.code() == ErrorCode::StaleGroup
    ));
    assert_eq!(book.list_groups().unwrap(), vec!["core", "north", "south"]);
    assert_eq!(
        book.group_members("north").unwrap(),
        vec![Member::Contact("bob".into()), Member::Group("core".into()),]
    );

    // Resolve with sources across ["north", "@south"].
    let resolved = book
        .resolve_with_sources(&["north".into(), "@south".into()])
        .unwrap();
    assert_eq!(resolved.len(), 2);
    assert_eq!(
        assess_resolved_pqc(&resolved),
        PqcAssessment::MixedClassical
    );
    for entry in &resolved {
        if entry.recipient == pq {
            assert!(entry.is_post_quantum());
            assert_eq!(entry.pqc_assessment(), PqcAssessment::PostQuantum);
            assert_eq!(entry.source_indices, vec![0, 1]);
            assert_eq!(
                entry.attribution_chains,
                vec![
                    vec!["@north".to_owned(), "@core".to_owned(), "alice".to_owned()],
                    vec!["@south".to_owned(), "@core".to_owned(), "alice".to_owned()],
                ]
            );
        } else {
            assert_eq!(entry.recipient, classic);
            assert!(!entry.is_post_quantum());
            assert_eq!(entry.pqc_assessment(), PqcAssessment::ClassicalOnly);
            assert_eq!(entry.source_indices, vec![0]);
            assert_eq!(
                entry.attribution_chains,
                vec![vec!["@north".to_owned(), "bob".to_owned()]]
            );
        }
    }

    // Variadic remove rolls back atomically if any member is absent.
    assert!(matches!(
        book.remove_group_members(
            "north",
            &[
                Member::Contact("bob".into()),
                Member::Contact("alice".into()), // indirect, not direct!
            ]
        ),
        Err(ref err) if err.code() == ErrorCode::NotFound
    ));
    assert_eq!(book.group_members("north").unwrap().len(), 2);

    // Variadic remove of direct members succeeds atomically.
    book.remove_group_members(
        "north",
        &[Member::Contact("bob".into()), Member::Group("core".into())],
    )
    .unwrap();
    assert_eq!(book.group_members("north").unwrap(), Vec::new());
    assert!(matches!(
        book.resolve_with_sources(&["north".into()]),
        Err(ref err) if err.code() == ErrorCode::EmptyGroup
    ));

    // Delete `core` cascades nested ref from `south` without deleting `alice`.
    book.delete_group("core").unwrap();
    assert_eq!(book.group_members("south").unwrap(), Vec::new());
    assert_eq!(book.get_contact("alice").unwrap().keys, vec![pq]);
}

#[test]
fn reviewed_removal_unlinks_groups_and_preserves_equivalent_pins() {
    let (_directory, path) = keybook_fixture();
    let mut desktop = Keybook::open(&path).unwrap();
    let mut cli = Keybook::open(&path).unwrap();
    let shared = pq_recipient();
    cli.add_local_contact("alice", &shared).unwrap();
    cli.add_local_contact("independent", &shared).unwrap();
    for name in ["north", "south", "all"] {
        cli.create_group(name).unwrap();
    }
    let alice = Member::Contact("alice".into());
    for group in ["north", "south"] {
        cli.add_group_members(group, std::slice::from_ref(&alice))
            .unwrap();
    }
    let north = Member::Group("north".into());
    cli.add_group_members("all", std::slice::from_ref(&north))
        .unwrap();

    let old = desktop.review_remove_contact("alice").unwrap();
    assert_eq!(old.groups(), ["north", "south"]);
    cli.remove_group_members("south", std::slice::from_ref(&alice))
        .unwrap();
    assert!(matches!(
        desktop.remove_reviewed_contact(old),
        Err(ref err) if err.code() == ErrorCode::StaleContact
    ));

    cli.add_group_members("south", std::slice::from_ref(&alice))
        .unwrap();
    let confirmed = desktop.review_remove_contact("alice").unwrap();
    assert_eq!(confirmed.name(), "alice");
    assert_eq!(confirmed.keys(), std::slice::from_ref(&shared));
    desktop.remove_reviewed_contact(confirmed).unwrap();

    assert_eq!(
        cli.list_contacts(None)
            .unwrap()
            .into_iter()
            .map(|c| c.name)
            .collect::<Vec<_>>(),
        vec!["independent"]
    );
}

#[test]
fn version_one_pins_inline_keys_and_group_edges_survive_migration() {
    let (_directory, path) = keybook_fixture();
    let legacy = rusqlite::Connection::open(&path).unwrap();
    let pinned = pq_recipient();
    let inline = classic_recipient();
    legacy
        .execute_batch(
            "PRAGMA application_id = 0x56435259;
             PRAGMA user_version = 1;
             CREATE TABLE contacts (
                 name TEXT PRIMARY KEY, revision INTEGER NOT NULL, pinned_at INTEGER NOT NULL
             ) STRICT;
             CREATE TABLE pins (
                 contact TEXT NOT NULL REFERENCES contacts(name), key TEXT NOT NULL,
                 kind TEXT NOT NULL, fingerprint TEXT NOT NULL, PRIMARY KEY (contact, key)
             ) STRICT;
             CREATE TABLE groups (name TEXT PRIMARY KEY) STRICT;
             CREATE TABLE members (
                 parent TEXT NOT NULL REFERENCES groups(name),
                 kind TEXT NOT NULL CHECK (kind IN ('contact','group','key')),
                 value TEXT NOT NULL,
                 PRIMARY KEY (parent, kind, value)
             ) STRICT;
             INSERT INTO contacts VALUES ('alice', 1, 12345);
             INSERT INTO groups VALUES ('outer'), ('inner');
             INSERT INTO members VALUES ('outer', 'group', 'inner');",
        )
        .unwrap();
    legacy
        .execute(
            "INSERT INTO pins VALUES ('alice', ?1, ?2, ?3)",
            rusqlite::params![
                pinned.as_str(),
                pinned.kind().as_str(),
                pinned.fingerprint().as_str()
            ],
        )
        .unwrap();
    legacy
        .execute(
            "INSERT INTO members VALUES ('inner', 'key', ?1)",
            [inline.as_str()],
        )
        .unwrap();
    drop(legacy);

    let mut book = Keybook::open(&path).unwrap();
    let alice = book.list_contacts(None).unwrap().pop().unwrap();
    assert_eq!(
        (alice.name.as_str(), alice.pinned_at_unix),
        ("alice", 12345)
    );
    assert_eq!(alice.keys, vec![pinned]);
    assert_eq!(
        book.group_members("inner").unwrap(),
        vec![Member::Key(inline)]
    );
    let outer = book.inspect_group("outer").unwrap();
    assert_eq!(outer.members(), &[Member::Group("inner".into())]);
    let addition = book
        .review_add_members("outer", vec![Member::Contact("alice".into())])
        .unwrap();
    book.apply_group_addition(addition).unwrap();
    book.delete_group("inner").unwrap();
    assert!(matches!(
        book.delete_inspected_group(&outer),
        Err(ref err) if err.code() == ErrorCode::StaleGroup
    ));
}
