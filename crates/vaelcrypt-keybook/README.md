# vaelcrypt-keybook

Persistent `SQLite` recipient keybook, TOFU forge key pinning, nested `@list` recipient groups, sender configuration, zero-cyan terminal appearance validation, and read-only shell completion for Vaelcrypt (`0.0.0-alpha.0`).

- `#![forbid(unsafe_code)]` across the entire crate; zero stdout/stderr writes and zero library logging.
- Zero leaked third-party types (`rusqlite`, `ureq`) in public signatures.
- `SQLite` extension loading disabled at compile time via `LIBSQLITE3_FLAGS` and `PRAGMA trusted_schema = OFF` at runtime.
- Synchronous `ureq 3.6` (`rustls`, `max_redirects(0)`, `<= 1 MiB` response cap, HTTPS-only) behind default feature `forge-http` for `github:`, `gitlab:`, `codeberg:`, and `srht:` accounts (`MAX_RECIPIENTS = 128`).
- Dedicated `completion_candidates_readonly` query API with `O_NOFOLLOW`, `0o077` permission enforcement, `25 ms` busy timeout, `PRAGMA query_only = ON`, shell-metacharacter filtering, and `200`-entry cap.

## Example

```rust
use neotales_crypto_file::{KeyGenKind, generate_key};
use vaelcrypt_keybook::{
    CompletionTarget, Keybook, Member, completion_candidates_readonly,
};

let dir = tempfile::tempdir()?;
let root = dir.path().canonicalize()?;
# #[cfg(unix)]
# {
#     use std::os::unix::fs::PermissionsExt as _;
#     std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
# }
let db_path = root.join("keybook.sqlite3");

let alice_key = generate_key(KeyGenKind::AgePq)?;
let mut book = Keybook::open(&db_path)?;
book.add_local_contact("alice", &alice_key.public)?;
book.create_group("team")?;
book.add_group_members("team", &[Member::Contact("alice".into())])?;

let resolved = book.resolve_with_sources(&["team".into()])?;
assert_eq!(resolved.len(), 1);
assert!(resolved[0].is_post_quantum());
assert_eq!(resolved[0].attribution_chains, vec![vec!["@team", "alice"]]);

let candidates = completion_candidates_readonly(
    Some(&db_path),
    CompletionTarget::Contacts,
    "al",
    None,
);
assert_eq!(candidates, vec!["alice"]);
# Ok::<(), Box<dyn std::error::Error>>(())
```
