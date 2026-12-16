# Vaelcrypt

Vaelcrypt encrypts local files and archives using standard `age` v1, authenticated `.vcrypt` wrappers, and cross-language binary payload formats (`0.0.0-alpha.0` workspace scaffold).

## Workspace structure

- [`apps/vaelcrypt-cli`](apps/vaelcrypt-cli/) — `vcrypt` CLI binary.
- [`crates/neotales-crypto-aesgcm`](crates/neotales-crypto-aesgcm/) — PBKDF2 + AES-GCM single binary format (`dn-crypto` / `js-crypto` compatible).
- [`crates/neotales-crypto-aescbc`](crates/neotales-crypto-aescbc/) — PBKDF2 + AES-CBC + HMAC single binary format (`dn-crypto` / `js-crypto` compatible).
- [`crates/neotales-crypto-file`](crates/neotales-crypto-file/) — Low-level `age` v1, `.vcrypt` container, AEAD, HPKE, and KDF primitives.
- [`crates/vaelcrypt-keybook`](crates/vaelcrypt-keybook/) — Persistent SQLite recipient keybook, groups, and forge key import.
- [`crates/vaelcrypt-archive`](crates/vaelcrypt-archive/) — Safe private staging, native `tar`/`zstd`/`zip` archives, and platform publication.
- [`crates/vaelcrypt`](crates/vaelcrypt/) — High-level Rust facade over file encryption, keybook, and archives.
- [`fuzz`](fuzz/) — Standalone `cargo-fuzz` harness workspace.

## Quick check

Requires Rust `1.100.0` (pinned in `rust-toolchain.toml`):

```sh
cargo check --workspace --all-targets
cargo test --workspace
```

## License

[MIT](LICENSE)
