# Vaelcrypt repository guidance

Vaelcrypt is a Rust CLI and library workspace for standard `age` v1 encryption, authenticated `.vcrypt` containers, persistent recipient keybooks, and safe archive/file publication (`0.0.0-alpha.0`).

## Canonical layout

- `apps/vaelcrypt-cli/` — `vcrypt` CLI binary (`unsafe_code = "deny"`).
- `crates/neotales-crypto-aesgcm/` — PBKDF2 + AES-GCM single binary payload codec matching `dn-crypto` / `js-crypto` (`unsafe_code = "forbid"`, `vectors/` polyglot fixtures).
- `crates/neotales-crypto-aescbc/` — PBKDF2 + AES-CBC + HMAC single binary payload codec matching `dn-crypto` / `js-crypto` (`unsafe_code = "forbid"`, `vectors/` polyglot fixtures).
- `crates/neotales-crypto-file/` — Low-level file encryption primitives (`neotales-age`, `neotales-x509`, AEAD, KDF, HPKE, `.vcrypt` codecs; `unsafe_code = "forbid"`, `vectors/` polyglot fixtures).
- `crates/vaelcrypt-keybook/` — SQLite recipient keybook, groups, sender policy, and optional HTTP forge key import (`unsafe_code = "forbid"`).
- `crates/vaelcrypt-archive/` — Safe private output staging, native `tar`/`zstd`/`zip` archiving, and platform publication (`unsafe_code = "deny"`).
- `crates/vaelcrypt/` — High-level library facade over `neotales-crypto-file`, `vaelcrypt-keybook`, and `vaelcrypt-archive` (`unsafe_code = "forbid"`).
- `eng/` — CI lists, documentation, and verification scripts (never `scripts/`).
- `fuzz/` — Standalone `cargo-fuzz` workspace (excluded from the root Cargo workspace).

## Explicit non-goals

- **No Rune desktop UI** (`vaelcrypt-ui` and `anomalyco/rune` workspace patches are removed).
- **No vault feature or subcommand** (`vcrypt vault` and vault smoke tooling are removed).
- **No `7z` runtime dependency** (`vaelcrypt-archive` uses native Rust `tar`, `zstd`, and `zip`).

## Safety invariants

- Keep `[workspace.lints.rust] unsafe_code = "forbid"` on all pure-Rust library crates (`neotales-crypto-aesgcm`, `neotales-crypto-aescbc`, `neotales-crypto-file`, `vaelcrypt-keybook`, `vaelcrypt`), and `unsafe_code = "deny"` on OS FFI boundary crates (`vaelcrypt-archive`, `vaelcrypt-cli`).
- Preserve `.cargo/config.toml` `LIBSQLITE3_FLAGS` (`-USQLITE_ENABLE_LOAD_EXTENSION -DSQLITE_OMIT_LOAD_EXTENSION`) so SQLite extension loading stays disabled at compile time.
- Keep `deny.toml` `[advisories] ignore = []` with zero unapproved exceptions.
- Never bypass private output staging or overwrite checks.
- Pin Rust toolchain to `1.100.0` (`edition = "2024"`, `rust-version = "1.100"`).

## Verification commands

Run inside the repository root:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace --all-targets
cargo test --workspace
mise x github:EmbarkStudios/cargo-deny@0.22.3 -- cargo-deny check
mise x github:rustsec/rustsec@cargo-audit-v0.22.2 -- cargo-audit
```
