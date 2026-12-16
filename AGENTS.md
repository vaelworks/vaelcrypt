# Vaelcrypt repository guidance

Vaelcrypt is a Rust CLI and library workspace for post-quantum `.vcrypt` v1 containers, standard `age` v1 encryption, persistent SQLite recipient keybooks, safe atomic file/archive publication, and cross-language single-shot payloads (`0.0.0-alpha.0`).

## Canonical workspace layout

| Path | Role | `unsafe_code` policy |
| --- | --- | --- |
| `apps/vaelcrypt-cli/` | `vcrypt` CLI binary (`clap 4.6`, dynamic completion, `indicatif` progress, zero-cyan themes) | `deny` at root; `forbid` on non-OS modules |
| `crates/vaelcrypt/` | High-level library facade over `neotales-crypto-file`, `vaelcrypt-keybook`, and `vaelcrypt-archive` | `forbid` |
| `crates/vaelcrypt-keybook/` | SQLite recipient keybook, `@list` groups, TOFU forge import (`ureq 3.6`), appearance config, read-only completion | `forbid` |
| `crates/vaelcrypt-archive/` | Atomic no-replace output staging, native `tar`/`zstd`/`zip` archiving, platform publication | `deny` at root; `forbid` on non-OS modules |
| `crates/neotales-crypto-file/` | Streaming `.vcrypt` v1 (`256 KiB` chunks, 256-bit DEK), `neotales-age`, KDF/HPKE/slots, `vectors/` | `forbid` |
| `crates/neotales-crypto-aesgcm/` | In-memory PBKDF2 + AES-GCM single-shot codec matching `dn-crypto` / `js-crypto`, `vectors/` | `forbid` |
| `crates/neotales-crypto-aescbc/` | In-memory PBKDF2 + AES-CBC + HMAC single-shot codec matching `dn-crypto` / `js-crypto`, `vectors/` | `forbid` |
| `eng/` | CI lists, installers (`install.sh` / `install.ps1`), native fixture runner, TTY smoke scripts (never `scripts/`) | — |
| `fuzz/` | Standalone `cargo-fuzz` harness workspace (excluded from root workspace) | — |

## Explicit non-goals

- **No Rune desktop UI:** `vaelcrypt-ui` and `anomalyco/rune` workspace patches are removed; desktop UI is deferred while core crates remain FFI-ready.
- **No vault / bundle / document subcommands:** `vcrypt vault`, `vcrypt bundle`, and `vcrypt document` are removed.
- **No `7z` runtime dependency:** `vaelcrypt-archive` uses native Rust `tar`, `zstd`, and `zip`.
- **No synced WebAuthn passkeys on the standalone CLI:** Standalone CLI FIDO2 targets device-bound CTAP2 `hmac-secret` (`0x0008`).

## Security invariants

- **`#![forbid(unsafe_code)]`:** Keep `unsafe_code = "forbid"` on all pure-Rust library crates (`neotales-crypto-aesgcm`, `neotales-crypto-aescbc`, `neotales-crypto-file`, `vaelcrypt-keybook`, `vaelcrypt`) and on all non-OS modules in `vaelcrypt-archive` and `vaelcrypt-cli`. Keep `#[allow(unsafe_code)]` strictly isolated to documented `// SAFETY:` syscall wrappers in OS boundary modules (`vaelcrypt-archive/src/platform/`, `vaelcrypt-cli/src/secure_terminal/`, `vaelcrypt-cli/src/progress.rs`).
- **SQLite hardening:** Preserve `.cargo/config.toml` `LIBSQLITE3_FLAGS` (`-USQLITE_ENABLE_LOAD_EXTENSION -DSQLITE_OMIT_LOAD_EXTENSION`) and runtime `PRAGMA trusted_schema = OFF`.
- **OpenSSH bcrypt DoS cap:** Preserve `MAX_SSH_BCRYPT_ROUNDS = 64` and `OpenLimits` / `KdfBudget` pre-KDF validation before password/key-derivation work or large allocations.
- **Read-only shell completion:** `vcrypt __complete` / `completion_candidates_readonly` must never create directories/files, emit network I/O, prompt, or hold SQLite locks (`O_NOFOLLOW`, `0o077` permission checks, `25 ms` busy timeout, shell-metacharacter filtering). PowerShell completion must never use `Invoke-Expression`.
- **Atomic no-replace output:** Never bypass private output staging or overwrite checks in `vaelcrypt-archive` and `vaelcrypt-cli`.
- **Zero-cyan terminal policy:** All CLI/appearance color themes and `vcrypt theme` presets/custom validations must reject cyan hues and enforce `>= 4.5:1` WCAG contrast.
- **Portable release builds:** Never pass `-C target-cpu=native` in CI/release builds; rely on runtime SIMD dispatch.
- **Zero-ignore dependency audit:** Keep `deny.toml` `[advisories] ignore = []` with zero unapproved exceptions, and pin Rust toolchain to `1.100.0` (`edition = "2024"`, `rust-version = "1.100"`).

## Verification commands

Run inside the repository root:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo check --locked --workspace --all-targets
cargo test --locked --workspace
cargo test --locked --doc --workspace
cargo check --manifest-path fuzz/Cargo.toml
mise x github:EmbarkStudios/cargo-deny@0.22.3 -- cargo-deny check
mise x github:rustsec/rustsec@cargo-audit-v0.22.2 -- cargo-audit
```

Repository structure and standards check (from sibling `atlas` checkout):

```sh
pnpm --dir /home/dev/work/atlas exec tsx eng/checks/check-repo.ts --kind vael --strict --path .
```

Installer offline verification:

```sh
bash -n eng/installers/install.sh
bash eng/installers/install.sh --check
bash eng/installers/install.sh --self-test
```
