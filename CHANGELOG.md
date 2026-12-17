# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.0.0-alpha.1] - 2026-12-17

### Added

- First published cross-platform prerelease (`linux-amd64-glibc`, `linux-arm64-glibc`, `macos-arm64`, `macos-amd64`, `windows-amd64`) with `SHA256SUMS.txt`, `install.sh` / `install.ps1`, and GitHub build provenance attestations — shipping everything introduced in `0.0.0-alpha.0` (`.vcrypt` v1 256-bit DEK chunked AEAD, `neotales-age 0.1.0` PQ `age1pq1...` default & classical SSH/age HNDL warnings, shared polyglot `neotales-crypto-{file,aesgcm,aescbc}` crates, `vaelcrypt-keybook` contacts/`@list` groups & dynamic 5-shell tab completion, foreground-safe zero-cyan progress bar; see `[0.0.0-alpha.0]` below for the full changelog).

### Fixed

- Unpack `windows-amd64` release `.zip` with `pwsh Expand-Archive` when `unzip` is unavailable in Git Bash (`97c66b6`).

## [0.0.0-alpha.0] - 2026-12-16

### Added

- **`.vcrypt` v1 chunked container (`neotales-crypto-file`):**
  - Greenfield `format_version = 1` container with 256-bit DEK, explicit `confirm_mac` key commitment, `SHA-256(header)` binding into payload keys and chunk AADs, and `256 KiB` AEAD STREAM chunks (`AES-256-GCM` / `ChaCha20-Poly1305` with pure-Rust runtime SIMD dispatch; `AES-256-GCM` and PBKDF2 slot `0x0007` are wire-ready while FIPS 140-3 module validation stays in lab per project policy).
  - Bounded `rayon` multi-chunk parallelism above `1 MiB` (`<= 16 MiB` default `max_in_flight_bytes`, `parallel` feature enabled by default).
  - Heterogeneous key slots (`0x0001..=0x000A`): ML-KEM-768 + X25519 (`age1pq1...`), X25519 (`age1...`), OpenSSH Ed25519/RSA, Argon2id (`0x13`), scrypt, PBKDF2-SHA-256 (`0x0007`), FIDO2 `hmac-secret` (`HmacSecretDevice` trait boundary at `0x0008`), YubiKey PIV `TagV2` / external age plugin stanzas (`0x0009`), and `VCR1` Bech32m 256-bit recovery keys with 16-byte per-slot salt (`0x000A`).
  - Standard `.age` v1 binary/armored interoperability via `neotales-age 0.1.0` and direct streaming `export_to_age_stream` without plaintext disk staging.
  - Pre-KDF `OpenLimits` and `KdfBudget` bounds, OpenSSH `<= 64` bcrypt round cap (`MAX_SSH_BCRYPT_ROUNDS`), `PqcPolicy` enforcement/advisories, cooperative `CancelFlag`, synchronous `ProgressEvent`s, and polyglot canonical test vectors under `crates/neotales-crypto-file/vectors/`.
- **Single-shot polyglot crates (`neotales-crypto-aesgcm`, `neotales-crypto-aescbc`):**
  - Pure-Rust `#![forbid(unsafe_code)]` codecs byte-for-byte compatible with `neotales/dn-crypto` and `neotales/js-crypto` (`dotnet_compat()` at `60_000` iterations and `hardened()` at `600_000` iterations), pre-KDF `OpenLimits` validation, `64 MiB` input bounds, and canonical `vectors/vectors.json` fixtures.
- **Persistent SQLite keybook (`vaelcrypt-keybook`):**
  - Contact pinning, TOFU HTTPS forge imports (`github:`, `gitlab:`, `codeberg:`, `srht:` via `ureq 3.6` + `rustls`, `max_redirects(0)`, `<= 1 MiB` response cap), nested `@list` recipient groups with cycle detection (`MAX_RECIPIENTS = 128`), sender self-inclusion settings, zero-cyan WCAG appearance config, and strict read-only `completion_candidates_readonly` lookup (`O_NOFOLLOW`, `0o077` permission checks, `25 ms` busy timeout).
- **Safe publication & native archives (`vaelcrypt-archive`, `vaelcrypt`):**
  - Atomic no-replace file publication (`write_new_file`, `write_new_ciphertext_file`, `VerifiedCiphertextTarget`), native `.tar.zst.vcrypt` / `.tar.zst.age` archiving (`create_archive` returning `ArchiveCreateReport`, `--flat`, `extract_archive` returning `ArchiveExtractReport`), `WinZip` AES-256 AE-2 handoff (`create_encrypted_zip`), and unified `vaelcrypt` facade (`RecipientTargetSpec`, `encrypt_file`, `decrypt_file`, `export_file_to_age`, `inspect_file`).
- **Redesigned `vcrypt` CLI (`apps/vaelcrypt-cli`):**
  - `clap 4.6` derive CLI with native `OsString`/`PathBuf` handling, zero-echo parse errors, `vcrypt key self`, `--preview --json` forge pin diffs on `key add` / `key refresh`, `VCRYPT_PQC_REQUIRED` / `VCRYPT_PQC_WARNINGS` / `--pqc-only` / `--no-pq-warn`, dynamic tab completion (`bash`, `zsh`, `fish`, `powershell` without `Invoke-Expression`, `nushell`), foreground-safe `indicatif 0.18` progress bars (`--quiet`, `--no-progress`), and zero-cyan terminal theming (`vcrypt theme` preserving `KEYBOOK_E_*` codes, `NO_COLOR`).
- **Release engineering & fuzzing (`eng/`, `.github/workflows/`, `fuzz/`):**
  - Standalone `cargo-fuzz` harness workspace (`vcrypt_header`, `vcrypt_open`, `inspect_stream`, `ssh_pem_guard`).
  - SHA-pinned `ci.yml`, `native-acceptance.yml`, and `release.yml` workflows producing portable baseline binaries (`linux-amd64-glibc`, `linux-arm64-glibc`, `macos-arm64`, `macos-amd64`, `windows-amd64`) with `SHA256SUMS.txt`, build provenance attestations, and verified `install.sh` / `install.ps1` installers.

### Changed

- Normalized repository to the canonical `vael*` workspace layout (`apps/`, `crates/`, `eng/`, `fuzz/`) on Rust `1.100.0` (`edition = "2024"`).
- Upgraded workspace dependencies to `neotales-age 0.1.0`, `neotales-x509 0.1.0`, `rusqlite 0.44`, `ureq 3.6`, `clap 4.6`, `indicatif 0.18`, `sha2 0.11`, `ed25519-dalek 3`, `serde_json 1.0.157`, `hpke 0.15.2`, `argon2 0.6.0`, `zip 9.9.0`, and zero-ignore `deny.toml`.
- Hardened SQLite build via `.cargo/config.toml` (`LIBSQLITE3_FLAGS` disabling extension loading at compile time) and `PRAGMA trusted_schema = OFF` at runtime.

### Removed

- Removed the Rune desktop UI (`vaelcrypt-ui` and `[patch.crates-io]` Rune workspace overrides); desktop GUI is deferred while core crates remain FFI-ready.
- Removed the legacy vault subsystem (`vcrypt vault`, `vcrypt bundle`, `vcrypt document`, and `7z` runtime dependencies).
