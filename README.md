# Vaelcrypt

Post-quantum local file encryption, authenticated `.vcrypt` v1 and `.age` containers, pinned recipient keybooks, and native encrypted archives (`0.0.0-alpha.0`).

Vaelcrypt ships the [`vcrypt`](apps/vaelcrypt-cli/) CLI and a layered set of pure-Rust core crates. Desktop GUI work is deferred while the core library crates remain FFI-ready: zero terminal I/O, zero library logging, zero process-global mutable state, cooperative `CancelFlag`, synchronous `ProgressEvent` reporting, and stable numeric/string `ErrorCode`s.

## Workspace

| Path | Package / Role | Purpose |
| --- | --- | --- |
| [`apps/vaelcrypt-cli`](apps/vaelcrypt-cli/README.md) | `vaelcrypt-cli` (`vcrypt`) | Command-line interface (`clap 4.6`, dynamic shell completion, `indicatif` progress, zero-cyan themes) |
| [`crates/vaelcrypt`](crates/vaelcrypt/README.md) | `vaelcrypt` | High-level Rust facade over file encryption, keybook resolution, and atomic archives |
| [`crates/vaelcrypt-keybook`](crates/vaelcrypt-keybook/README.md) | `vaelcrypt-keybook` | Persistent `SQLite` recipient keybook, `@list` groups, TOFU forge imports, read-only completion |
| [`crates/vaelcrypt-archive`](crates/vaelcrypt-archive/README.md) | `vaelcrypt-archive` | Atomic no-replace publication, native `.tar.zst.vcrypt` / `.tar.zst.age` archives, `WinZip` AES-256 AE-2 export |
| [`crates/neotales-crypto-file`](crates/neotales-crypto-file/README.md) | `neotales-crypto-file` | Streaming `.vcrypt` v1 (`256 KiB` AEAD chunks, 256-bit DEK) and `neotales-age` v1 containers |
| [`crates/neotales-crypto-aesgcm`](crates/neotales-crypto-aesgcm/README.md) | `neotales-crypto-aesgcm` | In-memory PBKDF2 + AES-GCM single-shot envelope (`neotales/dn-crypto` & `neotales/js-crypto` compatible) |
| [`crates/neotales-crypto-aescbc`](crates/neotales-crypto-aescbc/README.md) | `neotales-crypto-aescbc` | In-memory PBKDF2 + AES-CBC + HMAC single-shot envelope (`neotales/dn-crypto` & `neotales/js-crypto` compatible) |
| [`fuzz`](fuzz/README.md) | `vaelcrypt-fuzz` | Standalone `cargo-fuzz` harness workspace (excluded from root workspace) |
| [`eng`](eng/README.md) | Tooling | Cross-platform installers, native acceptance fixture runner, TTY smoke checks, CI lists |

## Build & Install

### Prebuilt release binaries

Verified HTTPS installers verify `SHA256SUMS.txt` before extracting and install into your shared user `bin` directory (`VCRYPT_INSTALL_DIR`, then `XDG_BIN_HOME`, then `~/.local/bin` on Unix or `%LOCALAPPDATA%\Programs\bin` on Windows):

```sh
# Linux / macOS (pinned 0.0.0-alpha.0 prerelease)
curl -fsSL https://github.com/vaelworks/vaelcrypt/releases/download/v0.0.0-alpha.0/install.sh | VCRYPT_VERSION=0.0.0-alpha.0 bash

# Optional custom install directory
curl -fsSL https://github.com/vaelworks/vaelcrypt/releases/download/v0.0.0-alpha.0/install.sh | VCRYPT_INSTALL_DIR="$HOME/.local/bin" VCRYPT_VERSION=0.0.0-alpha.0 bash
```

```powershell
# Windows (PowerShell 5.1+ / pwsh)
$script = Join-Path $env:TEMP 'vcrypt-install.ps1'
Invoke-WebRequest -Uri 'https://github.com/vaelworks/vaelcrypt/releases/download/v0.0.0-alpha.0/install.ps1' -OutFile $script
& $script -Version '0.0.0-alpha.0'
```

Release artifacts cover `linux-amd64-glibc`, `linux-arm64-glibc`, `macos-arm64`, `macos-amd64`, and `windows-amd64` (built without `-C target-cpu=native`). See [`eng/README.md`](eng/README.md) for offline `--check` / `--self-test` verification and `XDG_BIN_HOME` precedence.

### Build from source

Requires Rust `1.100.0` (pinned in [`rust-toolchain.toml`](rust-toolchain.toml)):

```sh
cargo install --locked --path apps/vaelcrypt-cli
```

Or run directly from the workspace:

```sh
cargo run --locked -p vaelcrypt-cli -- --help
```

## Quickstart & CLI Reference

All examples below match `vcrypt` (`0.0.0-alpha.0`). Outputs never overwrite existing files.

### 1. Generate a post-quantum identity

```sh
# Default: ML-KEM-768 + X25519 hybrid (age1pq1...)
vcrypt key generate age -o ~/.age/key.txt

# Print the shareable public key(s) for any age or OpenSSH identity file
vcrypt key public ~/.age/key.txt
```

### 2. Encrypt & decrypt files (`.vcrypt` v1 vs `.age`)

`.vcrypt` v1 is the default format: a 256-bit DEK container with `256 KiB` authenticated AEAD chunks (`AES-256-GCM` or `ChaCha20-Poly1305`), `SHA-256(header)` binding, and heterogeneous key slots.

```sh
# Encrypt to a pinned contact or raw recipient into report.pdf.vcrypt
vcrypt encrypt --to alice report.pdf

# Multi-slot .vcrypt v1: recipient list + passphrase + generated VCR1 recovery key
vcrypt encrypt --list eng --passphrase --add-recovery-key -o release.vcrypt release.tar

# Opt in to unencrypted public UTC timestamp + MIME header metadata in .vcrypt v1
vcrypt encrypt --to alice --public-metadata --mime application/pdf -o report.vcrypt report.pdf

# Standard c2sp.org/age v1 interoperability (binary or ASCII-armored)
vcrypt encrypt --format age --to alice -o secret.age secret.txt
vcrypt encrypt --format age --armor --to alice -o secret.age.asc secret.txt

# Decrypt .vcrypt v1 or .age (auto-detected) using an identity, passphrase, or VCR1 recovery key
vcrypt decrypt -i ~/.age/key.txt report.pdf.vcrypt
vcrypt decrypt --passphrase -o plain.txt release.vcrypt
vcrypt decrypt --recovery-key -o plain.txt release.vcrypt
```

### 3. Inspect headers & stream `.vcrypt` v1 to `.age`

```sh
# Inspect slot kinds, chunk parameters, public metadata, and PQC assessment without decrypting
vcrypt inspect release.vcrypt
vcrypt inspect --json release.vcrypt

# Re-encrypt .vcrypt v1 directly to .age without writing plaintext to disk
vcrypt export-age -i ~/.age/key.txt --to bob -o bob.age release.vcrypt
vcrypt export-age --passphrase --export-passphrase --armor -o out.age release.vcrypt
```

### 4. Manage pinned contacts, forge keys, and recipient lists

```sh
# Pin a local key or fetch & pin keys over HTTPS from a forge account
# Supported providers: github:<user>, gitlab:<user>, codeberg:<user>, srht:<user>
vcrypt key add alice age1pq1...
vcrypt key add alice ssh-ed25519 AAAA... --append
vcrypt key add github:alice

# Inspect, search, rename, refresh, or remove contacts
vcrypt key show alice
vcrypt key list --search alice
vcrypt key rename alice alice-work
vcrypt key refresh github:alice
vcrypt key remove --key SHA256:... alice

# Optional self-inclusion public recipient (automatically added unless --no-self)
vcrypt key self set age1pq1...
vcrypt key self show
vcrypt key self clear

# Non-mutating forge pin diff preview (JSON or human-readable)
vcrypt key add --preview --json github:alice
vcrypt key refresh --preview --json github:alice

# Named recipient lists (`list` and `group` are aliases)
vcrypt list create eng
vcrypt list add eng alice bob @ops
vcrypt list show eng
vcrypt list list
vcrypt list resolve eng
vcrypt list rename eng platform
vcrypt list remove platform bob
vcrypt list delete platform
```

### 5. Encrypted TAR+Zstd archives & WinZip AES-256 export

```sh
# Pack directories into an authenticated .tar.zst.vcrypt or .tar.zst.age archive
vcrypt archive --to alice -o backup.tar.zst.vcrypt ./docs

# Pack explicit regular files by unique portable basename (--flat) into .tar.zst.age
vcrypt archive --flat --format age --to alice -o bundle.tar.zst.age a.txt b.txt

# Authenticate and extract into a new destination directory (must not already exist)
vcrypt extract -i ~/.age/key.txt -o ./restored backup.tar.zst.vcrypt

# Create a new handoff directory containing AES-256 AE-2 `archive.zip` + `password.age`
vcrypt zip create --to alice -o ./handoff report.pdf notes.txt
vcrypt zip create --show-password -o ./handoff report.pdf
```

> **NOTE:** On macOS and Windows, `extract` and `zip create` require building with `--features experimental-archive-output` (or `vaelcrypt`'s `experimental-archive-output`) until native APFS/NTFS fixture acceptance completes.

### 6. Dynamic local tab completion

Generated scripts dynamically complete saved contacts, forge accounts, recipient lists, and list members via a read-only `vcrypt __complete` query (`O_NOFOLLOW`, `0o077` permission checks, `25 ms` SQLite busy timeout, zero network calls, zero prompts, and zero directory creation):

```sh
# Bash
mkdir -p ~/.local/share/bash-completion/completions
vcrypt completion bash > ~/.local/share/bash-completion/completions/vcrypt

# Zsh (ensure ~/.zfunc is in fpath before compinit)
mkdir -p ~/.zfunc
vcrypt completion zsh > ~/.zfunc/_vcrypt

# Fish
mkdir -p ~/.config/fish/completions
vcrypt completion fish > ~/.config/fish/completions/vcrypt.fish
```

```powershell
# PowerShell (dot-source the generated script in $PROFILE; zero Invoke-Expression)
$dir = Join-Path (Split-Path $PROFILE) 'Completions'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
vcrypt completion powershell | Set-Content -Encoding utf8 (Join-Path $dir 'vcrypt.ps1')
# Add to $PROFILE:
# . (Join-Path (Split-Path $PROFILE) 'Completions\vcrypt.ps1')
```

```nushell
# Nushell (save as a module file and `use` it from config.nu)
mkdir ($nu.default-config-dir | path join completions)
vcrypt completion nushell | save --force ($nu.default-config-dir | path join completions vcrypt.nu)
# Add to config.nu:
# use ($nu.default-config-dir | path join completions vcrypt.nu) *
```

### 7. Progress bars & zero-cyan terminal themes

- Progress rendering uses synchronous `indicatif` output on foreground interactive stderr and hides automatically on `-q`/`--quiet`, `--no-progress`, redirected stderr, `TERM=dumb`, or backgrounded Unix jobs (`SIGTTOU`-safe).
- Terminal styling defaults to plain uncolored output and respects `NO_COLOR`. Zero-cyan presets (`light` = `vellum-plum`, `dark` = `obsidian-plum`) and custom `#RRGGBB` palettes (`>= 4.5:1` WCAG contrast, zero cyan hues) are persisted in the user appearance config:

```sh
vcrypt theme show
vcrypt theme set dark
vcrypt theme set custom --text=#DCA0EE --background=#1B1221
```

## Post-Quantum Security & Hardware Keys

### Why `age1pq1...` is default and SSH / `age1...` keys warn

`vcrypt key generate age` creates an `age1pq1...` hybrid post-quantum key (`ML-KEM-768 + X25519`). Encrypting to classical `ssh-ed25519`, `ssh-rsa`, or `age1...` (`X25519`) keys emits a **Harvest-Now-Decrypt-Later** warning on stderr:

- OpenSSH post-quantum key exchange (`sntrup761x25519`, `mlkem768x25519`) and `ML-DSA` signatures protect **transport sessions and authentication**, not static at-rest file encryption.
- Existing `ssh-ed25519` and `ssh-rsa` keys wrap file keys with classical ECDH/RSA, which a future cryptanalytically relevant quantum computer can retroactively break if ciphertext is stored today.

Control enforcement and warnings via flags or environment variables (CLI flags take precedence over `VCRYPT_PQC_*`, which takes precedence over `AGE_PQC_*`):

```sh
# Reject any classical recipient during encryption, export, archive, or key generation
vcrypt encrypt --pqc-only --to alice report.pdf
VCRYPT_PQC_REQUIRED=yes vcrypt decrypt -i ~/.age/key.txt report.vcrypt

# Allow decrypting legacy classical files with an advisory note, while blocking classical encryption
VCRYPT_PQC_REQUIRED=allow-only-decrypt vcrypt decrypt -i ~/.age/classic.txt old.vcrypt

# Suppress classical advisory warnings when intentional
vcrypt encrypt --no-pq-warn --to legacy_ssh report.pdf
VCRYPT_PQC_WARNINGS=off vcrypt encrypt --to legacy_ssh report.pdf
```

### Hardware security status (`0.0.0-alpha.0`)

- **YubiKey PIV (`TagV2` / `age-plugin-yubikey`):** `.vcrypt` v1 (`SlotKind::YubiKeyPivTagV2`, `0x0009`) and `.age` support `p256tagv2` (`age1tag1...` / `age1yubikey1...`) and hybrid post-quantum `mlkem768p256tagv2` (`age1tagpq1...`) recipients as well as external `age-plugin-*` stanzas. Note that `c2sp.org/age` TagV2/plugin stanzas carry a 128-bit stanza key caveat reported in `vcrypt inspect`.
- **FIDO2 `hmac-secret`:** `.vcrypt` v1 specifies device-bound FIDO2 CTAP2 `hmac-secret` slot `0x0008` (`SlotKind::Fido2HmacSecret`) and `neotales-crypto-file` exposes the `HmacSecretDevice` trait boundary in `0.0.0-alpha.0`. OS CTAP2 / Windows Hello hardware drivers are scheduled for `0.0.0-alpha.1`.
- **Synced WebAuthn passkeys:** Intentionally deferred off the standalone CLI because cloud-synced passkeys target browser/RP origins rather than deterministic local CLI file unlocking.

## Shared Polyglot Crypto Crates

Vaelcrypt separates streaming container cryptography from cross-language single-shot payloads so callers never stretch an in-memory format onto large files:

| Crate | Memory & Size Model | Format & Interop |
| --- | --- | --- |
| [`neotales-crypto-file`](crates/neotales-crypto-file/README.md) | Streaming arbitrary-size files; 256-bit DEK, `256 KiB` tamper-proof AEAD chunks, bounded `rayon` parallelism above `1 MiB` (`<= 16 MiB` in-flight default), `0x000A` 16-byte per-slot salt (`AES-256-GCM` & `PBKDF2` slot `0x0007` wire-ready; FIPS 140-3 module validation stays in lab) | `.vcrypt` v1 (`vectors/vcrypt_v1_vectors.json` + `.vcrypt` fixtures) and `c2sp.org/age` v1 |
| [`neotales-crypto-aesgcm`](crates/neotales-crypto-aesgcm/README.md) | Single-shot in-memory envelopes (`<= 64 MiB` default `OpenLimits::max_input_bytes`) | Byte-for-byte compatible with C# `neotales/dn-crypto` and JS `neotales/js-crypto` (`vectors/vectors.json`) |
| [`neotales-crypto-aescbc`](crates/neotales-crypto-aescbc/README.md) | Single-shot in-memory envelopes (`<= 64 MiB` input, `<= 1 MiB` metadata) | Encrypt-then-MAC byte-for-byte compatible with `neotales/dn-crypto` and `neotales/js-crypto` (`vectors/vectors.json`) |

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo test --locked --doc --workspace
```

See [`AGENTS.md`](AGENTS.md) for security invariants, `cargo-deny` / `cargo-audit` commands, and explicit non-goals.

## License

[MIT](LICENSE)
