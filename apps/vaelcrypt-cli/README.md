# vaelcrypt-cli (`vcrypt`)

Command-line interface for Vaelcrypt (`0.0.0-alpha.0`). See the [repository README](../../README.md) for full quickstart guides, completion setup, and post-quantum security details.

## Build & Run

```sh
cargo install --locked --path .
# or from the workspace root:
cargo run --locked -p vaelcrypt-cli -- --help
```

## Architecture & Guarantees

- **Binary & parser:** `vcrypt` (`clap 4.6` derive + env, native `OsString`/`PathBuf` paths, zero-echo parse errors).
- **Safety boundary:** `#![deny(unsafe_code)]` at crate root; `#![forbid(unsafe_code)]` on all non-OS modules (`cli`, `pqc_ui`, `theme`, `completion`, `commands`); `#[allow(unsafe_code)]` isolated to documented `// SAFETY:` wrappers in `src/secure_terminal/` and `src/progress.rs`.
- **Container formats:** `.vcrypt` v1 (`format_version = 1`) by default (`--cipher`, `--chunk-size`, `--public-metadata --mime`), `--format age` / `--armor` for `c2sp.org/age` v1 interoperability, and streaming `vcrypt export-age` without plaintext disk staging.
- **Post-quantum policy:** `vcrypt key generate age` creates `age1pq1...` (`mlkem768x25519`). Classical recipients emit Harvest-Now-Decrypt-Later stderr warnings by default, controlled via `--pqc-only`, `--no-pq-warn`, `-q`/`--quiet`, `VCRYPT_PQC_REQUIRED`, `VCRYPT_PQC_WARNINGS`, and `AGE_PQC_*`.
- **Hybrid tab completion:** `vcrypt completion <bash|zsh|fish|powershell|nushell>` emits static shell wrappers backed by read-only `vcrypt __complete` (`--db` forwarding, `25 ms` SQLite busy timeout, zero network/prompts/directory creation, zero `Invoke-Expression` in PowerShell).
- **Progress & theming:** Synchronous `indicatif 0.18` driven by `ProgressEvent` with foreground-TTY / `SIGTTOU`-safe Unix output (`--quiet`, `--no-progress`, `TERM=dumb` auto-hide), `NO_COLOR` support, and zero-cyan `vcrypt theme` presets (`plain`, `light`, `dark`, `custom`).
- **Feature flags:** `experimental-private-output`, `experimental-archive-output`, `experimental-native-terminal-prompts`.
