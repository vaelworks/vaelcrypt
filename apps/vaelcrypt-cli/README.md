# vaelcrypt-cli (`vcrypt`)

Command-line interface for Vaelcrypt (`0.0.0-alpha.0`).

- **Binary name:** `vcrypt` (`clap 4.6` derive + env, native `OsString`/`PathBuf` paths, zero-echo parse errors)
- **Safety boundary:** `#![deny(unsafe_code)]` at crate root; `#![forbid(unsafe_code)]` on all non-OS modules (`cli`, `pqc_ui`, `theme`, `completion`, `commands`); `#[allow(unsafe_code)]` isolated to documented `// SAFETY:` wrappers in `secure_terminal/` and `progress.rs`
- **Default format:** `.vcrypt` v1 (`format_version = 1`), with `--format age` / `--armor` for standard `age` interoperability and `export-age` for direct `.vcrypt` v1 → `.age` streaming
- **Post-quantum defaults:** `vcrypt key generate age` produces `age1pq1...` (`mlkem768x25519`), emits stderr Harvest-Now-Decrypt-Later warnings on classical recipients (`--pqc-only`, `--no-pq-warn`, `-q`/`--quiet`, `VCRYPT_PQC_*`, `AGE_PQC_*`)
- **Hybrid tab completion:** `vcrypt completion <bash|zsh|fish|powershell|nushell>` + read-only `vcrypt __complete` (`--db` forwarding, 25 ms busy timeout, zero network/prompts/dir creation)
- **Progress bar:** synchronous `indicatif 0.18` driven by `ProgressEvent` with foreground-TTY / `SIGTTOU`-safe Unix output and zero-cyan `vael-themes.md` compliance
- **Feature flags:** `experimental-private-output`, `experimental-archive-output`, `experimental-native-terminal-prompts`
