# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Changed

- Normalized repository to canonical `vael*` workspace layout (`crates/`, `apps/`, `eng/`, `fuzz/`).
- Removed Rune desktop UI (`vaelcrypt-ui` and `[patch.crates-io]` Rune overrides) and vault subsystem.
- Added workspace crates `neotales-crypto-aesgcm`, `neotales-crypto-aescbc`, `neotales-crypto-file`, `vaelcrypt-keybook`, `vaelcrypt-archive`, `vaelcrypt`, and `apps/vaelcrypt-cli` (`vcrypt`) at `0.0.0-alpha.0`.
- Upgraded workspace dependencies to `neotales-age 0.1.0`, `neotales-x509 0.1.0`, `rusqlite 0.44`, `ureq 3.6`, `clap 4.6`, `sha2 0.11`, `ed25519-dalek 3`, `serde_json 1.0.157`, and zero-ignore `deny.toml`.
