# neotales-crypto-file

Low-level file encryption, AEAD, KDF, HPKE, and `.vcrypt` format primitives (`0.0.0-alpha.0` scaffold).

- `#![forbid(unsafe_code)]`
- Language-neutral polyglot test vectors live in `vectors/` (Rust, C#, Odin, JS/TS).
- Optional features:
  - `parallel` (default): enables `rayon` for parallel KDF/chunk work.
  - `fips`: opt-in `aws-lc-rs` FIPS crypto backend (disabled by default; requires `cmake`).
