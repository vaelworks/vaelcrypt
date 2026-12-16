# Vaelcrypt Fuzzing Workspace

Standalone `cargo-fuzz` harness workspace (excluded from the root Cargo workspace).

Targets for untrusted parsers (`neotales-crypto-file` headers/containers and `vaelcrypt-archive` streaming tar/zip readers) live under `fuzz_targets/`.
