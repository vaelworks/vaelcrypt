# Vaelcrypt Fuzzing Workspace

Standalone `cargo-fuzz` harness workspace (excluded from the root Cargo workspace).

## Targets ([`fuzz_targets/`](fuzz_targets/))

- [`vcrypt_header`](fuzz_targets/vcrypt_header.rs): exercises `.vcrypt` v1 header parsing under tight `OpenLimits` bounds.
- [`vcrypt_open`](fuzz_targets/vcrypt_open.rs): exercises full `.vcrypt` v1 and `.age` container opening (`open_stream`) with bounded KDF/payload limits, passphrase/recovery credentials, and `io::sink()`.
- [`inspect_stream`](fuzz_targets/inspect_stream.rs): exercises format auto-detection (`.vcrypt` v1, binary `.age`, armored `.age`) and unauthenticated header inspection.
- [`ssh_pem_guard`](fuzz_targets/ssh_pem_guard.rs): exercises `Identity::read` (OpenSSH `openssh-key-v1` PEM + `<= 64` bcrypt rounds `DoS` guard) and `Recipient::parse` against arbitrary byte/UTF-8 inputs.

## Checking & Running

```sh
cargo check --locked --manifest-path fuzz/Cargo.toml
cargo fuzz run vcrypt_header
cargo fuzz run vcrypt_open
cargo fuzz run inspect_stream
cargo fuzz run ssh_pem_guard
```
