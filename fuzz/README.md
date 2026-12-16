# Vaelcrypt Fuzzing Workspace

Standalone `cargo-fuzz` harness workspace (excluded from the root Cargo workspace).

## Targets (`fuzz_targets/`)

- `vcrypt_header`: exercises `.vcrypt` v1 header parsing under tight `OpenLimits` bounds.
- `vcrypt_open`: exercises full `.vcrypt` v1 and `.age` container opening (`open_stream`) with
  bounded KDF/payload limits, passphrase/recovery credentials, and `io::sink()`.
- `inspect_stream`: exercises format auto-detection (`.vcrypt` v1, binary `.age`, armored `.age`)
  and unauthenticated header inspection.
- `ssh_pem_guard`: exercises `Identity::read` (OpenSSH `openssh-key-v1` PEM + `<= 64` bcrypt
  rounds DoS guard) and `Recipient::parse` against arbitrary byte/UTF-8 inputs.

## Checking & Running

```sh
cargo check --manifest-path fuzz/Cargo.toml
cargo fuzz run vcrypt_header
cargo fuzz run vcrypt_open
cargo fuzz run inspect_stream
cargo fuzz run ssh_pem_guard
```
