# neotales-crypto-file

Pure-Rust, `#![forbid(unsafe_code)]` streaming file cryptography for `.vcrypt` v1 and standard `.age` containers (`0.0.0-alpha.0`).

## Features

- **`.vcrypt` v1 chunked 256-bit DEK container (`format_version = 1`):**
  - Single-pass chunked AEAD STREAM (`ChaCha20-Poly1305` / `AES-256-GCM`, default `256 KiB` chunks) with `SHA-256(header)` key-schedule and chunk-AAD binding plus constant-time `confirm_mac` key commitment.
  - Sequential execution below `1 MiB` and bounded `rayon` multi-core batching (`<= OpenLimits::max_in_flight_bytes`, default `16 MiB`) at `>= 1 MiB` (feature `parallel`, enabled by default).
  - Pure-Rust runtime SIMD dispatch (`AES-NI`/`ARMv8-CE` + `AVX2`/`NEON`); `AES-256-GCM` and PBKDF2-SHA-256 (`0x0007`) are wire-ready while FIPS 140-3 module validation stays in lab per project policy.
- **Heterogeneous key slots (`0x0001..=0x000A`):**
  - `AgeMlKem768X25519` (`age1pq1...` via `hpke` X-Wing `ExportOnlyAead`), `AgeX25519`, `SshEd25519`, `SshRsa`, `PassphraseArgon2id`, `PassphraseScrypt`, `PassphrasePbkdf2Sha256` (`0x0007`), `Fido2HmacSecret` (`0x0008`, `HmacSecretDevice` trait boundary), `YubiKeyPivTagV2` / `Plugin` (`0x0009`), and `RecoveryKeyV1` (`0x000A`, `VCR1` Bech32m with 16-byte per-slot salt).
  - Pre-KDF `OpenLimits` + `KdfBudget` concurrency bounds and OpenSSH `<= 64` bcrypt rounds `DoS` guard (`MAX_SSH_BCRYPT_ROUNDS`).
- **Standard `.age` interop & streaming export:**
  - Binary and ASCII-armored `.age` via `neotales-age 0.1.0`, auto-detected by `open_stream` and `inspect_stream`.
  - Direct streaming `.vcrypt` v1 -> `.age` export via `export_to_age_stream` with zero plaintext disk staging.
- **Post-quantum policy & FFI readiness:**
  - `PqcPolicy` (`WarnClassical`, `StrictEncryptOnly`, `StrictAll`) returning structured warnings/advisories with zero library logging or terminal I/O.
  - Cooperative `CancelFlag`, synchronous `ProgressEvent`s, and stable numeric/string `ErrorCode`s.

## Quick Example

```rust
use std::io::Cursor;
use neotales_crypto_file::{
    DecryptOptions, EncryptOptions, Identity, KeyGenKind, SealTarget, UnlockCredential,
    generate_key, open_stream, seal_stream,
};

let keypair = generate_key(KeyGenKind::AgePq)?;
let identity = Identity::parse_age(keypair.private_pem_or_bech32.as_str()?)?;

let mut ciphertext = Vec::new();
seal_stream(
    Cursor::new(b"confidential payload"),
    &mut ciphertext,
    &[SealTarget::Recipient(&keypair.public)],
    EncryptOptions::default(),
)?;

let mut plaintext = Vec::new();
open_stream(
    Cursor::new(&ciphertext),
    &mut plaintext,
    &[UnlockCredential::Identity(&identity)],
    DecryptOptions::default(),
)?;
assert_eq!(plaintext, b"confidential payload");
# Ok::<(), neotales_crypto_file::Error>(())
```

## Polyglot Canonical Test Vectors

Language-neutral `.vcrypt` v1 test vectors (for Rust, C#, Odin, and JS/TS parity) live in:

- [`vectors/vcrypt_v1_vectors.json`](vectors/vcrypt_v1_vectors.json)
- [`vectors/multi_chunk_parallel_aes256gcm.vcrypt`](vectors/multi_chunk_parallel_aes256gcm.vcrypt)
- [`vectors/multi_chunk_parallel_chacha20.vcrypt`](vectors/multi_chunk_parallel_chacha20.vcrypt)
