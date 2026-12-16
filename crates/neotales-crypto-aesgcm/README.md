# neotales-crypto-aesgcm

Cross-language PBKDF2 + AES-GCM single-shot binary payload codec compatible with `neotales/dn-crypto` (`Neotales.Crypto.AesGcmEncryptionProvider`) and `neotales/js-crypto` (`encryptDotNetAesGcm` / `decryptDotNetAesGcm`).

- `#![forbid(unsafe_code)]`, zero logging, `zeroize 1.9.2` key and plaintext erasure.
- **Scope:** Small-to-medium in-memory payloads (`<= 64 MiB` default `OpenLimits::max_input_bytes`). Not intended for streaming large files; use [`neotales-crypto-file`](../neotales-crypto-file/README.md) for streaming or multi-recipient containers.
- **Profiles:** `EncryptOptions::dotnet_compat()` (`1/32/32/4/12/16`, `60_000` PBKDF2-SHA256 iterations) and `EncryptOptions::hardened()` (`600_000` iterations, `Default`).
- **Pre-KDF DoS bounds:** `parse_header()` and `decrypt()` validate all lengths, hash IDs, key sizes, and iteration bounds via `OpenLimits` (including `OpenLimits::dotnet_strict()`) before running PBKDF2 or allocating plaintext buffers.
- Language-neutral polyglot test vectors live in [`vectors/vectors.json`](vectors/vectors.json).

## Usage

```rust
use neotales_crypto_aesgcm::{decrypt, encrypt, EncryptOptions, OpenLimits};

let password = b"correct-horse-battery-staple";
let plaintext = b"hello from vaelcrypt";

// Encrypt using .NET / JS compatibility profile (60,000 iterations)
let envelope = encrypt(password, plaintext, &EncryptOptions::dotnet_compat())?;
let recovered = decrypt(password, &envelope, &OpenLimits::dotnet_strict())?;
assert_eq!(recovered.as_slice(), plaintext);

// Or encrypt using the hardened default (600,000 iterations)
let hardened_env = encrypt(password, plaintext, &EncryptOptions::default())?;
let recovered_hardened = decrypt(password, &hardened_env, &OpenLimits::default())?;
assert_eq!(recovered_hardened.as_slice(), plaintext);
# Ok::<(), neotales_crypto_aesgcm::Error>(())
```
