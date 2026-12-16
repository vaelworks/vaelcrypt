# neotales-crypto-aescbc

Cross-language PBKDF2 + AES-CBC + Encrypt-then-MAC (HMAC) single-shot binary payload codec compatible with `neotales/dn-crypto` (`Neotales.Crypto.AesCbcEncryptionProvider`) and `neotales/js-crypto` (`encryptDotNetAes256CbcHmac` / `decryptDotNetAes256CbcHmac`).

- `#![forbid(unsafe_code)]`, zero logging, `zeroize 1.9.2` key and plaintext erasure.
- **Scope & compatibility note:** Designed for small-to-medium in-memory payloads (`<= 64 MiB` input, `<= 1 MiB` authenticated metadata). For `.NET`/`JS` wire parity, a single PBKDF2-derived key is shared for both AES-CBC and HMAC; HMAC is verified in constant time (`subtle::ConstantTimeEq`) strictly before AES-CBC decryption and PKCS#7 unpadding. Prefer [`neotales-crypto-file`](../neotales-crypto-file/README.md) for streaming large files and [`neotales-crypto-aesgcm`](../neotales-crypto-aesgcm/README.md) for new single-shot payloads.
- **Profiles:** `EncryptOptions::dotnet_compat()` (`1/8/32/4/4`, `60_000` PBKDF2-SHA256 iterations) and `EncryptOptions::hardened()` (`32`-byte salt, `600_000` iterations, `Default`).
- **Pre-KDF DoS bounds:** `parse_header()` and `decrypt()` validate all lengths, metadata bounds, block alignment, hash IDs, key sizes, and iteration counts via `OpenLimits` (including `OpenLimits::dotnet_strict()`) before running PBKDF2 or allocating plaintext buffers.
- Language-neutral polyglot test vectors live in [`vectors/vectors.json`](vectors/vectors.json).

## Usage

```rust
use neotales_crypto_aescbc::{decrypt, encrypt, EncryptOptions, OpenLimits};

let password = b"correct-horse-battery-staple";
let plaintext = b"hello from vaelcrypt";
let metadata = b"v1:meta";

// Encrypt using .NET / JS compatibility profile (1/8/32/4/4 @ 60,000 iterations)
let envelope = encrypt(password, plaintext, metadata, &EncryptOptions::dotnet_compat())?;
let opened = decrypt(password, &envelope, &OpenLimits::dotnet_strict())?;
assert_eq!(opened.plaintext.as_slice(), plaintext);
assert_eq!(opened.metadata.as_slice(), metadata);
# Ok::<(), neotales_crypto_aescbc::Error>(())
```
