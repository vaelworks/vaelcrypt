# vaelcrypt

High-level Rust library facade over `neotales-crypto-file`, `vaelcrypt-keybook`, and `vaelcrypt-archive` (`#![forbid(unsafe_code)]`).

## Features

- **Unified `.vcrypt` v1 & `.age` file orchestration:** `encrypt_file`, `decrypt_file`, `export_file_to_age`, and `inspect_file` with automatic regular-file sizing and atomic no-replace staging (`write_new_ciphertext_file` / `write_new_file`).
- **Declarative recipient resolution:** `RecipientTargetSpec` resolves `--to` keys/contacts, `--list`/`--group` lists, and `SenderSettings` self-inclusion into deduplicated `ResolvedTargets` with `PqcAssessment` and attribution metadata.
- **Archives & `WinZip` export:** `create_archive`, `extract_archive`, and `create_encrypted_zip`.

## Example

```rust
# #[cfg(target_os = "linux")]
# fn main() -> vaelcrypt::Result<()> {
use std::fs;
use vaelcrypt::{
    ContainerFormat, DecryptOptions, EncryptOptions, Identity, KeyGenKind, OpenLimits,
    RecipientTargetSpec, UnlockCredential, decrypt_file, encrypt_file, generate_key, inspect_file,
};

let dir = tempfile::tempdir()?;
let plain = dir.path().join("report.txt");
let sealed = dir.path().join("report.txt.vcrypt");
let restored = dir.path().join("restored.txt");
fs::write(&plain, b"post-quantum confidential report")?;

let key = generate_key(KeyGenKind::AgePq)?;
let identity = Identity::parse_age(key.private_pem_or_bech32.as_str()?)?;

let resolved = RecipientTargetSpec::new()
    .with_to(key.public.as_str())
    .resolve_optional(None, None)?;
assert!(resolved.is_post_quantum());

let seal_report = encrypt_file(
    &plain,
    &sealed,
    &resolved.seal_targets(),
    EncryptOptions::default(),
)?;
assert_eq!(seal_report.seal.format, ContainerFormat::VcryptV1);

let header = inspect_file(&sealed, &OpenLimits::default())?;
assert_eq!(header.slots.len(), 1);

let open_report = decrypt_file(
    &sealed,
    &restored,
    &[UnlockCredential::Identity(&identity)],
    DecryptOptions::default(),
)?;
assert_eq!(open_report.open.format, ContainerFormat::VcryptV1);
assert_eq!(fs::read(&restored)?, b"post-quantum confidential report");
# Ok(())
# }
# #[cfg(not(target_os = "linux"))]
# fn main() {}
```
