# vaelcrypt-archive

Safe atomic private output staging, encrypted `tar`/`zstd` archiving (`.tar.zst.vcrypt` and `.tar.zst.age`), `WinZip` AES-256 AE-2 export, and verified platform publication primitives for Vaelcrypt (`0.0.0-alpha.0`).

## Security invariants

- `#![deny(unsafe_code)]` at crate root, `#![forbid(unsafe_code)]` on all non-OS modules (`error`, `pipe`, `native_archive`, `zip_export`), with `#[allow(unsafe_code)]` strictly isolated to documented `// SAFETY:` syscall wrappers in `src/platform/`.
- All cryptographic streams delegate to [`neotales_crypto_file`](../neotales-crypto-file/README.md).
- Atomic no-replace publication (`write_new_file`, `write_new_ciphertext_file`, `VerifiedCiphertextTarget`, `extract_archive`, `create_encrypted_zip`); returns `Publication::Synced` or `Publication::DurabilityUnconfirmed` so callers never retry committed publications blindly.
- Feature gates on macOS and Windows: `experimental-private-output`, `experimental-library-output`, `experimental-archive-output`.

## Example

```rust
# #[cfg(target_os = "linux")]
# fn main() -> vaelcrypt_archive::Result<()> {
use std::{fs, os::unix::fs::PermissionsExt};
use neotales_crypto_file::{DecryptOptions, KeyGenKind, SealTarget, UnlockCredential, generate_key};
use vaelcrypt_archive::{ArchiveOptions, Publication, create_archive, extract_archive};

let home = std::env::home_dir().expect("home directory");
let dir = tempfile::Builder::new()
    .permissions(fs::Permissions::from_mode(0o700))
    .tempdir_in(home)?;
let src = dir.path().join("doc.txt");
fs::write(&src, b"classified payload")?;

let key = generate_key(KeyGenKind::AgePq).map_err(vaelcrypt_archive::Error::from)?;
let identity = neotales_crypto_file::Identity::parse_age(
    key.private_pem_or_bech32.as_str().map_err(vaelcrypt_archive::Error::from)?,
).map_err(vaelcrypt_archive::Error::from)?;

let archive_path = dir.path().join("bundle.tar.zst.vcrypt");
let created = create_archive(
    &[src],
    &archive_path,
    &[SealTarget::Recipient(&key.public)],
    ArchiveOptions { flat: true, ..ArchiveOptions::default() },
)?;
assert_eq!(created.publication, Publication::Synced);

let out_dir = dir.path().join("restored");
let extracted = extract_archive(
    fs::File::open(&archive_path)?,
    &out_dir,
    &[UnlockCredential::Identity(&identity)],
    DecryptOptions::default(),
)?;
assert_eq!(extracted.publication, Publication::Synced);
assert_eq!(fs::read(out_dir.join("doc.txt"))?, b"classified payload");
# Ok(())
# }
# #[cfg(not(target_os = "linux"))]
# fn main() {}
```
