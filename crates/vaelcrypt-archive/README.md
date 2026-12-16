# vaelcrypt-archive

Safe private output staging, streaming `tar`/`zstd`/`zip` archiving, and platform-specific atomic publication (`0.0.0-alpha.0` scaffold).

- `#![deny(unsafe_code)]` (for OS FFI boundaries on macOS/Windows).
- Feature flags: `experimental-private-output`, `experimental-library-output`, `experimental-archive-output`.
