//! High-level `vaelcrypt` facade combining [`neotales_crypto_file`],
//! [`vaelcrypt_keybook`], and [`vaelcrypt_archive`].

pub use neotales_crypto_file;
pub use vaelcrypt_archive;
pub use vaelcrypt_keybook;

/// Returns the workspace facade version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
