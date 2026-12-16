//! Cross-language PBKDF2 + AES-CBC + HMAC single binary format codec matching
//! `neotales/dn-crypto` and `neotales/js-crypto`.

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
