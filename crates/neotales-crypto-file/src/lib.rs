//! Low-level file encryption primitives for `vaelcrypt`.
//!
//! This crate houses the cryptographic building blocks (`neotales-age`,
//! `neotales-x509`, AEAD, KDF, HPKE, and `.vcrypt` container codecs) ported in
//! subsequent work packages.

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
