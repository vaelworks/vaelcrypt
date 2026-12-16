//! Safe private output staging, native `tar`/`zstd`/`zip` archiving, and
//! platform publication primitives for `vaelcrypt`.

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
