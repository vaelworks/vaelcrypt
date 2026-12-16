//! Persistent SQLite recipient keybook, groups, and forge key import for `vaelcrypt`.

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
