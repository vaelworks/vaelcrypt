//! Persistent `SQLite` recipient keybook, TOFU forge pinning, recipient lists,
//! sender configuration, terminal appearance validation, and read-only shell completion.
//!
//! # Security properties
//! - `#![forbid(unsafe_code)]` across the entire crate.
//! - Zero third-party types (`rusqlite`, `ureq`) leaked in public signatures.
//! - Zero library logging and zero stdout/stderr writes.
//! - `SQLite` extension loading disabled at compile time and `trusted_schema = OFF` at runtime.

#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

pub mod appearance;
pub mod completion;
mod config_file;
pub mod error;
pub mod keybook;
pub mod remote;
pub mod sender;

/// Maximum recipients allowed in a single resolved set, forge response, or group batch.
pub const MAX_RECIPIENTS: usize = 128;

pub use appearance::{AppearanceFile, Client, MIN_WCAG_CONTRAST, Rgb, TerminalTheme};
pub use completion::{CompletionTarget, completion_candidates_readonly};
pub use error::{Error, ErrorCode, Result};
pub use keybook::{
    Contact, ContactRemoval, ContactSummary, GroupAddition, GroupInspection, KeySummary, Keybook,
    Member, PinUpdate, ResolvedRecipient, ResolvedRecipientSummary, assess_recipients_pqc,
    assess_resolved_pqc,
};
pub use neotales_crypto_file::{PqcAssessment, Recipient, RecipientKind};
#[cfg(feature = "forge-http")]
pub use remote::fetch_keys;
pub use remote::{FetchedKeys, MAX_FORGE_BODY_BYTES, RemoteSource, parse_keys_response};
pub use sender::SenderSettings;

/// Returns the crate version string.
#[must_use]
pub const fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
