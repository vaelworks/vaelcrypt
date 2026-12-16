//! Platform-specific private file publication and verified directory tree transactions.
//!
//! All `unsafe` OS syscall wrappers are strictly isolated inside `darwin.rs`,
//! `macos.rs`, and `windows.rs` with explicit `// SAFETY:` invariants.

#[cfg(any(
    target_os = "linux",
    all(
        any(
            feature = "experimental-archive-output",
            feature = "experimental-library-output"
        ),
        any(target_os = "macos", windows)
    )
))]
pub(crate) mod platform_tree;
pub(crate) mod private_output;
