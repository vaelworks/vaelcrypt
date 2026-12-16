//! Post-quantum policy enforcement and structured advisory reporting (zero library logging).

use crate::error::{Error, ErrorCode, Result};

/// Policy governing classical (non-post-quantum) recipients, identities, and containers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum PqcEnforcement {
    /// Allow classical operations while populating advisory warnings when enabled.
    #[default]
    WarnClassical,
    /// Reject classical recipients during encryption/export; allow decrypting inputs with an
    /// advisory note.
    StrictEncryptOnly,
    /// Reject all non-post-quantum encryption and decryption (rejects `ClassicalOnly`,
    /// `MixedClassical`, and `Unknown` containers).
    StrictAll,
}

/// Caller-supplied post-quantum policy configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PqcPolicy {
    /// Enforcement level.
    pub enforcement: PqcEnforcement,
    /// Whether advisory warning/note strings should be generated in reports.
    pub emit_warnings: bool,
}

impl Default for PqcPolicy {
    fn default() -> Self {
        Self {
            enforcement: PqcEnforcement::WarnClassical,
            emit_warnings: true,
        }
    }
}

impl PqcPolicy {
    /// Creates a policy with the specified enforcement level and warnings enabled.
    #[must_use]
    pub const fn new(enforcement: PqcEnforcement) -> Self {
        Self {
            enforcement,
            emit_warnings: true,
        }
    }

    /// Disables advisory warning generation (does not relax [`PqcEnforcement`]).
    #[must_use]
    pub const fn without_warnings(mut self) -> Self {
        self.emit_warnings = false;
        self
    }
}

/// Warning emitted in [`crate::SealReport`] when encrypting to at least one classical target.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ClassicalWarning {
    /// Deduplicated canonical names of classical target kinds present.
    pub recipient_kinds: Vec<String>,
    /// Human-readable product-agnostic warning text (without `"warning: "` prefix).
    pub message: String,
}

impl ClassicalWarning {
    /// Returns the deduplicated canonical names of classical target kinds present.
    #[must_use]
    pub fn kinds(&self) -> &[String] {
        &self.recipient_kinds
    }

    /// Returns the human-readable product-agnostic warning message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Overall post-quantum classification of a target set or container header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum PqcAssessment {
    /// Every recipient/slot uses post-quantum or 256-bit symmetric protection.
    PostQuantum,
    /// Container mixes at least one post-quantum/symmetric slot with at least one classical slot.
    MixedClassical,
    /// Container uses only classical asymmetric slots/stanzas.
    ClassicalOnly,
    /// Container contains unknown slot/stanza types and no known classical ones.
    Unknown,
}

/// Advisory summary returned in [`crate::OpenReport`].
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct PqcAdvisory {
    /// Assessed post-quantum status of the opened container header.
    pub assessment: PqcAssessment,
    /// Deduplicated classical slot/stanza names observed in the header.
    pub classical_kinds: Vec<String>,
    /// Optional human-readable product-agnostic advisory note when the input lacks post-quantum protection.
    pub message: Option<String>,
}

impl PqcAdvisory {
    /// Returns the assessed post-quantum status of the opened container header.
    #[must_use]
    pub const fn assessment(&self) -> PqcAssessment {
        self.assessment
    }

    /// Returns the deduplicated classical slot/stanza names observed in the header.
    #[must_use]
    pub fn kinds(&self) -> &[String] {
        &self.classical_kinds
    }

    /// Returns the optional human-readable advisory message.
    #[must_use]
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }
}

/// Evaluates [`PqcPolicy`] against encryption/export targets.
///
/// Any classical target — even when mixed with post-quantum targets — triggers
/// [`ErrorCode::PqcPolicyRejected`] under `StrictEncryptOnly` or `StrictAll`, or a
/// [`ClassicalWarning`] under `WarnClassical`.
pub(crate) fn evaluate_seal_policy<'a>(
    policy: PqcPolicy,
    classical_kinds: impl IntoIterator<Item = &'a str>,
) -> Result<Option<ClassicalWarning>> {
    let kinds = dedup_kinds(classical_kinds);
    if kinds.is_empty() {
        return Ok(None);
    }
    if policy.enforcement != PqcEnforcement::WarnClassical {
        return Err(Error::with_detail(
            ErrorCode::PqcPolicyRejected,
            "post-quantum policy rejected classical recipient(s)",
            kinds.join(", "),
        ));
    }
    if !policy.emit_warnings {
        return Ok(None);
    }
    let joined = kinds.join(", ");
    let message = format!(
        "classical recipient(s) ({joined}) do not protect against harvest-now-decrypt-later quantum attacks; prefer a post-quantum ML-KEM-768+X25519 (age1pq1...) key"
    );
    Ok(Some(ClassicalWarning {
        recipient_kinds: kinds,
        message,
    }))
}

/// Evaluates [`PqcPolicy`] against an opened container header.
pub(crate) fn evaluate_open_policy(
    policy: PqcPolicy,
    assessment: PqcAssessment,
    classical_kinds: &[String],
) -> Result<PqcAdvisory> {
    let kinds = dedup_kinds(classical_kinds.iter().map(String::as_str));
    if policy.enforcement == PqcEnforcement::StrictAll && assessment != PqcAssessment::PostQuantum {
        let (msg, detail) = match assessment {
            PqcAssessment::ClassicalOnly => (
                "post-quantum policy rejected classical-only input",
                kinds.join(", "),
            ),
            PqcAssessment::MixedClassical => (
                "post-quantum policy rejected container with classical recipient(s)",
                kinds.join(", "),
            ),
            _ => (
                "post-quantum policy rejected container with unrecognized slot or stanza type(s)",
                if kinds.is_empty() {
                    "unknown".to_owned()
                } else {
                    kinds.join(", ")
                },
            ),
        };
        return Err(Error::with_detail(
            ErrorCode::PqcPolicyRejected,
            msg,
            detail,
        ));
    }
    let message = if policy.emit_warnings {
        match assessment {
            PqcAssessment::PostQuantum => None,
            PqcAssessment::ClassicalOnly => {
                let joined = if kinds.is_empty() {
                    "classical".to_owned()
                } else {
                    kinds.join(", ")
                };
                Some(format!(
                    "input was encrypted without post-quantum protection ({joined}); re-encrypt with a post-quantum (age1pq1...) key for long-term confidentiality"
                ))
            }
            PqcAssessment::MixedClassical => {
                let joined = if kinds.is_empty() {
                    "classical".to_owned()
                } else {
                    kinds.join(", ")
                };
                Some(format!(
                    "input includes classical recipient(s) ({joined}) that do not protect against harvest-now-decrypt-later quantum attacks; re-encrypt without classical recipients for post-quantum confidentiality"
                ))
            }
            _ => Some(
                "input contains unrecognized slot or stanza type(s); post-quantum protection could not be verified"
                    .to_owned(),
            ),
        }
    } else {
        None
    };
    Ok(PqcAdvisory {
        assessment,
        classical_kinds: kinds,
        message,
    })
}

pub(crate) fn dedup_kinds<'a>(items: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        if !out.iter().any(|existing| existing == item) {
            out.push(item.to_owned());
        }
    }
    out
}
