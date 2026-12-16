//! Post-quantum policy enforcement and structured advisory reporting (zero library logging).

use crate::error::{Error, ErrorCode, Result};

/// Policy governing classical (non-post-quantum) recipients, identities, and containers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PqcEnforcement {
    /// Allow classical operations while populating advisory warnings when enabled.
    #[default]
    WarnClassical,
    /// Reject classical recipients during encryption/export; allow decrypting classical inputs
    /// with an advisory note (`AGE_PQC_REQUIRED=ALLOW_ONLY_DECRYPT`).
    StrictEncryptOnly,
    /// Reject all classical encryption and decryption (`--pqc-only` / `VCRYPT_PQC_REQUIRED=yes`).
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
pub struct ClassicalWarning {
    /// Deduplicated canonical names of classical target kinds present.
    pub recipient_kinds: Vec<String>,
    /// Human-readable warning text (without `"warning: "` prefix).
    pub message: String,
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
pub struct PqcAdvisory {
    /// Assessed post-quantum status of the opened container header.
    pub assessment: PqcAssessment,
    /// Deduplicated classical slot/stanza names observed in the header.
    pub classical_kinds: Vec<String>,
    /// Optional human-readable advisory note when the input lacks post-quantum protection.
    pub message: Option<String>,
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
        "encrypting to classical recipient(s) ({joined}); files may be decrypted by a future quantum computer (harvest-now-decrypt-later). Generate a post-quantum key with 'vcrypt key generate age' (age1pq1...), or suppress with --no-pq-warn / --quiet / VCRYPT_PQC_WARNINGS=off."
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
    if assessment == PqcAssessment::ClassicalOnly && policy.enforcement == PqcEnforcement::StrictAll
    {
        return Err(Error::with_detail(
            ErrorCode::PqcPolicyRejected,
            "post-quantum policy rejected classical-only input",
            kinds.join(", "),
        ));
    }
    let message = if assessment == PqcAssessment::ClassicalOnly && policy.emit_warnings {
        let joined = kinds.join(", ");
        Some(format!(
            "input was encrypted without post-quantum protection ({joined}); re-encrypt with an age1pq1... key for long-term confidentiality."
        ))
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
