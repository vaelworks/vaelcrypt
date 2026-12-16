//! Post-quantum policy resolution and stderr advisory formatting.

#![forbid(unsafe_code)]

use std::env;

use vaelcrypt::{
    ClassicalWarning, Error, ErrorCode, PqcAdvisory, PqcAssessment, PqcEnforcement, PqcPolicy,
    Recipient, Result, SlotKind, SlotSummary,
};

use crate::theme::TerminalStyle;

/// Resolves [`PqcPolicy`] with exact precedence:
/// CLI flags (`--pqc-only`, `--no-pq-warn`, `--quiet`) > `VCRYPT_PQC_*` > `AGE_PQC_*` > default.
pub(crate) fn resolve_pqc_policy(
    pqc_only_flag: bool,
    no_pq_warn_flag: bool,
    quiet_flag: bool,
) -> Result<PqcPolicy> {
    let enforcement = if pqc_only_flag {
        PqcEnforcement::StrictAll
    } else if let Some(val) = env_nonempty("VCRYPT_PQC_REQUIRED") {
        parse_vcrypt_required(&val)?
    } else if let Some(val) = env_nonempty("AGE_PQC_REQUIRED") {
        parse_age_required(&val)?
    } else {
        PqcEnforcement::WarnClassical
    };

    let emit_warnings = if no_pq_warn_flag || quiet_flag {
        false
    } else if let Some(val) = env_nonempty("VCRYPT_PQC_WARNINGS") {
        parse_vcrypt_warnings(&val)?
    } else if let Some(val) = env_nonempty("AGE_PQC_WARNINGS") {
        parse_age_warnings(&val)?
    } else {
        true
    };

    Ok(PqcPolicy {
        enforcement,
        emit_warnings,
    })
}

fn env_nonempty(key: &str) -> Option<String> {
    env::var(key).ok().and_then(|v| {
        let trimmed = v.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}

fn parse_vcrypt_required(raw: &str) -> Result<PqcEnforcement> {
    match raw.to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" | "strict" | "all" => Ok(PqcEnforcement::StrictAll),
        "allow-only-decrypt" | "allow_only_decrypt" | "encrypt-only" => {
            Ok(PqcEnforcement::StrictEncryptOnly)
        }
        "no" | "false" | "0" | "off" => Ok(PqcEnforcement::WarnClassical),
        _ => Err(Error::new(
            ErrorCode::InvalidInput,
            "invalid VCRYPT_PQC_REQUIRED value (expected yes, allow-only-decrypt, or no)",
        )),
    }
}

fn parse_age_required(raw: &str) -> Result<PqcEnforcement> {
    match raw.to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Ok(PqcEnforcement::StrictAll),
        "allow_only_decrypt" | "allow-only-decrypt" => Ok(PqcEnforcement::StrictEncryptOnly),
        "no" | "false" | "0" | "off" => Ok(PqcEnforcement::WarnClassical),
        _ => Err(Error::new(
            ErrorCode::InvalidInput,
            "invalid AGE_PQC_REQUIRED value (expected YES, ALLOW_ONLY_DECRYPT, or NO)",
        )),
    }
}

fn parse_vcrypt_warnings(raw: &str) -> Result<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "off" | "false" | "0" | "no" | "silence" => Ok(false),
        "on" | "true" | "1" | "yes" => Ok(true),
        _ => Err(Error::new(
            ErrorCode::InvalidInput,
            "invalid VCRYPT_PQC_WARNINGS value (expected on or off)",
        )),
    }
}

fn parse_age_warnings(raw: &str) -> Result<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "silence_i_know_its_not_safe" | "off" | "false" | "0" | "no" => Ok(false),
        "on" | "true" | "1" | "yes" => Ok(true),
        _ => Err(Error::new(
            ErrorCode::InvalidInput,
            "invalid AGE_PQC_WARNINGS value",
        )),
    }
}

fn classical_seal_warning_msg(kinds: &str) -> String {
    format!(
        "encrypting to classical recipient(s) ({kinds}); files may be decrypted by a future quantum computer (harvest-now-decrypt-later). Generate a post-quantum key with 'vcrypt key generate age' (age1pq1...), or suppress with --no-pq-warn / --quiet / VCRYPT_PQC_WARNINGS=off."
    )
}

fn emit_assessment_note(style: TerminalStyle, assessment: PqcAssessment, kinds: &[String]) {
    let joined = if kinds.is_empty() {
        "classical".to_owned()
    } else {
        kinds.join(", ")
    };
    let msg = match assessment {
        PqcAssessment::PostQuantum => return,
        PqcAssessment::ClassicalOnly => format!(
            "input was encrypted without post-quantum protection ({joined}); re-encrypt with an age1pq1... key for long-term confidentiality."
        ),
        PqcAssessment::MixedClassical => format!(
            "input includes classical recipient(s) ({joined}) that do not protect against harvest-now-decrypt-later quantum attacks; re-encrypt without classical recipients for post-quantum confidentiality."
        ),
        _ => "input contains unrecognized slot or stanza type(s); post-quantum protection could not be verified.".to_owned(),
    };
    style.advisory("note:", &msg);
}

/// Emits a classical-recipient `warning:` to stderr when present and permitted by `policy`.
pub(crate) fn emit_seal_warning(
    style: TerminalStyle,
    policy: PqcPolicy,
    warning: Option<&ClassicalWarning>,
) {
    if policy.emit_warnings
        && let Some(warn) = warning
    {
        let joined = if warn.kinds().is_empty() {
            "classical".to_owned()
        } else {
            warn.kinds().join(", ")
        };
        style.advisory("warning:", &classical_seal_warning_msg(&joined));
    }
}

/// Emits a classical / unknown-slot `note:` to stderr when present and permitted by `policy`.
pub(crate) fn emit_open_advisory(style: TerminalStyle, policy: PqcPolicy, advisory: &PqcAdvisory) {
    if policy.emit_warnings {
        emit_assessment_note(style, advisory.assessment(), advisory.kinds());
    }
}

/// Enforces `policy` and optionally emits the classical `warning:` for a single recipient
/// during key generation or `vcrypt key self set`.
pub(crate) fn enforce_or_warn_recipient(
    style: TerminalStyle,
    policy: PqcPolicy,
    recipient: &Recipient,
) -> Result<()> {
    if recipient.is_post_quantum() {
        return Ok(());
    }
    let kind = recipient.kind().as_str();
    if policy.enforcement != PqcEnforcement::WarnClassical {
        return Err(Error::with_detail(
            ErrorCode::PqcPolicyRejected,
            "post-quantum policy rejected classical recipient(s)",
            kind,
        ));
    }
    if policy.emit_warnings {
        style.advisory("warning:", &classical_seal_warning_msg(kind));
    }
    Ok(())
}

/// Emits a post-quantum advisory `note:` to stderr during `vcrypt inspect` for any non-PQ container.
pub(crate) fn emit_inspect_advisory(
    style: TerminalStyle,
    policy: PqcPolicy,
    assessment: PqcAssessment,
    slots: &[SlotSummary],
) {
    if !policy.emit_warnings || assessment == PqcAssessment::PostQuantum {
        return;
    }
    let mut kinds: Vec<String> = Vec::new();
    for slot in slots {
        if !slot.advisory_pq_safe {
            let label = match slot.slot_kind {
                SlotKind::AgeX25519 => "age-x25519",
                SlotKind::SshEd25519 => "ssh-ed25519",
                SlotKind::SshRsa => "ssh-rsa",
                SlotKind::YubiKeyPivTagV2 => slot.stanza_type.as_deref().unwrap_or("p256tagv2"),
                SlotKind::Unknown(_) => continue,
                _ => slot.slot_kind.as_str(),
            };
            if !kinds.iter().any(|existing| existing == label) {
                kinds.push(label.to_owned());
            }
        }
    }
    emit_assessment_note(style, assessment, &kinds);
}
