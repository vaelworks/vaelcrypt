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

/// Emits a classical-recipient `warning:` to stderr when present and permitted by `policy`.
pub(crate) fn emit_seal_warning(
    style: TerminalStyle,
    policy: PqcPolicy,
    warning: Option<&ClassicalWarning>,
) {
    if policy.emit_warnings
        && let Some(warn) = warning
    {
        style.advisory("warning:", &warn.message);
    }
}

/// Emits a classical-only `note:` to stderr when present and permitted by `policy`.
pub(crate) fn emit_open_advisory(style: TerminalStyle, policy: PqcPolicy, advisory: &PqcAdvisory) {
    if policy.emit_warnings
        && let Some(msg) = &advisory.message
    {
        style.advisory("note:", msg);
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
        let msg = format!(
            "encrypting to classical recipient(s) ({kind}); files may be decrypted by a future quantum computer (harvest-now-decrypt-later). Generate a post-quantum key with 'vcrypt key generate age' (age1pq1...), or suppress with --no-pq-warn / --quiet / VCRYPT_PQC_WARNINGS=off."
        );
        style.advisory("warning:", &msg);
    }
    Ok(())
}

/// Emits the classical-only `note:` to stderr during `vcrypt inspect` if applicable.
pub(crate) fn emit_inspect_advisory(
    style: TerminalStyle,
    policy: PqcPolicy,
    assessment: PqcAssessment,
    slots: &[SlotSummary],
) {
    if !policy.emit_warnings || assessment != PqcAssessment::ClassicalOnly {
        return;
    }
    let mut kinds: Vec<&str> = Vec::new();
    for slot in slots {
        if !slot.advisory_pq_safe {
            let label = match slot.slot_kind {
                SlotKind::AgeX25519 => "age-x25519",
                SlotKind::SshEd25519 => "ssh-ed25519",
                SlotKind::SshRsa => "ssh-rsa",
                SlotKind::YubiKeyPivTagV2 => slot.stanza_type.as_deref().unwrap_or("p256tagv2"),
                _ => slot.slot_kind.as_str(),
            };
            if !kinds.contains(&label) {
                kinds.push(label);
            }
        }
    }
    if kinds.is_empty() {
        kinds.push("classical");
    }
    let joined = kinds.join(", ");
    let msg = format!(
        "input was encrypted without post-quantum protection ({joined}); re-encrypt with an age1pq1... key for long-term confidentiality."
    );
    style.advisory("note:", &msg);
}
