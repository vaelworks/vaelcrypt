//! CLI help, docopt usage, removed-command guards, and zero-echo parse error tests.

use std::process::Command;

const VCRYPT: &str = env!("CARGO_BIN_EXE_vcrypt");

#[test]
fn root_and_subcommands_include_docopt_usage_and_examples() {
    let root = Command::new(VCRYPT).arg("--help").output().unwrap();
    assert!(root.status.success());
    let stdout = String::from_utf8(root.stdout).unwrap();
    assert!(stdout.contains("Vaelcrypt — local post-quantum .vcrypt & age encryption"));
    assert!(stdout.contains("Usage:"));
    assert!(stdout.contains("Examples:"));

    for forbidden in ["bundle", "document", "vault", "zip extract", "zip decrypt"] {
        assert!(
            !stdout.contains(forbidden),
            "legacy token `{forbidden}` leaked into root --help"
        );
    }

    for sub in [
        "encrypt",
        "decrypt",
        "inspect",
        "export-age",
        "archive",
        "extract",
        "zip",
        "key",
        "list",
        "completion",
        "theme",
    ] {
        let out = Command::new(VCRYPT).args([sub, "--help"]).output().unwrap();
        assert!(out.status.success(), "{sub} --help failed");
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains("Usage:"), "{sub} --help missing Usage:");
        assert!(text.contains("Examples:"), "{sub} --help missing Examples:");
    }
}

#[test]
fn removed_legacy_commands_are_rejected() {
    for legacy in [
        vec!["bundle", "--help"],
        vec!["document", "--help"],
        vec!["vault", "--help"],
        vec!["zip", "extract"],
        vec!["zip", "decrypt"],
    ] {
        let out = Command::new(VCRYPT).args(&legacy).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "legacy command {legacy:?} did not exit 2"
        );
    }
}

#[test]
fn parse_errors_never_echo_raw_cli_arguments() {
    let secret_token = "super-secret-mistyped-passphrase-12345";
    for args in [
        vec![secret_token],
        vec!["encrypt", "--unknown-secret-flag", secret_token],
        vec!["encrypt", "--format", secret_token, "input.txt"],
        vec!["completion", secret_token],
    ] {
        let out = Command::new(VCRYPT).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stdout.contains(secret_token) && !stderr.contains(secret_token),
            "parse error echoed CLI argument in {args:?}: stderr={stderr}"
        );
        assert!(
            stderr.contains("Run 'vcrypt --help' for usage."),
            "missing usage hint in stderr: {stderr}"
        );
    }
}

#[test]
fn version_exits_zero_and_prints_to_stdout() {
    let out = Command::new(VCRYPT).arg("--version").output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("vcrypt "));
    assert_eq!(out.stderr, b"");
}
