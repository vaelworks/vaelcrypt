//! Terminal theme configuration, zero-cyan validation, and `NO_COLOR` tests.

use std::{fs, path::Path, process::Command};

use tempfile::TempDir;

const VCRYPT: &str = env!("CARGO_BIN_EXE_vcrypt");

fn run_theme(config: &Path, args: &[&str]) -> std::process::Output {
    Command::new(VCRYPT)
        .env("XDG_CONFIG_HOME", config)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn theme_show_set_and_zero_cyan_validation() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("cfg");
    fs::create_dir_all(&config).unwrap();

    // Default is plain
    let show0 = run_theme(&config, &["theme", "show"]);
    assert!(show0.status.success());
    assert_eq!(String::from_utf8(show0.stdout).unwrap().trim(), "plain");

    for preset in ["light", "dark", "plain"] {
        assert!(
            run_theme(&config, &["theme", "set", preset])
                .status
                .success()
        );
        let out = run_theme(&config, &["theme", "show"]);
        assert!(out.status.success());
        assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), preset);
    }

    // Valid custom theme
    let custom = run_theme(
        &config,
        &[
            "theme",
            "set",
            "custom",
            "--text=#DCA0EE",
            "--background=#1B1221",
        ],
    );
    assert!(custom.status.success());
    let show_json = run_theme(&config, &["theme", "show", "--json"]);
    assert!(show_json.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&show_json.stdout).unwrap();
    assert_eq!(parsed["mode"], "custom");

    // Cyan/teal/sky colors MUST be rejected
    let cyan = run_theme(&config, &["theme", "set", "custom", "--text=#00F0F1"]);
    assert!(!cyan.status.success());
    let cyan_bg = run_theme(
        &config,
        &[
            "theme",
            "set",
            "custom",
            "--text=#FFFFFF",
            "--background=#008080",
        ],
    );
    assert!(!cyan_bg.status.success());

    // Low-contrast pairs MUST be rejected
    let low_contrast = run_theme(
        &config,
        &[
            "theme",
            "set",
            "custom",
            "--text=#777777",
            "--background=#888888",
        ],
    );
    assert!(!low_contrast.status.success());
}

#[test]
fn redirected_and_no_color_help_has_zero_ansi_escapes() {
    let tmp = TempDir::new().unwrap();
    let config = tmp.path().join("cfg");
    fs::create_dir_all(&config).unwrap();
    assert!(
        run_theme(&config, &["theme", "set", "dark"])
            .status
            .success()
    );

    let out = Command::new(VCRYPT)
        .env("XDG_CONFIG_HOME", &config)
        .env("NO_COLOR", "1")
        .env("TERM", "xterm-256color")
        .env("COLORTERM", "truecolor")
        .arg("--help")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!out.stdout.contains(&0x1b));
}
