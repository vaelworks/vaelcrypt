//! Integration tests for sender settings, appearance file persistence, and terminal theme validation.

use std::{fs, path::PathBuf};

use neotales_crypto_file::{KeyGenKind, generate_key};
use vaelcrypt_keybook::{
    AppearanceFile, ErrorCode, MAX_RECIPIENTS, Rgb, SenderSettings, TerminalTheme,
};

#[test]
fn sender_supports_pq_and_classical_and_enforces_recipient_limit() {
    let directory = tempfile::tempdir().unwrap();
    let settings = SenderSettings::at(directory.path().join("sender-recipient"));

    let pq_sender = generate_key(KeyGenKind::AgePq).unwrap().public;
    settings.set(&pq_sender).unwrap();
    assert_eq!(settings.is_post_quantum().unwrap(), Some(true));
    assert!(matches!(
        settings.include(&mut vec![]),
        Err(ref err) if err.code() == ErrorCode::NoKeys
    ));

    let mut recipients: Vec<_> = (0..(MAX_RECIPIENTS - 1))
        .map(|_| generate_key(KeyGenKind::AgeClassic).unwrap().public)
        .collect();
    assert!(settings.include(&mut recipients).unwrap());
    assert_eq!(recipients.len(), MAX_RECIPIENTS);
    assert_eq!(recipients[MAX_RECIPIENTS - 1], pq_sender);
    assert!(settings.include(&mut recipients).unwrap());
    assert_eq!(recipients.len(), MAX_RECIPIENTS);

    let classic_sender = generate_key(KeyGenKind::AgeClassic).unwrap().public;
    settings.set(&classic_sender).unwrap();
    assert_eq!(settings.is_post_quantum().unwrap(), Some(false));
    assert!(matches!(
        settings.include(&mut recipients),
        Err(ref err) if err.code() == ErrorCode::LimitExceeded
    ));

    settings.clear().unwrap();
    assert_eq!(settings.load().unwrap(), None);
}

#[test]
fn explicit_bare_filename_loads_and_saves_in_working_directory() {
    let path = tempfile::Builder::new()
        .prefix(".appearance-test-")
        .tempfile_in(".")
        .unwrap()
        .into_temp_path();
    fs::write(&path, b"dark\n").unwrap();
    let file = AppearanceFile::at(PathBuf::from(path.file_name().unwrap()));
    assert_eq!(file.load().unwrap().as_deref(), Some("dark\n"));
    file.save("light").unwrap();
    assert_eq!(file.load().unwrap().as_deref(), Some("light\n"));
    assert_eq!(fs::read(&path).unwrap(), b"light\n");
}

#[test]
fn terminal_theme_validates_wcag_contrast_and_zero_cyan() {
    // Reject cyan/teal/sky colors (HSL 165-205 deg at >=15% saturation).
    for cyan in ["#00ffff", "#009689", "#2eb1ef"] {
        let rgb: Rgb = cyan.parse().unwrap();
        assert!(rgb.is_cyan_hue(), "{cyan} must be detected as cyan");
        assert!(matches!(
            TerminalTheme::custom(cyan, None),
            Err(ref err) if err.code() == ErrorCode::AppearanceInvalid
        ));
        assert!(matches!(
            TerminalTheme::custom("#ffffff", Some(cyan)),
            Err(ref err) if err.code() == ErrorCode::AppearanceInvalid
        ));
    }

    // Reject insufficient WCAG contrast (< 4.5:1).
    assert!(matches!(
        TerminalTheme::custom("#777777", Some("#888888")),
        Err(ref err) if err.code() == ErrorCode::AppearanceInvalid
    ));

    // Accept Vaelcrypt signature plum colors and non-cyan high-contrast pairs.
    let custom = TerminalTheme::custom("#DCA0EE", Some("#140C18")).unwrap();
    assert_eq!(custom.encode(), "custom #dca0ee #140c18");
    assert_eq!(TerminalTheme::parse(&custom.encode()).unwrap(), custom);
    let json = custom.to_json().unwrap();
    assert!(json.contains("\"mode\":\"custom\""));
    assert!(json.contains("\"#dca0ee\""));
    assert!(json.contains("\"#140c18\""));
    assert!(!json.contains("[220"));
    assert_eq!(
        serde_json::from_str::<TerminalTheme>(&json).unwrap(),
        custom
    );

    for preset in [
        TerminalTheme::Plain,
        TerminalTheme::Light,
        TerminalTheme::Dark,
    ] {
        if let Some((fg, _)) = preset.colors() {
            assert!(!fg.is_cyan_hue());
        }
    }
}
