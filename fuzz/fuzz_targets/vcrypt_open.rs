#![no_main]

use std::io::{self, Cursor};

use libfuzzer_sys::fuzz_target;
use neotales_crypto_file::{
    DecryptOptions, OpenLimits, PqcPolicy, RecoveryKey, SecretBytes, UnlockCredential, open_stream,
};

fuzz_target!(|data: &[u8]| {
    let mut limits = OpenLimits::new();
    limits.max_header_bytes = 64 * 1024;
    limits.max_slots = 16;
    limits.max_slot_body_bytes = 4096;
    limits.min_argon2_m_kib = 16_384;
    limits.max_argon2_m_kib = 16_384;
    limits.max_argon2_t = 2;
    limits.max_argon2_p = 1;
    limits.max_scrypt_log_n = 12;
    limits.max_pbkdf2_iterations = 650_000;
    limits.max_payload_bytes = 1024 * 1024;

    let pass = SecretBytes::from_slice(b"fuzz-passphrase");
    let recovery = RecoveryKey::from_bytes([0x42; 32]);
    let creds = [
        UnlockCredential::Passphrase(&pass),
        UnlockCredential::RecoveryKey(&recovery),
    ];
    let opts = DecryptOptions {
        limits,
        pqc: PqcPolicy::default(),
        known_ciphertext_bytes: Some(u64::try_from(data.len()).unwrap_or(u64::MAX)),
        cancel: None,
        progress: None,
    };

    let _ = open_stream(Cursor::new(data), io::sink(), &creds, opts);
});
