#![no_main]

use std::{io::Cursor, sync::Arc};

use libfuzzer_sys::fuzz_target;
use neotales_crypto_file::{Identity, PassphraseCallback, Recipient, SecretBytes};

fuzz_target!(|data: &[u8]| {
    let _ = Identity::read(Cursor::new(data), None);

    let cb: PassphraseCallback = Arc::new(|_| Ok(Some(SecretBytes::from_slice(b"fuzz"))));
    let _ = Identity::read(Cursor::new(data), Some(&cb));

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = Recipient::parse(text);
    }
});
