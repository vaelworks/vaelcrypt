#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use neotales_crypto_file::{OpenLimits, VCRYPT_MAGIC, inspect_stream};

fuzz_target!(|data: &[u8]| {
    let mut limits = OpenLimits::new();
    limits.max_header_bytes = 64 * 1024;
    limits.max_slots = 16;
    limits.max_slot_body_bytes = 4096;

    // Exercise raw input and also inputs forced to start with the .vcrypt v1 magic prefix.
    let _ = inspect_stream(Cursor::new(data), &limits);

    let mut prefixed = Vec::with_capacity(VCRYPT_MAGIC.len() + data.len());
    prefixed.extend_from_slice(VCRYPT_MAGIC);
    prefixed.extend_from_slice(data);
    let _ = inspect_stream(Cursor::new(&prefixed), &limits);
});
