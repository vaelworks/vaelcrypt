#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use neotales_crypto_file::{OpenLimits, inspect_stream};

fuzz_target!(|data: &[u8]| {
    let mut limits = OpenLimits::new();
    limits.max_header_bytes = 64 * 1024;
    limits.max_slots = 32;
    limits.max_slot_body_bytes = 4096;

    let _ = inspect_stream(Cursor::new(data), &limits);
});
