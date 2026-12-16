//! Integration tests for `neotales-crypto-aescbc`.

use std::collections::BTreeMap;
use std::time::Instant;

use neotales_crypto_aescbc::{
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_METADATA_BYTES, EncryptOptions, ErrorCode, FORMAT_VERSION,
    HEADER_LEN, HashAlgorithm, IV_LEN, KeySize, OpenLimits, SecretBytes, crate_version, decrypt,
    encrypt, parse_header,
};

#[derive(Debug)]
enum JsonValue {
    Null,
    #[expect(dead_code)]
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    fn as_object(&self) -> &BTreeMap<String, JsonValue> {
        match self {
            Self::Object(map) => map,
            _ => panic!("expected JSON object"),
        }
    }

    fn as_array(&self) -> &[JsonValue] {
        match self {
            Self::Array(items) => items,
            _ => panic!("expected JSON array"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            _ => panic!("expected JSON string"),
        }
    }

    fn as_i64(&self) -> i64 {
        match self {
            Self::Int(n) => *n,
            _ => panic!("expected JSON int"),
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> u8 {
        let b = self.bytes[self.pos];
        self.pos += 1;
        b
    }

    fn parse_value(&mut self) -> JsonValue {
        match self.peek().expect("unexpected EOF") {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => JsonValue::Str(self.parse_string()),
            b't' => {
                self.pos += 4;
                JsonValue::Bool(true)
            }
            b'f' => {
                self.pos += 5;
                JsonValue::Bool(false)
            }
            b'n' => {
                self.pos += 4;
                JsonValue::Null
            }
            b'-' | b'0'..=b'9' => JsonValue::Int(self.parse_int()),
            other => panic!("unexpected JSON byte: {other}"),
        }
    }

    fn parse_object(&mut self) -> JsonValue {
        assert_eq!(self.next(), b'{');
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return JsonValue::Object(map);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string();
            assert_eq!(self.peek(), Some(b':'));
            self.pos += 1;
            let val = self.parse_value();
            map.insert(key, val);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                other => panic!("unexpected object delimiter: {other:?}"),
            }
        }
        JsonValue::Object(map)
    }

    fn parse_array(&mut self) -> JsonValue {
        assert_eq!(self.next(), b'[');
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return JsonValue::Array(items);
        }
        loop {
            items.push(self.parse_value());
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                other => panic!("unexpected array delimiter: {other:?}"),
            }
        }
        JsonValue::Array(items)
    }

    fn parse_string(&mut self) -> String {
        assert_eq!(self.next(), b'"');
        let mut out = String::new();
        let mut chunk_start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                out.push_str(std::str::from_utf8(&self.bytes[chunk_start..self.pos]).unwrap());
                self.pos += 1;
                return out;
            }
            if b == b'\\' {
                out.push_str(std::str::from_utf8(&self.bytes[chunk_start..self.pos]).unwrap());
                self.pos += 1;
                let esc = self.next();
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).unwrap();
                        let code = u32::from_str_radix(hex, 16).unwrap();
                        out.push(char::from_u32(code).unwrap());
                        self.pos += 4;
                    }
                    other => panic!("unsupported JSON escape: {other}"),
                }
                chunk_start = self.pos;
            } else {
                self.pos += 1;
            }
        }
        panic!("unterminated JSON string");
    }

    fn parse_int(&mut self) -> i64 {
        self.skip_ws();
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .unwrap()
            .parse::<i64>()
            .unwrap()
    }
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2));
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        let pair = std::str::from_utf8(&bytes[idx..idx + 2]).expect("ascii hex");
        out.push(u8::from_str_radix(pair, 16).expect("valid hex byte"));
        idx += 2;
    }
    out
}

#[test]
fn polyglot_vectors_valid_and_invalid() {
    let raw = include_str!("../vectors/vectors.json");
    let root = JsonParser::new(raw).parse_value();
    let obj = root.as_object();

    for entry in obj["valid"].as_array() {
        let v = entry.as_object();
        let name = v["name"].as_str();
        let password = v["password_utf8"].as_str().as_bytes();
        let expected_salt = decode_hex(v["salt_hex"].as_str());
        let expected_iv = decode_hex(v["iv_hex"].as_str());
        let expected_metadata = decode_hex(v["metadata_hex"].as_str());
        let expected_plaintext = decode_hex(v["plaintext_hex"].as_str());
        let envelope = decode_hex(v["envelope_hex"].as_str());

        let limits = if v["profile"].as_str() == "dotnet_compat" {
            OpenLimits::dotnet_strict()
        } else {
            OpenLimits::default()
        };

        let header = parse_header(&envelope, &limits).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(header.version, FORMAT_VERSION, "{name}");
        assert_eq!(
            header.salt_size,
            usize::try_from(v["salt_size"].as_i64()).unwrap(),
            "{name}"
        );
        assert_eq!(
            header.key_size.wire_value(),
            i16::try_from(v["key_size"].as_i64()).unwrap(),
            "{name}"
        );
        assert_eq!(
            header.kdf_hash.id(),
            i16::try_from(v["kdf_hash_id"].as_i64()).unwrap(),
            "{name}"
        );
        assert_eq!(
            header.hmac_hash.id(),
            i16::try_from(v["hmac_hash_id"].as_i64()).unwrap(),
            "{name}"
        );
        assert_eq!(
            header.iterations,
            u32::try_from(v["iterations"].as_i64()).unwrap(),
            "{name}"
        );
        assert_eq!(header.metadata_size, expected_metadata.len(), "{name}");
        assert_eq!(
            &envelope[header.salt_offset..header.iv_offset],
            expected_salt.as_slice(),
            "{name}"
        );
        assert_eq!(
            &envelope[header.iv_offset..header.metadata_offset],
            expected_iv.as_slice(),
            "{name}"
        );
        assert_eq!(
            &envelope[header.metadata_offset..header.hmac_offset],
            expected_metadata.as_slice(),
            "{name}"
        );
        assert!(header.ciphertext_len >= IV_LEN && header.ciphertext_len.is_multiple_of(IV_LEN));

        let opened = decrypt(password, &envelope, &limits)
            .unwrap_or_else(|e| panic!("{name} decrypt failed: {e}"));
        assert_eq!(opened.plaintext(), expected_plaintext.as_slice(), "{name}");
        assert_eq!(opened.metadata(), expected_metadata.as_slice(), "{name}");
    }

    for entry in obj["invalid"].as_array() {
        let v = entry.as_object();
        let name = v["name"].as_str();
        let password = v["password_utf8"].as_str().as_bytes();
        let envelope = decode_hex(v["envelope_hex"].as_str());
        let expected_code = v["expected_error_code"].as_str();

        let err = decrypt(password, &envelope, &OpenLimits::default())
            .expect_err(&format!("{name} should fail"));
        assert_eq!(err.code().as_str(), expected_code, "{name}");
    }
}

#[test]
fn wire_header_offsets_and_be_metadata_len_in_hmac() {
    let raw = include_str!("../vectors/vectors.json");
    let root = JsonParser::new(raw).parse_value();
    // Index 1: 1B plaintext, 5-byte binary metadata [0, 1, 127, 128, 255], dotnet_compat (1/8/32/4/4)
    let v = root.as_object()["valid"].as_array()[1].as_object();
    let envelope = decode_hex(v["envelope_hex"].as_str());

    // Exact signed little-endian 18-byte header
    assert_eq!(&envelope[0..2], &1_i16.to_le_bytes());
    assert_eq!(&envelope[2..4], &8_i16.to_le_bytes());
    assert_eq!(&envelope[4..6], &32_i16.to_le_bytes());
    assert_eq!(&envelope[6..8], &4_i16.to_le_bytes());
    assert_eq!(&envelope[8..10], &4_i16.to_le_bytes());
    assert_eq!(&envelope[10..14], &60_000_i32.to_le_bytes());
    assert_eq!(&envelope[14..18], &5_i32.to_le_bytes());

    let header = parse_header(&envelope, &OpenLimits::dotnet_strict()).unwrap();
    assert_eq!(header.salt_offset, HEADER_LEN);
    assert_eq!(header.iv_offset, 26);
    assert_eq!(header.metadata_offset, 42);
    assert_eq!(header.hmac_offset, 47);
    assert_eq!(header.ciphertext_offset, 79);
    assert_eq!(header.ciphertext_len, 16);
    assert_eq!(
        &envelope[header.metadata_offset..header.hmac_offset],
        &[0x00, 0x01, 0x7f, 0x80, 0xff]
    );
}

#[test]
fn round_trip_block_boundaries_profiles_and_redacted_debug() {
    assert_ne!(crate_version(), "");

    let password = b"cbc-round-trip-password";
    let metadata = &[0_u8, 1, 127, 128, 255];

    for len in [0usize, 1, 15, 16, 17, 31, 32, 33] {
        let payload: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let env = encrypt(
            password,
            &payload,
            metadata,
            &EncryptOptions::dotnet_compat(),
        )
        .unwrap();
        let opened = decrypt(password, &env, &OpenLimits::dotnet_strict()).unwrap();
        assert_eq!(opened.plaintext.as_slice(), payload.as_slice());
        assert_eq!(opened.metadata.as_slice(), metadata);

        let dbg = format!("{opened:?}");
        assert!(dbg.contains("[REDACTED]"));
        if !payload.is_empty() && payload.len() >= 4 {
            assert!(!dbg.contains(&format!("{:?}", &payload[..4])));
        }
    }

    // Fresh salt + IV on consecutive calls
    let env_a = encrypt(
        password,
        b"same",
        metadata,
        &EncryptOptions::dotnet_compat(),
    )
    .unwrap();
    let env_b = encrypt(
        password,
        b"same",
        metadata,
        &EncryptOptions::dotnet_compat(),
    )
    .unwrap();
    assert_ne!(&env_a[18..42], &env_b[18..42]);

    // Hardened default (32B salt, 600_000 iterations)
    let hard = encrypt(password, b"hardened-cbc", b"", &EncryptOptions::default()).unwrap();
    let hdr = parse_header(&hard, &OpenLimits::default()).unwrap();
    assert_eq!(hdr.salt_size, 32);
    assert_eq!(hdr.iterations, 600_000);
    let opened_hard = decrypt(password, &hard, &OpenLimits::default()).unwrap();
    assert_eq!(opened_hard.plaintext.as_slice(), b"hardened-cbc");

    // dotnet_strict rejects hardened (salt_size != 8, iterations != 60_000)
    assert_eq!(
        decrypt(password, &hard, &OpenLimits::dotnet_strict())
            .unwrap_err()
            .code(),
        ErrorCode::LimitExceeded
    );
}

#[test]
fn aes128_and_all_hash_combinations_round_trip() {
    let password = b"pw-cbc-matrix";
    let msg = b"cbc matrix message";
    let meta = b"meta";

    for (key_size, kdf_hash, hmac_hash) in [
        (
            KeySize::Aes128,
            HashAlgorithm::Sha256,
            HashAlgorithm::Sha256,
        ),
        (
            KeySize::Aes128,
            HashAlgorithm::Sha384,
            HashAlgorithm::Sha512,
        ),
        (
            KeySize::Aes256,
            HashAlgorithm::Sha512,
            HashAlgorithm::Sha384,
        ),
    ] {
        let opts = EncryptOptions::dotnet_compat()
            .with_key_size(key_size)
            .with_kdf_hash(kdf_hash)
            .with_hmac_hash(hmac_hash)
            .with_salt_size(16);
        let env = encrypt(password, msg, meta, &opts).unwrap();
        let opened = decrypt(password, &env, &OpenLimits::default()).unwrap();
        assert_eq!(opened.plaintext(), msg);
        assert_eq!(opened.metadata(), meta);
    }
}

#[test]
fn empty_password_and_pre_kdf_limits() {
    let opts = EncryptOptions::dotnet_compat();
    assert_eq!(
        encrypt(b"", b"abc", b"", &opts).unwrap_err().code(),
        ErrorCode::EmptyPassword
    );

    let env = encrypt(b"pw", b"abc", b"meta", &opts).unwrap();
    assert_eq!(
        decrypt(b"", &env, &OpenLimits::default())
            .unwrap_err()
            .code(),
        ErrorCode::EmptyPassword
    );

    assert_eq!(DEFAULT_MAX_INPUT_BYTES, 64 * 1024 * 1024);
    assert_eq!(DEFAULT_MAX_METADATA_BYTES, 1024 * 1024);

    // Metadata limit on encrypt
    let tiny_meta_opts = EncryptOptions::dotnet_compat().with_max_metadata_bytes(2);
    assert_eq!(
        encrypt(b"pw", b"abc", b"meta", &tiny_meta_opts)
            .unwrap_err()
            .code(),
        ErrorCode::LimitExceeded
    );

    // Pre-KDF DoS check: huge iteration count rejected without running PBKDF2
    let mut dos_env = env.clone();
    dos_env[10..14].copy_from_slice(&1_000_000_000_i32.to_le_bytes());
    let start = Instant::now();
    assert_eq!(
        decrypt(b"pw", &dos_env, &OpenLimits::default())
            .unwrap_err()
            .code(),
        ErrorCode::LimitExceeded
    );
    assert!(start.elapsed().as_millis() < 50);

    // Metadata size > OpenLimits rejected before KDF
    let small_meta_limits = OpenLimits::default().with_max_metadata_bytes(2);
    assert_eq!(
        decrypt(b"pw", &env, &small_meta_limits).unwrap_err().code(),
        ErrorCode::LimitExceeded
    );

    // Negative metadata_size -> InvalidHeader
    let mut neg_meta = env.clone();
    neg_meta[14..18].copy_from_slice(&(-1_i32).to_le_bytes());
    assert_eq!(
        parse_header(&neg_meta, &OpenLimits::default())
            .unwrap_err()
            .code(),
        ErrorCode::InvalidHeader
    );
    assert_eq!(
        ErrorCode::InvalidHeader.code_str(),
        ErrorCode::InvalidHeader.as_str()
    );
}

#[test]
fn custom_max_metadata_bytes_above_default_is_respected() {
    let custom_limit = 2 * 1024 * 1024;
    let large_meta = vec![0x42u8; DEFAULT_MAX_METADATA_BYTES + 4096];

    // Default EncryptOptions rejects > 1 MiB metadata.
    assert_eq!(
        encrypt(
            b"pw",
            b"payload",
            &large_meta,
            &EncryptOptions::dotnet_compat()
        )
        .unwrap_err()
        .code(),
        ErrorCode::LimitExceeded
    );

    // Custom 2 MiB EncryptOptions accepts > 1 MiB metadata, and default OpenLimits rejects it.
    let opts = EncryptOptions::dotnet_compat().with_max_metadata_bytes(custom_limit);
    let env = encrypt(b"pw", b"payload", &large_meta, &opts).unwrap();
    assert_eq!(
        decrypt(b"pw", &env, &OpenLimits::dotnet_strict())
            .unwrap_err()
            .code(),
        ErrorCode::LimitExceeded
    );

    // Custom 2 MiB OpenLimits decrypts cleanly and returns SecretBytes.
    let limits = OpenLimits::dotnet_strict().with_max_metadata_bytes(custom_limit);
    let opened = decrypt(b"pw", &env, &limits).unwrap();
    assert_eq!(opened.plaintext.expose(), b"payload");
    assert_eq!(opened.metadata(), large_meta.as_slice());

    let (pt, meta) = opened.into_parts();
    assert_eq!(pt.as_slice(), b"payload");
    assert_eq!(meta.len(), large_meta.len());

    let secret = SecretBytes::new(b"cbc-secret".to_vec());
    assert_eq!(format!("{secret:?}"), "SecretBytes([REDACTED])");
    assert_eq!(&*secret, b"cbc-secret");
}
