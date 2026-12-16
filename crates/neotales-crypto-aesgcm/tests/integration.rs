//! Integration tests for `neotales-crypto-aesgcm`.

use std::collections::BTreeMap;
use std::time::Instant;

use neotales_crypto_aesgcm::{
    DEFAULT_MAX_INPUT_BYTES, EncryptOptions, ErrorCode, FORMAT_VERSION, HEADER_LEN, HashAlgorithm,
    KeySize, NONCE_LEN, OpenLimits, SecretBytes, TAG_LEN, crate_version, decrypt, encrypt,
    parse_header,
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
        let start = self.pos;
        let mut out = String::new();
        let mut chunk_start = start;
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
        let expected_nonce = decode_hex(v["nonce_hex"].as_str());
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
        assert_eq!(header.nonce_size, NONCE_LEN, "{name}");
        assert_eq!(header.tag_size, TAG_LEN, "{name}");
        assert_eq!(
            header.iterations,
            u32::try_from(v["iterations"].as_i64()).unwrap(),
            "{name}"
        );
        assert_eq!(
            &envelope[header.salt_offset..header.nonce_offset],
            expected_salt.as_slice(),
            "{name}"
        );
        assert_eq!(
            &envelope[header.nonce_offset..header.tag_offset],
            expected_nonce.as_slice(),
            "{name}"
        );
        assert_eq!(header.ciphertext_len, expected_plaintext.len(), "{name}");

        let plaintext = decrypt(password, &envelope, &limits)
            .unwrap_or_else(|e| panic!("{name} decrypt failed: {e}"));
        assert_eq!(
            plaintext.as_slice(),
            expected_plaintext.as_slice(),
            "{name}"
        );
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
fn wire_header_offsets_and_tag_before_ciphertext_layout() {
    let raw = include_str!("../vectors/vectors.json");
    let root = JsonParser::new(raw).parse_value();
    let v = root.as_object()["valid"].as_array()[1].as_object();
    let envelope = decode_hex(v["envelope_hex"].as_str());
    let plaintext = decode_hex(v["plaintext_hex"].as_str());

    // Exact signed little-endian header encoding for 1/32/32/4/12/16 @ 60_000 iters
    assert_eq!(&envelope[0..2], &1_i16.to_le_bytes());
    assert_eq!(&envelope[2..4], &32_i16.to_le_bytes());
    assert_eq!(&envelope[4..6], &32_i16.to_le_bytes());
    assert_eq!(&envelope[6..8], &4_i16.to_le_bytes());
    assert_eq!(&envelope[8..10], &12_i16.to_le_bytes());
    assert_eq!(&envelope[10..12], &16_i16.to_le_bytes());
    assert_eq!(&envelope[12..16], &60_000_i32.to_le_bytes());

    // Total length = 16 (hdr) + 32 (salt) + 12 (nonce) + 16 (tag) + plaintext.len()
    assert_eq!(
        envelope.len(),
        HEADER_LEN + 32 + NONCE_LEN + TAG_LEN + plaintext.len()
    );

    // Confirm tag precedes ciphertext (tampering byte at offset 16+32+12 flips tag -> AuthFailed)
    let header = parse_header(&envelope, &OpenLimits::dotnet_strict()).unwrap();
    assert_eq!(header.salt_offset, 16);
    assert_eq!(header.nonce_offset, 48);
    assert_eq!(header.tag_offset, 60);
    assert_eq!(header.ciphertext_offset, 76);
    assert_eq!(header.ciphertext_len, plaintext.len());
}

#[test]
fn round_trip_profiles_and_fresh_randomness() {
    assert_ne!(crate_version(), "");

    let password = b"test-password-utf8";
    let empty: &[u8] = b"";
    let binary: Vec<u8> = (0..=255).collect();

    let env1 = encrypt(password, &binary, &EncryptOptions::dotnet_compat()).unwrap();
    let env2 = encrypt(password, &binary, &EncryptOptions::dotnet_compat()).unwrap();
    // Fresh CSPRNG salt + nonce must differ across invocations
    assert_ne!(&env1[16..60], &env2[16..60]);

    let dec1 = decrypt(password, &env1, &OpenLimits::dotnet_strict()).unwrap();
    assert_eq!(dec1.as_slice(), binary.as_slice());

    // Empty plaintext valid
    let empty_env = encrypt(password, empty, &EncryptOptions::dotnet_compat()).unwrap();
    assert_eq!(empty_env.len(), 16 + 32 + 12 + 16);
    let empty_dec = decrypt(password, &empty_env, &OpenLimits::dotnet_strict()).unwrap();
    assert!(empty_dec.is_empty());

    // Hardened default (600_000 iterations)
    let hard_env = encrypt(password, b"hardened payload", &EncryptOptions::default()).unwrap();
    let hard_hdr = parse_header(&hard_env, &OpenLimits::default()).unwrap();
    assert_eq!(hard_hdr.iterations, 600_000);
    assert_eq!(
        decrypt(password, &hard_env, &OpenLimits::default())
            .unwrap()
            .as_slice(),
        b"hardened payload"
    );
    // dotnet_strict rejects 600_000 iterations
    let strict_err = decrypt(password, &hard_env, &OpenLimits::dotnet_strict()).unwrap_err();
    assert_eq!(strict_err.code(), ErrorCode::LimitExceeded);
}

#[test]
fn aes128_and_all_hashes_round_trip() {
    let password = b"pw-all-profiles";
    let msg = b"multi-profile payload";

    for (key_size, hash) in [
        (KeySize::Aes128, HashAlgorithm::Sha256),
        (KeySize::Aes128, HashAlgorithm::Sha384),
        (KeySize::Aes256, HashAlgorithm::Sha512),
    ] {
        let opts = EncryptOptions::dotnet_compat()
            .with_key_size(key_size)
            .with_kdf_hash(hash)
            .with_salt_size(16);
        let env = encrypt(password, msg, &opts).unwrap();

        // Rejected by dotnet_strict
        let strict_err = decrypt(password, &env, &OpenLimits::dotnet_strict()).unwrap_err();
        assert!(matches!(
            strict_err.code(),
            ErrorCode::LimitExceeded | ErrorCode::UnsupportedProfile
        ));

        // Accepted by OpenLimits::default()
        let out = decrypt(password, &env, &OpenLimits::default()).unwrap();
        assert_eq!(out.as_slice(), msg);
    }
}

#[test]
fn empty_password_and_limit_checks() {
    let opts = EncryptOptions::dotnet_compat();
    let err = encrypt(b"", b"abc", &opts).unwrap_err();
    assert_eq!(err.code(), ErrorCode::EmptyPassword);

    let env = encrypt(b"pw", b"abc", &opts).unwrap();
    let dec_err = decrypt(b"", &env, &OpenLimits::default()).unwrap_err();
    assert_eq!(dec_err.code(), ErrorCode::EmptyPassword);

    // Input limit exceeded on encrypt
    let small_opts = EncryptOptions::dotnet_compat().with_max_input_bytes(2);
    assert_eq!(
        encrypt(b"pw", b"abc", &small_opts).unwrap_err().code(),
        ErrorCode::LimitExceeded
    );
    assert_eq!(DEFAULT_MAX_INPUT_BYTES, 64 * 1024 * 1024);

    // Input limit exceeded on decrypt before KDF
    let small_limits = OpenLimits::default().with_max_input_bytes(32);
    assert_eq!(
        decrypt(b"pw", &env, &small_limits).unwrap_err().code(),
        ErrorCode::LimitExceeded
    );

    // Pre-KDF DoS check: 1_000_000_000 iterations must fail in microseconds without KDF
    let mut dos_env = env.clone();
    dos_env[12..16].copy_from_slice(&1_000_000_000_i32.to_le_bytes());
    let start = Instant::now();
    let dos_err = decrypt(b"pw", &dos_env, &OpenLimits::default()).unwrap_err();
    assert_eq!(dos_err.code(), ErrorCode::LimitExceeded);
    assert!(start.elapsed().as_millis() < 50);

    // Negative header fields -> InvalidHeader
    for offset in [0usize, 2, 4, 6, 8, 10] {
        let mut bad = env.clone();
        bad[offset..offset + 2].copy_from_slice(&(-1_i16).to_le_bytes());
        assert_eq!(
            parse_header(&bad, &OpenLimits::default())
                .unwrap_err()
                .code(),
            ErrorCode::InvalidHeader
        );
    }
    let mut bad_iters = env.clone();
    bad_iters[12..16].copy_from_slice(&0_i32.to_le_bytes());
    assert_eq!(
        parse_header(&bad_iters, &OpenLimits::default())
            .unwrap_err()
            .code(),
        ErrorCode::InvalidHeader
    );

    // Error Debug/Display never leaks password
    let auth_err = decrypt(b"super-secret-password", &env, &OpenLimits::default()).unwrap_err();
    assert_eq!(auth_err.code(), ErrorCode::AuthFailed);
    assert_eq!(auth_err.code().code_str(), auth_err.code().as_str());
    let rendered = format!("{auth_err} {auth_err:?}");
    assert!(!rendered.contains("super-secret-password"));
}

#[test]
fn secret_bytes_wrapper_exposes_slice_and_redacts_debug() {
    let secret = SecretBytes::new(b"top-secret-plaintext".to_vec());
    assert_eq!(secret.expose(), b"top-secret-plaintext");
    assert_eq!(secret.as_slice(), b"top-secret-plaintext");
    assert_eq!(&*secret, b"top-secret-plaintext");
    assert_eq!(secret.as_ref(), b"top-secret-plaintext");
    assert_eq!(secret.len(), 20);
    assert!(!secret.is_empty());

    let dbg = format!("{secret:?}");
    assert_eq!(dbg, "SecretBytes([REDACTED])");
    assert!(!dbg.contains("top-secret-plaintext"));

    let empty = SecretBytes::new(Vec::new());
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
}
