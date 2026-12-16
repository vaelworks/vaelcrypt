//! Canonical `.vcrypt` v1 vector corpus verification (`vectors/vcrypt_v1_vectors.json`).

use std::{collections::BTreeMap, fs, io::Cursor, path::PathBuf};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use neotales_crypto_file::{
    ContainerFormat, DecryptOptions, Fido2CredentialDescriptor, HmacSecretDevice, Identity,
    KeyBytes, OpenLimits, RecoveryKey, SecretBytes, UnlockCredential, inspect_stream, open_stream,
};

struct VecFido2;
impl HmacSecretDevice for VecFido2 {
    fn make_credential(
        &self,
        rp_id: &str,
        user_hint: &str,
    ) -> neotales_crypto_file::Result<Fido2CredentialDescriptor> {
        Ok(Fido2CredentialDescriptor {
            rp_id: rp_id.to_owned(),
            credential_id: user_hint.as_bytes().to_vec(),
        })
    }

    fn evaluate_hmac_secret(
        &self,
        rp_id: &str,
        credential_id: &[u8],
        salt: &[u8; 32],
    ) -> neotales_crypto_file::Result<KeyBytes> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&[0x5Cu8; 32]).expect("hmac");
        mac.update(rp_id.as_bytes());
        mac.update(credential_id);
        mac.update(salt);
        Ok(KeyBytes::new(mac.finalize().into_bytes().into()))
    }
}

#[derive(Debug)]
#[allow(dead_code)]
enum Json {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn as_obj(&self) -> &BTreeMap<String, Json> {
        match self {
            Self::Obj(m) => m,
            other => panic!("expected json object, got {other:?}"),
        }
    }
    fn as_arr(&self) -> &[Json] {
        match self {
            Self::Arr(v) => v,
            other => panic!("expected json array, got {other:?}"),
        }
    }
    fn as_str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            other => panic!("expected json string, got {other:?}"),
        }
    }
    fn as_u64(&self) -> u64 {
        match self {
            Self::Num(n) => *n,
            other => panic!("expected json number, got {other:?}"),
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl JsonParser<'_> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> u8 {
        self.skip_ws();
        self.bytes[self.pos]
    }

    fn parse_val(&mut self) -> Json {
        match self.peek() {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => Json::Str(self.parse_str()),
            b't' => {
                self.pos += 4;
                Json::Bool(true)
            }
            b'f' => {
                self.pos += 5;
                Json::Bool(false)
            }
            b'n' => {
                self.pos += 4;
                Json::Null
            }
            b'0'..=b'9' => self.parse_num(),
            other => panic!("unexpected json byte {other:?} at {}", self.pos),
        }
    }

    fn parse_num(&mut self) -> Json {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        Json::Num(s.parse::<u64>().unwrap())
    }

    fn parse_str(&mut self) -> String {
        assert_eq!(self.bytes[self.pos], b'"');
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return out,
                b'\\' => {
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        other => panic!("unsupported escape \\{other}"),
                    }
                }
                _ => out.push(char::from(b)),
            }
        }
        panic!("unterminated json string");
    }

    fn parse_arr(&mut self) -> Json {
        self.pos += 1;
        let mut items = Vec::new();
        if self.peek() == b']' {
            self.pos += 1;
            return Json::Arr(items);
        }
        loop {
            items.push(self.parse_val());
            match self.peek() {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Json::Arr(items);
                }
                other => panic!("unexpected byte in array: {other}"),
            }
        }
    }

    fn parse_obj(&mut self) -> Json {
        self.pos += 1;
        let mut map = BTreeMap::new();
        if self.peek() == b'}' {
            self.pos += 1;
            return Json::Obj(map);
        }
        loop {
            self.skip_ws();
            let k = self.parse_str();
            assert_eq!(self.peek(), b':');
            self.pos += 1;
            let v = self.parse_val();
            map.insert(k, v);
            match self.peek() {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Json::Obj(map);
                }
                other => panic!("unexpected byte in object: {other}"),
            }
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let d: [u8; 32] = Sha256::digest(bytes).into();
    let mut s = String::with_capacity(64);
    for b in d {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[test]
#[allow(clippy::too_many_lines)]
fn verify_canonical_vcrypt_v1_vectors() {
    let vec_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors");
    let raw =
        fs::read_to_string(vec_dir.join("vcrypt_v1_vectors.json")).expect("read vectors json");
    let root = JsonParser {
        bytes: raw.as_bytes(),
        pos: 0,
    }
    .parse_val();
    let obj = root.as_obj();
    assert_eq!(obj["format"].as_str(), "vcrypt-v1");
    assert_eq!(obj["version"].as_u64(), 1);

    let rk = RecoveryKey::parse(obj["recovery_key_vcr1"].as_str()).expect("parse VCR1");

    for entry in obj["positive"].as_arr() {
        let m = entry.as_obj();
        let name = m["name"].as_str();
        let ct = if let Some(b64) = m.get("ciphertext_b64") {
            STANDARD.decode(b64.as_str()).expect("b64 ct")
        } else {
            let file = m["ciphertext_file"].as_str();
            let bytes = fs::read(vec_dir.join(file)).expect("read ct file");
            assert_eq!(
                sha256_hex(&bytes),
                m["ciphertext_sha256_hex"].as_str(),
                "ct sha256 {name}"
            );
            bytes
        };

        let inspected = inspect_stream(Cursor::new(&ct), &OpenLimits::default()).expect("inspect");
        assert_eq!(inspected.format, ContainerFormat::VcryptV1);
        assert_eq!(
            inspected.cipher.unwrap().as_str(),
            m["cipher"].as_str(),
            "cipher mismatch for {name}"
        );
        assert_eq!(
            u64::from(inspected.chunk_size_bytes.unwrap()),
            m["chunk_size"].as_u64(),
            "chunk_size mismatch for {name}"
        );

        let verify_plaintext = |pt: &[u8]| {
            if let Some(pt_b64) = m.get("plaintext_b64") {
                let expected = STANDARD.decode(pt_b64.as_str()).unwrap();
                assert_eq!(pt, expected, "plaintext mismatch for {name}");
            } else {
                assert_eq!(
                    u64::try_from(pt.len()).unwrap(),
                    m["plaintext_len"].as_u64(),
                    "len mismatch for {name}"
                );
                assert_eq!(
                    sha256_hex(pt),
                    m["plaintext_sha256_hex"].as_str(),
                    "pt sha256 mismatch for {name}"
                );
            }
        };

        match m["credential_type"].as_str() {
            "recovery_v1" => {
                let mut pt = Vec::new();
                open_stream(
                    Cursor::new(&ct),
                    &mut pt,
                    &[UnlockCredential::RecoveryKey(&rk)],
                    DecryptOptions::default(),
                )
                .unwrap_or_else(|e| panic!("open failed for {name}: {e}"));
                verify_plaintext(&pt);
            }
            "passphrase" => {
                let pass = SecretBytes::from_slice(m["passphrase"].as_str().as_bytes());
                let mut pt = Vec::new();
                open_stream(
                    Cursor::new(&ct),
                    &mut pt,
                    &[UnlockCredential::Passphrase(&pass)],
                    DecryptOptions::default(),
                )
                .unwrap_or_else(|e| panic!("open failed for {name}: {e}"));
                verify_plaintext(&pt);
            }
            "heterogeneous" => {
                let pq_id = Identity::parse_age(m["age_pq_secret"].as_str()).unwrap();
                let pass = SecretBytes::from_slice(m["argon2id_passphrase"].as_str().as_bytes());
                let creds_list: Vec<Vec<UnlockCredential<'_>>> = vec![
                    vec![UnlockCredential::Identity(&pq_id)],
                    vec![UnlockCredential::Passphrase(&pass)],
                    vec![UnlockCredential::Fido2HmacSecret {
                        device: &VecFido2,
                        pin: None,
                    }],
                    vec![UnlockCredential::RecoveryKey(&rk)],
                ];
                for creds in creds_list {
                    let mut pt = Vec::new();
                    open_stream(Cursor::new(&ct), &mut pt, &creds, DecryptOptions::default())
                        .unwrap_or_else(|e| panic!("hetero open failed for {name}: {e}"));
                    verify_plaintext(&pt);
                }
            }
            other => panic!("unknown credential_type {other}"),
        }
    }

    for neg in obj["negative"].as_arr() {
        let m = neg.as_obj();
        let name = m["name"].as_str();
        let expected_code = m["expected_error"].as_str();
        let ct = STANDARD.decode(m["ciphertext_b64"].as_str()).unwrap();

        let err = open_stream(
            Cursor::new(&ct),
            &mut Vec::new(),
            &[UnlockCredential::RecoveryKey(&rk)],
            DecryptOptions::default(),
        )
        .expect_err(&format!("negative vector {name} must fail"));
        assert_eq!(
            err.code().as_str(),
            expected_code,
            "error code mismatch for negative vector {name}: got {err}"
        );
    }
}
