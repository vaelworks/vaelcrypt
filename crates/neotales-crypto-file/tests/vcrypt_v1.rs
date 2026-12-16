//! Comprehensive integration tests for `neotales-crypto-file`.

use std::{
    collections::BTreeMap,
    io::Cursor,
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::SigningKey;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use neotales_crypto_file::{
    Argon2Params, CancelFlag, CipherId, CipherPreference, ContainerFormat, DecryptOptions,
    EncryptOptions, Error, ErrorCode, ExportToAgeOptions, Fido2CredentialDescriptor, Fingerprint,
    HmacSecretDevice, Identity, KdfBudget, KeyBytes, KeyGenKind, OpenLimits, PassphraseCallback,
    PassphraseKdf, Pbkdf2Params, PqcAssessment, PqcEnforcement, PqcPolicy, ProgressEvent,
    PublicMetadata, Recipient, RecipientKind, RecoveryKey, ScryptParams, SealTarget, SecretBytes,
    SlotCredential, SlotKind, SlotTarget, SlotUnwrapContext, SlotWrapContext, UnlockCredential,
    export_to_age_stream, extract_unverified_ssh_public_key, generate_key, inspect_stream,
    open_stream, seal_stream,
};

struct MockFido2Device {
    master: [u8; 32],
    creds: Mutex<BTreeMap<Vec<u8>, String>>,
}

impl MockFido2Device {
    fn new(master: [u8; 32]) -> Self {
        Self {
            master,
            creds: Mutex::new(BTreeMap::new()),
        }
    }

    fn register(&self, rp_id: &str, cred_id: &[u8]) {
        self.creds
            .lock()
            .expect("lock")
            .insert(cred_id.to_vec(), rp_id.to_owned());
    }
}

impl HmacSecretDevice for MockFido2Device {
    fn make_credential(
        &self,
        rp_id: &str,
        user_hint: &str,
    ) -> neotales_crypto_file::Result<Fido2CredentialDescriptor> {
        let mut h = Sha256::new();
        h.update(rp_id.as_bytes());
        h.update(user_hint.as_bytes());
        let cred_id = h.finalize().to_vec();
        self.register(rp_id, &cred_id);
        Ok(Fido2CredentialDescriptor {
            rp_id: rp_id.to_owned(),
            credential_id: cred_id,
        })
    }

    fn evaluate_hmac_secret(
        &self,
        rp_id: &str,
        credential_id: &[u8],
        salt: &[u8; 32],
    ) -> neotales_crypto_file::Result<KeyBytes> {
        let guard = self.creds.lock().expect("lock");
        let Some(stored_rp) = guard.get(credential_id) else {
            return Err(Error::new(
                ErrorCode::NoMatchingCredential,
                "unknown credential_id",
            ));
        };
        if stored_rp != rp_id {
            return Err(Error::new(
                ErrorCode::NoMatchingCredential,
                "rp_id mismatch",
            ));
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.master).expect("hmac key");
        mac.update(rp_id.as_bytes());
        mac.update(credential_id);
        mac.update(salt);
        let out: [u8; 32] = mac.finalize().into_bytes().into();
        Ok(KeyBytes::new(out))
    }
}

const ENCRYPTED_SSH_ED25519_16_ROUNDS: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABD7udyyi1
bNnh7c1xKI63yDAAAAEAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIMbJbh4dkewV8RWg
0jrF4IgvPWB704u0P7wzsqW3CUEZAAAAkEabC6oPCD572LITu2AoJ86FQhVPXws/yP7p6X
YjGdOjt2OaCyBZ2S+oQJg3soKL1ZoTJi/lT8DgO8wRd8JAAPb5h/PsA+MdkZtgtpWYXZqy
azfkgLSPsRmzBqXlNZyyuwZZCNJI7ykLxgrgWYVrQ0Nd89piZ5npCw7BaBd5LwRWi2EoD/
IkIsGSBwty6h0cBQ==
-----END OPENSSH PRIVATE KEY-----
";

const UNENCRYPTED_SSH_RSA_PEM: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn
NhAAAAAwEAAQAAAQEAn/j0pJ8e6tRvkgHnowB0s1XdgiasHFgFbzziI5+EswwU03n+TvNd
20H368G75lUdAWHfZi+ugPXRhoQcLuC0udpoKgpNqKRGmSwQsi2mZDmQQhfoyvWGnXUh1P
GZsyDEosTee3LgkztnpkcGfEMcJ7JT05ztoU7jnsbSiwSu01bSFgp2DQDpHClBjeWrNN9L
d+q39j+aMT8Z2MWeUVVutioqrZiOs7JaGSUAXdErT+LcU00bb2LBZP2nrJaSbK+XZ18Znq
wbO6qhDmSg0tqeljQHl6Wo6AqjmkHXLUYRnTSVQfoUHu+EYzFh2LUpfXqi8/oh6Ko7XarO
9H8npJ1KcwAAA8Do9B1B6PQdQQAAAAdzc2gtcnNhAAABAQCf+PSknx7q1G+SAeejAHSzVd
2CJqwcWAVvPOIjn4SzDBTTef5O813bQffrwbvmVR0BYd9mL66A9dGGhBwu4LS52mgqCk2o
pEaZLBCyLaZkOZBCF+jK9YaddSHU8ZmzIMSixN57cuCTO2emRwZ8QxwnslPTnO2hTuOext
KLBK7TVtIWCnYNAOkcKUGN5as030t36rf2P5oxPxnYxZ5RVW62KiqtmI6zsloZJQBd0StP
4txTTRtvYsFk/aeslpJsr5dnXxmerBs7qqEOZKDS2p6WNAeXpajoCqOaQdctRhGdNJVB+h
Qe74RjMWHYtSl9eqLz+iHoqjtdqs70fyeknUpzAAAAAwEAAQAAAP82+pTkU4jAaEsnm7nc
qPShaMITZghYF146iCyUT/dLRg7gDHXf0kDeydqkwQAMyXrwKPoqgfFp/uU7Wksz8GPF9E
fT6DNFFKHcbXmE6Orv0stoX2sPYPCtay3GILzwfp43Tiy9ihAGlzDOSU8FVBQWS4OO5pEH
iHdJh1/6mC/j0XUBz/6bHz7hnrKZusleLuAplcqcyMDrABJUTNKl+ISAALB5/Vi+PBxyUU
c3SVlc7EhNq1Ai+jDu/rm45qWsry7AhWMUG7EvYEVsgURikgTZ0hfHW6Rl8NnIqBFgUHvp
wfE+ZVx3c7iwRUl2eTzsLgW+hfUF5Q3VBZ1pXMp6aEEAAACAIpZYQRFqMmhB04gk8aoWps
d5ExOxPUAzoT2EggASVdCNENZ4YfmTTuY9eFbPgmSM+hucJT0dWKEQyQ8uwTjbDt1q9gJk
Trp2Vp43x3mmhTCG8c0aCPsHNdzJSEuCUOuSf9DxFsvwc1Dm+vhdc/QZTqjIxicq0sOWH7
srtMzCiScAAACBANOTAlkuvW/z7/6uFUB8liA2xAo8DnDOjMRsGxPUv+QQa1+5mFq8Hp2x
IOmyXrQoQITfnYRlsRRTpbVGnzYxaUosGkwOriQLHRI+k7ttu6E5wqRDXAYsmcuwCb/wti
rAVbnzXMeTBfXYHpVDsaL2gLKNuM1EHWL3nuQZZptaYNkRAAAAgQDBkCNOm5v0Q5yN/EZV
dg8ToSueuwwXu0JnuEx1J+S7rZfPExGebcns+d8W0A9PQyEsDyB84nEQW11+QJhQ11svpk
u8W9Jhb/zY2BVGMILrNXB2tju8IsVPIHt4TIDF9344if/Vcp970OC5EOC/Fk7VZW0pVMaP
t81cqlr0/uTLQwAAAAh0ZXN0LXJzYQECAwQ=
-----END OPENSSH PRIVATE KEY-----
";

/// Helper to build a syntactically valid encrypted `openssh-key-v1` header with > 64 rounds
/// to test the fail-closed bcrypt `DoS` guard.
fn build_oversized_bcrypt_openssh_pem(rounds: u32) -> String {
    let seed = [0x42u8; 32];
    let signing = SigningKey::from_bytes(&seed);
    let pub_bytes = signing.verifying_key().to_bytes();

    let write_str = |out: &mut Vec<u8>, data: &[u8]| {
        out.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
        out.extend_from_slice(data);
    };

    let mut pub_blob = Vec::new();
    write_str(&mut pub_blob, b"ssh-ed25519");
    write_str(&mut pub_blob, &pub_bytes);

    let salt = b"0123456789abcdef";
    let mut kdf_options = Vec::new();
    write_str(&mut kdf_options, salt);
    kdf_options.extend_from_slice(&rounds.to_be_bytes());

    let mut blob = Vec::new();
    blob.extend_from_slice(b"openssh-key-v1\0");
    write_str(&mut blob, b"aes256-ctr");
    write_str(&mut blob, b"bcrypt");
    write_str(&mut blob, &kdf_options);
    blob.extend_from_slice(&1u32.to_be_bytes());
    write_str(&mut blob, &pub_blob);
    write_str(&mut blob, &[0u8; 128]);

    neotales_x509::pem::encode("OPENSSH PRIVATE KEY", &blob).expect("pem encode")
}

#[test]
fn secrets_redact_debug_and_recovery_key_bech32m_roundtrips() {
    let key = KeyBytes::generate().expect("key");
    assert_eq!(format!("{key:?}"), "KeyBytes([REDACTED])");

    let sec = SecretBytes::from_string("super-secret-value".to_owned());
    assert_eq!(format!("{sec:?}"), "SecretBytes([REDACTED])");
    assert_eq!(sec.as_str().expect("utf8"), "super-secret-value");

    let rk = RecoveryKey::generate().expect("rk");
    let dbg = format!("{rk:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("VCR1"));

    let encoded = rk.to_bech32m().expect("encode");
    let encoded_str = encoded.as_str().expect("utf8");
    assert!(encoded_str.starts_with("VCR1"));

    let parsed = RecoveryKey::parse(encoded_str).expect("parse");
    assert_eq!(rk.key_id(), parsed.key_id());
    assert_eq!(rk.expose_bytes(), parsed.expose_bytes());

    // Lowercase valid Bech32m also parses, mixed-case or wrong checksum fails.
    assert!(RecoveryKey::parse(&encoded_str.to_ascii_lowercase()).is_ok());
    let mut bad = encoded_str.as_bytes().to_vec();
    let last = bad.len() - 1;
    bad[last] = if bad[last] == b'Q' { b'P' } else { b'Q' };
    assert_eq!(
        RecoveryKey::parse(std::str::from_utf8(&bad).unwrap())
            .unwrap_err()
            .code(),
        ErrorCode::InvalidInput
    );
    // Reject wrong HRP.
    assert!(
        RecoveryKey::parse("age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq89x25m")
            .is_err()
    );
}

#[test]
fn keygen_default_pq_and_ssh_ed25519_roundtrip() {
    let pq = generate_key(KeyGenKind::AgePq).expect("pq keygen");
    assert_eq!(pq.public.kind(), RecipientKind::AgeMlKem768X25519);
    assert!(pq.public.is_post_quantum());
    assert!(pq.public.as_str().starts_with("age1pq1"));
    assert!(
        pq.private_pem_or_bech32
            .as_str()
            .expect("utf8")
            .starts_with("AGE-SECRET-KEY-PQ-1")
    );

    let classic = generate_key(KeyGenKind::AgeClassic).expect("classic keygen");
    assert_eq!(classic.public.kind(), RecipientKind::AgeX25519);
    assert!(!classic.public.is_post_quantum());

    let ssh = generate_key(KeyGenKind::SshEd25519).expect("ssh keygen");
    assert_eq!(ssh.public.kind(), RecipientKind::SshEd25519);
    assert!(!ssh.public.is_post_quantum());
    let ids = Identity::read(ssh.private_pem_or_bech32.expose(), None).expect("Identity::read");
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].kind(), RecipientKind::SshEd25519);
    assert_eq!(
        ids[0].public_recipient().unwrap().as_str(),
        ssh.public.as_str()
    );

    // Verify SSH fingerprint matches OpenSSH SHA256:<unpadded-b64> of wire blob.
    let (_, b64) = ssh.public.as_str().split_once(' ').unwrap();
    let wire = STANDARD.decode(b64).unwrap();
    assert_eq!(ssh.public.fingerprint(), Fingerprint::from_bytes(&wire));

    // Verify ssh-ed25519 options/certificates are rejected and comments stripped.
    let with_comment = format!("{} alice@workstation", ssh.public.as_str());
    let parsed_comment = Recipient::parse(&with_comment).expect("strip comment");
    assert_eq!(parsed_comment.as_str(), ssh.public.as_str());
    let with_option = format!("command=\"/bin/false\" {}", ssh.public.as_str());
    assert_eq!(
        Recipient::parse(&with_option).unwrap_err().code(),
        ErrorCode::InvalidInput
    );
}

#[test]
fn openssh_bcrypt_dos_guard_enforces_64_round_limit() {
    let over = build_oversized_bcrypt_openssh_pem(65);
    let cb: PassphraseCallback = Arc::new(|_| Ok(Some(SecretBytes::from_slice(b"pass"))));
    let err = Identity::read(over.as_bytes(), Some(&cb)).unwrap_err();
    assert_eq!(err.code(), ErrorCode::SshWorkFactorExceeded);

    let way_over = build_oversized_bcrypt_openssh_pem(2048);
    let err2 = Identity::read(way_over.as_bytes(), Some(&cb)).unwrap_err();
    assert_eq!(err2.code(), ErrorCode::SshWorkFactorExceeded);

    // 16 rounds (<= 64) is accepted and unlocks a .vcrypt file!
    assert_eq!(
        Identity::read(ENCRYPTED_SSH_ED25519_16_ROUNDS.as_bytes(), None)
            .unwrap_err()
            .code(),
        ErrorCode::PassphraseMissing
    );
    let cb_ok: PassphraseCallback = Arc::new(|_| Ok(Some(SecretBytes::from_slice(b"ssh-secret"))));
    let ids = Identity::read(ENCRYPTED_SSH_ED25519_16_ROUNDS.as_bytes(), Some(&cb_ok))
        .expect("encrypted ssh read");
    let rec = ids[0].public_recipient().expect("pub");

    let mut ct = Vec::new();
    seal_stream(
        Cursor::new(b"ssh-encrypted-payload"),
        &mut ct,
        &[SealTarget::Recipient(&rec)],
        EncryptOptions::default(),
    )
    .expect("seal");

    let mut pt = Vec::new();
    open_stream(
        Cursor::new(&ct),
        &mut pt,
        &[UnlockCredential::Identity(&ids[0])],
        DecryptOptions::default(),
    )
    .expect("open");
    assert_eq!(pt, b"ssh-encrypted-payload");
}

#[test]
fn pqc_policy_matrix_warn_strict_encrypt_and_strict_all() {
    let pq = generate_key(KeyGenKind::AgePq).unwrap();
    let classic = generate_key(KeyGenKind::AgeClassic).unwrap();
    let pq_id = Identity::parse_age(pq.private_pem_or_bech32.as_str().unwrap()).unwrap();
    let cl_id = Identity::parse_age(classic.private_pem_or_bech32.as_str().unwrap()).unwrap();

    // 1. WarnClassical allows classical & mixed, emits ClassicalWarning when emit_warnings=true.
    let mut ct_mixed = Vec::new();
    let report = seal_stream(
        Cursor::new(b"mixed"),
        &mut ct_mixed,
        &[
            SealTarget::Recipient(&pq.public),
            SealTarget::Recipient(&classic.public),
        ],
        EncryptOptions::default(),
    )
    .expect("warn classical");
    assert!(report.classical_warning.is_some());

    // 2. StrictEncryptOnly rejects mixed PQ + classical on encrypt!
    let mut sink = Vec::new();
    let err = seal_stream(
        Cursor::new(b"mixed"),
        &mut sink,
        &[
            SealTarget::Recipient(&pq.public),
            SealTarget::Recipient(&classic.public),
        ],
        EncryptOptions {
            pqc: PqcPolicy::new(PqcEnforcement::StrictEncryptOnly),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::PqcPolicyRejected);

    // 3. Classical-only file: decrypts under StrictEncryptOnly (with note), rejected under StrictAll.
    let mut ct_classic = Vec::new();
    seal_stream(
        Cursor::new(b"classic-only"),
        &mut ct_classic,
        &[SealTarget::Recipient(&classic.public)],
        EncryptOptions {
            pqc: PqcPolicy::default().without_warnings(),
            ..Default::default()
        },
    )
    .unwrap();

    let mut pt = Vec::new();
    let open_rep = open_stream(
        Cursor::new(&ct_classic),
        &mut pt,
        &[UnlockCredential::Identity(&cl_id)],
        DecryptOptions {
            pqc: PqcPolicy::new(PqcEnforcement::StrictEncryptOnly),
            ..Default::default()
        },
    )
    .expect("StrictEncryptOnly permits decrypt");
    assert_eq!(open_rep.pqc.assessment, PqcAssessment::ClassicalOnly);
    assert!(open_rep.pqc.message.is_some());
    assert_eq!(pt, b"classic-only");

    let err_strict = open_stream(
        Cursor::new(&ct_classic),
        &mut Vec::new(),
        &[UnlockCredential::Identity(&cl_id)],
        DecryptOptions {
            pqc: PqcPolicy::new(PqcEnforcement::StrictAll),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err_strict.code(), ErrorCode::PqcPolicyRejected);

    // PQ-only succeeds silently under StrictAll.
    let mut ct_pq = Vec::new();
    let pq_rep = seal_stream(
        Cursor::new(b"pq-only"),
        &mut ct_pq,
        &[SealTarget::Recipient(&pq.public)],
        EncryptOptions {
            pqc: PqcPolicy::new(PqcEnforcement::StrictAll),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(pq_rep.classical_warning.is_none());
    let mut out_pq = Vec::new();
    let open_pq = open_stream(
        Cursor::new(&ct_pq),
        &mut out_pq,
        &[UnlockCredential::Identity(&pq_id)],
        DecryptOptions {
            pqc: PqcPolicy::new(PqcEnforcement::StrictAll),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(open_pq.pqc.assessment, PqcAssessment::PostQuantum);
    assert!(open_pq.pqc.message.is_none());
}

#[test]
#[allow(clippy::too_many_lines)]
fn heterogeneous_slots_and_custom_slot_and_public_metadata_roundtrip() {
    struct CustomXorSlot([u8; 32]);
    impl SlotTarget for CustomXorSlot {
        fn slot_kind(&self) -> SlotKind {
            SlotKind::Unknown(0x7777)
        }
        fn is_post_quantum(&self) -> bool {
            true
        }
        fn wrap_dek(
            &self,
            ctx: &SlotWrapContext<'_>,
            dek: &KeyBytes,
        ) -> neotales_crypto_file::Result<Vec<u8>> {
            let kek = KeyBytes::new(self.0);
            Ok(ctx.wrap_with_kek(&kek, self.slot_kind(), dek)?.to_vec())
        }
    }
    impl SlotCredential for CustomXorSlot {
        fn matches_slot(&self, kind: SlotKind) -> bool {
            kind == SlotKind::Unknown(0x7777)
        }
        fn unwrap_dek(
            &self,
            ctx: &SlotUnwrapContext<'_>,
            slot_body: &[u8],
        ) -> neotales_crypto_file::Result<Option<KeyBytes>> {
            let kek = KeyBytes::new(self.0);
            ctx.unwrap_with_kek(&kek, slot_body)
        }
    }

    let pq = generate_key(KeyGenKind::AgePq).unwrap();
    let pq_id = Identity::parse_age(pq.private_pem_or_bech32.as_str().unwrap()).unwrap();
    let cl = generate_key(KeyGenKind::AgeClassic).unwrap();
    let cl_id = Identity::parse_age(cl.private_pem_or_bech32.as_str().unwrap()).unwrap();
    let ssh = generate_key(KeyGenKind::SshEd25519).unwrap();
    let ssh_id = Identity::read(ssh.private_pem_or_bech32.expose(), None)
        .unwrap()
        .pop()
        .unwrap();
    let rsa_id = Identity::read(UNENCRYPTED_SSH_RSA_PEM.as_bytes(), None)
        .unwrap()
        .pop()
        .unwrap();
    let rsa_pub = rsa_id.public_recipient().unwrap();
    assert_eq!(rsa_pub.kind(), RecipientKind::SshRsa);
    let rk = RecoveryKey::generate().unwrap();
    let pass_argon = SecretBytes::from_slice(b"correct-horse-argon2");
    let pass_scrypt = SecretBytes::from_slice(b"correct-horse-scrypt");
    let pass_pbkdf2 = SecretBytes::from_slice(b"correct-horse-pbkdf2");
    let pin = SecretBytes::from_slice(b"847291");

    let fido = MockFido2Device::new([0x7Au8; 32]);
    let fido_desc = fido.make_credential("vaelcrypt.test", "alice").unwrap();
    let custom = CustomXorSlot([0x99u8; 32]);

    let targets = [
        SealTarget::Recipient(&pq.public),
        SealTarget::Recipient(&cl.public),
        SealTarget::Recipient(&ssh.public),
        SealTarget::Recipient(&rsa_pub),
        SealTarget::Passphrase {
            passphrase: &pass_argon,
            kdf: PassphraseKdf::Argon2id(Argon2Params {
                m_kib: 16_384,
                t_cost: 2,
                p_cost: 1,
            }),
        },
        SealTarget::Passphrase {
            passphrase: &pass_scrypt,
            kdf: PassphraseKdf::Scrypt(ScryptParams {
                log_n: 12,
                r: 8,
                p: 1,
            }),
        },
        SealTarget::Passphrase {
            passphrase: &pass_pbkdf2,
            kdf: PassphraseKdf::Pbkdf2Sha256(Pbkdf2Params::default()),
        },
        SealTarget::Fido2HmacSecret {
            device: &fido,
            rp_id: &fido_desc.rp_id,
            credential_id: &fido_desc.credential_id,
            pin: Some((
                &pin,
                Argon2Params {
                    m_kib: 16_384,
                    t_cost: 2,
                    p_cost: 1,
                },
            )),
        },
        SealTarget::RecoveryKey(&rk),
        SealTarget::Custom(&custom),
    ];

    let meta = PublicMetadata::new()
        .with_created_unix_secs(1_765_891_200)
        .with_mime_type("application/vnd.vaelcrypt+bin");

    let plaintext = b"multi-slot payload with verified public metadata";
    let mut ct = Vec::new();
    seal_stream(
        Cursor::new(plaintext),
        &mut ct,
        &targets,
        EncryptOptions {
            cipher: CipherPreference::Aes256Gcm,
            public_metadata: Some(meta),
            ..Default::default()
        },
    )
    .expect("seal multi-slot");

    let inspected = inspect_stream(Cursor::new(&ct), &OpenLimits::default()).expect("inspect");
    assert_eq!(inspected.format, ContainerFormat::VcryptV1);
    assert_eq!(inspected.cipher, Some(CipherId::Aes256Gcm));
    assert_eq!(inspected.slots.len(), 10);
    assert_eq!(inspected.pqc_assessment, PqcAssessment::MixedClassical);
    assert_eq!(
        inspected
            .public_metadata
            .as_ref()
            .and_then(|m| m.mime_type.as_deref()),
        Some("application/vnd.vaelcrypt+bin")
    );

    let credentials: Vec<Vec<UnlockCredential<'_>>> = vec![
        vec![UnlockCredential::Identity(&pq_id)],
        vec![UnlockCredential::Identity(&cl_id)],
        vec![UnlockCredential::Identity(&ssh_id)],
        vec![UnlockCredential::Identity(&rsa_id)],
        vec![UnlockCredential::Passphrase(&pass_argon)],
        vec![UnlockCredential::Passphrase(&pass_scrypt)],
        vec![UnlockCredential::Passphrase(&pass_pbkdf2)],
        vec![UnlockCredential::Fido2HmacSecret {
            device: &fido,
            pin: Some(&pin),
        }],
        vec![UnlockCredential::RecoveryKey(&rk)],
        vec![UnlockCredential::Custom(&custom)],
    ];

    for creds in credentials {
        let mut out = Vec::new();
        let rep = open_stream(
            Cursor::new(&ct),
            &mut out,
            &creds,
            DecryptOptions::default(),
        )
        .expect("unlock with credential");
        assert_eq!(out, plaintext);
        assert_eq!(
            rep.public_metadata
                .as_ref()
                .and_then(|m| m.created_unix_secs),
            Some(1_765_891_200)
        );
    }

    // Wrong recovery key or wrong FIDO2 credential fails cleanly.
    let wrong_rk = RecoveryKey::generate().unwrap();
    assert_eq!(
        open_stream(
            Cursor::new(&ct),
            &mut Vec::new(),
            &[UnlockCredential::RecoveryKey(&wrong_rk)],
            DecryptOptions::default()
        )
        .unwrap_err()
        .code(),
        ErrorCode::NoMatchingCredential
    );
}

#[test]
fn streaming_parallel_boundary_and_exact_chunk_multiples() {
    let rk = RecoveryKey::generate().unwrap();
    // Sizes: 0, 1, exact 64 KiB, 64 KiB + 1, exact 1 MiB, 1 MiB + 137 B (5 chunks @ 256 KiB).
    let sizes = [0usize, 1, 65_536, 65_537, 1_048_576, 1_048_576 + 137];

    for cipher in [
        CipherPreference::ChaCha20Poly1305,
        CipherPreference::Aes256Gcm,
    ] {
        for &size in &sizes {
            let plaintext: Vec<u8> = (0..size)
                .map(|i| u8::try_from((i * 29 + 3) & 0xff).unwrap_or(0))
                .collect();
            let chunk_size = if size <= 65_537 { 65_536 } else { 262_144 };
            let mut ct = Vec::new();
            let mut seal_events = Vec::new();

            seal_stream(
                Cursor::new(&plaintext),
                &mut ct,
                &[SealTarget::RecoveryKey(&rk)],
                EncryptOptions {
                    cipher,
                    chunk_size_bytes: chunk_size,
                    known_total_bytes: Some(u64::try_from(size).unwrap()),
                    progress: Some(&mut |ev| seal_events.push(ev)),
                    ..Default::default()
                },
            )
            .expect("seal");

            assert_eq!(seal_events.first(), Some(&ProgressEvent::Preparing));
            assert_eq!(seal_events.last(), Some(&ProgressEvent::Finalizing));

            // Test both with known_ciphertext_bytes=Some(...) and None (streaming unknown length).
            for known in [Some(u64::try_from(ct.len()).unwrap()), None] {
                let mut out = Vec::new();
                open_stream(
                    Cursor::new(&ct),
                    &mut out,
                    &[UnlockCredential::RecoveryKey(&rk)],
                    DecryptOptions {
                        known_ciphertext_bytes: known,
                        ..Default::default()
                    },
                )
                .expect("open");
                assert_eq!(out, plaintext, "mismatch for cipher={cipher:?} size={size}");
            }
        }
    }
}

#[test]
fn cancellation_kdf_budget_and_open_limits_enforced() {
    let rk = RecoveryKey::generate().unwrap();
    let payload = vec![0xABu8; 300_000];
    let mut ct = Vec::new();
    seal_stream(
        Cursor::new(&payload),
        &mut ct,
        &[SealTarget::RecoveryKey(&rk)],
        EncryptOptions::default(),
    )
    .unwrap();

    // CancelFlag stops seal/open immediately.
    let cancel = CancelFlag::new();
    cancel.cancel();
    let err = open_stream(
        Cursor::new(&ct),
        &mut Vec::new(),
        &[UnlockCredential::RecoveryKey(&rk)],
        DecryptOptions {
            cancel: Some(&cancel),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Cancelled);

    // OpenLimits::max_payload_bytes rejects oversized payload before writing.
    let tight = OpenLimits {
        max_payload_bytes: 1024,
        ..Default::default()
    };
    let err_lim = open_stream(
        Cursor::new(&ct),
        &mut Vec::new(),
        &[UnlockCredential::RecoveryKey(&rk)],
        DecryptOptions {
            limits: tight,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err_lim.code(), ErrorCode::LimitExceeded);

    // KdfBudget bounds concurrency and times out cleanly.
    let budget = KdfBudget::new(NonZeroUsize::new(1).unwrap(), Duration::from_millis(30));
    let _permit = budget.acquire(None).expect("first permit");
    let err_budget = budget.acquire(None).unwrap_err();
    assert_eq!(err_budget.code(), ErrorCode::LimitExceeded);
}

#[test]
fn age_compat_and_streaming_export_to_age_roundtrip() {
    let pq = generate_key(KeyGenKind::AgePq).unwrap();
    let pq_id = Identity::parse_age(pq.private_pem_or_bech32.as_str().unwrap()).unwrap();
    let rk = RecoveryKey::generate().unwrap();

    // 1. Seal to .vcrypt v1 (2 MiB payload to exercise multi-chunk streaming export).
    let plaintext: Vec<u8> = (0..1_200_000usize)
        .map(|i| u8::try_from(i & 0xff).unwrap_or(0))
        .collect();
    let mut vcrypt_bytes = Vec::new();
    seal_stream(
        Cursor::new(&plaintext),
        &mut vcrypt_bytes,
        &[SealTarget::RecoveryKey(&rk)],
        EncryptOptions::default(),
    )
    .unwrap();

    // 2. Stream directly from .vcrypt v1 -> armored .age without disk staging.
    let mut exported_age = Vec::new();
    export_to_age_stream(
        Cursor::new(&vcrypt_bytes),
        &mut exported_age,
        &[UnlockCredential::RecoveryKey(&rk)],
        &[SealTarget::Recipient(&pq.public)],
        ExportToAgeOptions {
            armor: true,
            ..Default::default()
        },
    )
    .expect("export_to_age_stream");

    let inspected = inspect_stream(Cursor::new(&exported_age), &OpenLimits::default()).unwrap();
    assert_eq!(inspected.format, ContainerFormat::Age);
    assert!(inspected.armored);
    assert_eq!(inspected.pqc_assessment, PqcAssessment::PostQuantum);

    let mut decrypted = Vec::new();
    open_stream(
        Cursor::new(&exported_age),
        &mut decrypted,
        &[UnlockCredential::Identity(&pq_id)],
        DecryptOptions::default(),
    )
    .unwrap();
    assert_eq!(decrypted, plaintext);

    // 3. Direct .age passphrase seal/open roundtrip.
    let pass = SecretBytes::from_slice(b"age-scrypt-passphrase");
    let mut age_pass_ct = Vec::new();
    seal_stream(
        Cursor::new(b"age passphrase data"),
        &mut age_pass_ct,
        &[SealTarget::Passphrase {
            passphrase: &pass,
            kdf: PassphraseKdf::Scrypt(ScryptParams {
                log_n: 12,
                r: 8,
                p: 1,
            }),
        }],
        EncryptOptions {
            format: ContainerFormat::Age,
            armor: true,
            ..Default::default()
        },
    )
    .unwrap();

    let mut age_pass_decrypted = Vec::new();
    open_stream(
        Cursor::new(&age_pass_ct),
        &mut age_pass_decrypted,
        &[UnlockCredential::Passphrase(&pass)],
        DecryptOptions::default(),
    )
    .unwrap();
    assert_eq!(age_pass_decrypted, b"age passphrase data");
}

#[test]
#[allow(clippy::too_many_lines)]
fn remediation_pqc_mixed_unknown_age_kdf_recovery_salt_and_pending_err() {
    struct UnknownTestSlot([u8; 32]);
    impl SlotTarget for UnknownTestSlot {
        fn slot_kind(&self) -> SlotKind {
            SlotKind::Unknown(0x7788)
        }
        fn is_post_quantum(&self) -> bool {
            true
        }
        fn wrap_dek(
            &self,
            ctx: &SlotWrapContext<'_>,
            dek: &KeyBytes,
        ) -> neotales_crypto_file::Result<Vec<u8>> {
            Ok(ctx
                .wrap_with_kek(&KeyBytes::new(self.0), self.slot_kind(), dek)?
                .to_vec())
        }
    }
    impl SlotCredential for UnknownTestSlot {
        fn matches_slot(&self, kind: SlotKind) -> bool {
            kind == SlotKind::Unknown(0x7788)
        }
        fn unwrap_dek(
            &self,
            ctx: &SlotUnwrapContext<'_>,
            slot_body: &[u8],
        ) -> neotales_crypto_file::Result<Option<KeyBytes>> {
            ctx.unwrap_with_kek(&KeyBytes::new(self.0), slot_body)
        }
    }

    let pq = generate_key(KeyGenKind::AgePq).unwrap();
    let classic = generate_key(KeyGenKind::AgeClassic).unwrap();
    let pq_id = Identity::parse_age(pq.private_pem_or_bech32.as_str().unwrap()).unwrap();
    let rk = RecoveryKey::generate().unwrap();

    // 1. Product-agnostic ClassicalWarning + Recipient Display + empty Identity::read InvalidInput.
    assert_eq!(format!("{}", pq.public), pq.public.as_str());
    assert_eq!(
        Identity::read(Cursor::new(b""), None).unwrap_err().code(),
        ErrorCode::InvalidInput
    );

    let mut mixed_ct = Vec::new();
    let seal_rep = seal_stream(
        Cursor::new(b"mixed-pqc-payload"),
        &mut mixed_ct,
        &[
            SealTarget::Recipient(&pq.public),
            SealTarget::Recipient(&classic.public),
        ],
        EncryptOptions::default(),
    )
    .unwrap();
    let warn = seal_rep.classical_warning.expect("classical warning");
    assert_eq!(warn.kinds(), &["age-x25519".to_owned()]);
    assert!(!warn.message().contains("vcrypt"));
    assert!(!warn.message().contains("--no-pq-warn"));
    assert!(!warn.message().contains("--quiet"));
    assert!(!warn.message().contains("VCRYPT_PQC_WARNINGS"));

    // 2. Security HIGH-1: StrictAll rejects MixedClassical AND WarnClassical emits advisory for MixedClassical.
    let err_mixed_strict = open_stream(
        Cursor::new(&mixed_ct),
        &mut Vec::new(),
        &[UnlockCredential::Identity(&pq_id)],
        DecryptOptions {
            pqc: PqcPolicy::new(PqcEnforcement::StrictAll),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err_mixed_strict.code(), ErrorCode::PqcPolicyRejected);

    let mut mixed_out = Vec::new();
    let open_mixed = open_stream(
        Cursor::new(&mixed_ct),
        &mut mixed_out,
        &[UnlockCredential::Identity(&pq_id)],
        DecryptOptions::default(),
    )
    .unwrap();
    assert_eq!(open_mixed.pqc.assessment(), PqcAssessment::MixedClassical);
    assert_eq!(open_mixed.pqc.kinds(), &["age-x25519".to_owned()]);
    assert!(open_mixed.pqc.message().is_some());

    // 3. Security HIGH-1: StrictAll rejects Unknown slots, and WarnClassical emits advisory for Unknown.
    let unknown_slot = UnknownTestSlot([0x44u8; 32]);
    let mut unknown_ct = Vec::new();
    seal_stream(
        Cursor::new(b"unknown-slot"),
        &mut unknown_ct,
        &[SealTarget::Custom(&unknown_slot)],
        EncryptOptions::default(),
    )
    .unwrap();
    assert_eq!(
        open_stream(
            Cursor::new(&unknown_ct),
            &mut Vec::new(),
            &[UnlockCredential::Custom(&unknown_slot)],
            DecryptOptions {
                pqc: PqcPolicy::new(PqcEnforcement::StrictAll),
                ..Default::default()
            },
        )
        .unwrap_err()
        .code(),
        ErrorCode::PqcPolicyRejected
    );
    let open_unknown = open_stream(
        Cursor::new(&unknown_ct),
        &mut Vec::new(),
        &[UnlockCredential::Custom(&unknown_slot)],
        DecryptOptions::default(),
    )
    .unwrap();
    assert_eq!(open_unknown.pqc.assessment(), PqcAssessment::Unknown);
    assert!(open_unknown.pqc.message().is_some());

    // 4. API HIGH-2: .age rejects Argon2id and PBKDF2 instead of silently downgrading to scrypt.
    let pass = SecretBytes::from_slice(b"age-kdf-reject");
    for kdf in [
        PassphraseKdf::Argon2id(Argon2Params::default()),
        PassphraseKdf::Pbkdf2Sha256(Pbkdf2Params::default()),
    ] {
        let err = seal_stream(
            Cursor::new(b"nope"),
            &mut Vec::new(),
            &[SealTarget::Passphrase {
                passphrase: &pass,
                kdf,
            }],
            EncryptOptions {
                format: ContainerFormat::Age,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::UnsupportedFormat);
    }

    // 5. Security MEDIUM-3: RecoveryKeyV1 0x000A uses 72B body with fresh 16B random salt per seal.
    let mut rk_ct_a = Vec::new();
    let mut rk_ct_b = Vec::new();
    seal_stream(
        Cursor::new(b"rk-salt-test"),
        &mut rk_ct_a,
        &[SealTarget::RecoveryKey(&rk)],
        EncryptOptions::default(),
    )
    .unwrap();
    seal_stream(
        Cursor::new(b"rk-salt-test"),
        &mut rk_ct_b,
        &[SealTarget::RecoveryKey(&rk)],
        EncryptOptions::default(),
    )
    .unwrap();
    let insp_a = inspect_stream(Cursor::new(&rk_ct_a), &OpenLimits::default()).unwrap();
    assert_eq!(insp_a.slots[0].slot_kind, SlotKind::RecoveryKeyV1);
    assert_eq!(insp_a.slots[0].body_len, 72);
    assert_eq!(insp_a.slots[0].key_id, Some(rk.key_id()));
    assert_ne!(&rk_ct_a[50..122], &rk_ct_b[50..122]);

    // 6. Security MEDIUM-4: batch containing framing/truncation error writes ZERO bytes to output.
    let two_chunks: Vec<u8> = (0..(65_536 + 1024))
        .map(|i| u8::try_from(i & 0xff).unwrap_or(0))
        .collect();
    let mut two_chunk_ct = Vec::new();
    seal_stream(
        Cursor::new(&two_chunks),
        &mut two_chunk_ct,
        &[SealTarget::RecoveryKey(&rk)],
        EncryptOptions {
            chunk_size_bytes: 65_536,
            ..Default::default()
        },
    )
    .unwrap();
    // Truncate inside chunk 1 to < 16 bytes so batch 0 hits pending_err while chunk 0 is in batch!
    let truncated_batch = &two_chunk_ct[..two_chunk_ct.len() - 1024 - 8];
    let mut zero_output = Vec::new();
    let err_trunc = open_stream(
        Cursor::new(truncated_batch),
        &mut zero_output,
        &[UnlockCredential::RecoveryKey(&rk)],
        DecryptOptions::default(),
    )
    .unwrap_err();
    assert_eq!(err_trunc.code(), ErrorCode::Truncated);
    assert!(
        zero_output.is_empty(),
        "open_stream must write 0 bytes when batch hits framing/truncation error"
    );

    // 7. API HIGH-3 & QA MEDIUM-5: EncryptOptions honors OpenLimits and KdfBudget wakeup on cancel.
    let tight_limits = OpenLimits {
        max_slot_body_bytes: 32,
        ..Default::default()
    };
    let err_lim = seal_stream(
        Cursor::new(b"limits-check"),
        &mut Vec::new(),
        &[SealTarget::RecoveryKey(&rk)],
        EncryptOptions {
            limits: Some(&tight_limits),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err_lim.code(), ErrorCode::LimitExceeded);

    let budget = KdfBudget::new(NonZeroUsize::new(1).unwrap(), Duration::from_secs(2));
    let held = budget.acquire(None).unwrap();
    let cancel_b = CancelFlag::new();
    let b1 = budget.clone();
    let cb = cancel_b.clone();
    let t_b = std::thread::spawn(move || b1.acquire(Some(&cb)).map(|_| ()).map_err(|e| e.code()));
    let b2 = budget.clone();
    let t_c = std::thread::spawn(move || {
        let permit = b2.acquire(None).unwrap();
        let acquired_at = std::time::Instant::now();
        drop(permit);
        acquired_at
    });
    std::thread::sleep(Duration::from_millis(10));
    cancel_b.cancel();
    let released_at = std::time::Instant::now();
    drop(held);
    assert_eq!(t_b.join().unwrap().unwrap_err(), ErrorCode::Cancelled);
    let acquired_at = t_c.join().unwrap();
    let wakeup_elapsed = acquired_at.saturating_duration_since(released_at);
    assert!(
        wakeup_elapsed < Duration::from_millis(250),
        "waiter C stalled for {wakeup_elapsed:?}"
    );

    // 8. API HIGH-6: extract_unverified_ssh_public_key without error detail smuggling.
    let err_ssh = Identity::read(ENCRYPTED_SSH_ED25519_16_ROUNDS.as_bytes(), None).unwrap_err();
    assert_eq!(err_ssh.code(), ErrorCode::PassphraseMissing);
    assert!(err_ssh.detail().is_none());
    let extracted = extract_unverified_ssh_public_key(ENCRYPTED_SSH_ED25519_16_ROUNDS.as_bytes())
        .unwrap()
        .expect("ssh pubkey extracted");
    assert_eq!(extracted.kind(), RecipientKind::SshEd25519);
    assert!(
        extract_unverified_ssh_public_key(pq.private_pem_or_bech32.expose())
            .unwrap()
            .is_none()
    );

    // 9. QA MEDIUM-4: 4 MiB chunk size parallel roundtrip across 10 MiB payload.
    let big_4m: Vec<u8> = (0..(10 * 1024 * 1024 + 17))
        .map(|i| u8::try_from((i * 13) & 0xff).unwrap_or(0))
        .collect();
    let mut big_4m_ct = Vec::new();
    seal_stream(
        Cursor::new(&big_4m),
        &mut big_4m_ct,
        &[SealTarget::RecoveryKey(&rk)],
        EncryptOptions {
            chunk_size_bytes: 4 * 1024 * 1024,
            known_total_bytes: Some(u64::try_from(big_4m.len()).unwrap()),
            ..Default::default()
        },
    )
    .unwrap();
    let mut big_4m_out = Vec::new();
    open_stream(
        Cursor::new(&big_4m_ct),
        &mut big_4m_out,
        &[UnlockCredential::RecoveryKey(&rk)],
        DecryptOptions {
            known_ciphertext_bytes: Some(u64::try_from(big_4m_ct.len()).unwrap()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(big_4m_out, big_4m);
}
