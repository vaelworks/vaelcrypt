//! Integration tests for forge remote key parsing, source normalization, and crypto error mapping.

use std::io;

use neotales_crypto_file::{KeyGenKind, generate_key};
use vaelcrypt_keybook::{
    Error, ErrorCode, FetchedKeys, MAX_FORGE_BODY_BYTES, MAX_RECIPIENTS, RemoteSource,
    parse_keys_response,
};

#[test]
fn remote_source_endpoints_and_normalization() {
    let gh: RemoteSource = "github:OctoCat".parse().unwrap();
    assert_eq!(gh.to_string(), "github:octocat");
    assert_eq!(gh.endpoint(), "https://github.com/octocat.keys");

    let srht: RemoteSource = "srht:CaseSensitive".parse().unwrap();
    assert_eq!(srht.endpoint(), "https://meta.sr.ht/~CaseSensitive.keys");

    assert_eq!(
        "unknown:user".parse::<RemoteSource>().unwrap_err().code(),
        ErrorCode::InvalidName
    );
}

#[test]
fn parse_keys_response_enforces_limits_and_filters_unsupported_ssh() {
    let source: RemoteSource = "github:alice".parse().unwrap();
    let pq = generate_key(KeyGenKind::AgePq).unwrap().public;
    let payload = format!(
        "# comment\n{pq}\necdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY=\n"
    );
    let fetched = FetchedKeys::parse(source.clone(), payload.as_bytes()).unwrap();
    assert_eq!(fetched.keys(), &[pq]);
    assert_eq!(fetched.skipped().get("ecdsa-sha2-nistp256"), Some(&1));

    let oversized = vec![b'a'; MAX_FORGE_BODY_BYTES + 1];
    assert_eq!(
        parse_keys_response(source.clone(), &oversized)
            .unwrap_err()
            .code(),
        ErrorCode::RemoteResponse
    );

    let mut too_many = String::new();
    for _ in 0..=MAX_RECIPIENTS {
        let key = generate_key(KeyGenKind::AgeClassic).unwrap().public;
        too_many.push_str(key.as_str());
        too_many.push('\n');
    }
    assert_eq!(
        parse_keys_response(source, too_many.as_bytes())
            .unwrap_err()
            .code(),
        ErrorCode::LimitExceeded
    );
}

#[test]
fn keybook_error_preserves_crypto_error_classifications() {
    let io_err = neotales_crypto_file::Error::from(io::Error::other("disk"));
    let mapped_io: Error = io_err.into();
    assert_eq!(mapped_io.code(), ErrorCode::Io);

    let invalid_err = neotales_crypto_file::Recipient::parse("not-a-key").unwrap_err();
    let mapped_invalid: Error = invalid_err.into();
    assert_eq!(mapped_invalid.code(), ErrorCode::InvalidKey);

    let policy_err = neotales_crypto_file::Error::new(
        neotales_crypto_file::ErrorCode::PqcPolicyRejected,
        "rejected",
    );
    let mapped_policy: Error = policy_err.into();
    assert_eq!(mapped_policy.code(), ErrorCode::Crypto);
}
