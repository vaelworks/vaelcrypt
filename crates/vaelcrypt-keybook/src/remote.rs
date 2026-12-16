//! Forge account validation, offline key-response parsing, and synchronous HTTPS key fetching.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    str::FromStr,
};

use neotales_crypto_file::Recipient;
use serde::{Serialize, Serializer};

use crate::{
    MAX_RECIPIENTS,
    error::{Error, ErrorCode, Result},
};

/// Maximum accepted forge `.keys` response body size (`1 MiB`).
pub const MAX_FORGE_BODY_BYTES: usize = 1024 * 1024;
/// Maximum accepted line count in a forge `.keys` response.
const MAX_LINES: usize = 4096;
/// Maximum length of any single line in a forge `.keys` response.
const MAX_LINE_BYTES: usize = 16 * 1024;

/// Validated forge account, written as `github:name`, `gitlab:name`,
/// `codeberg:name`, or `srht:name`. Provider origins are fixed HTTPS endpoints.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct RemoteSource {
    provider: &'static str,
    handle: String,
}

impl Serialize for RemoteSource {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl FromStr for RemoteSource {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let (provider, handle) = value
            .split_once(':')
            .ok_or_else(|| Error::new(ErrorCode::InvalidName, "missing forge provider prefix"))?;
        let provider = match provider {
            "github" => "github",
            "gitlab" => "gitlab",
            "codeberg" => "codeberg",
            "srht" => "srht",
            _ => {
                return Err(Error::with_detail(
                    ErrorCode::InvalidName,
                    "unsupported forge provider",
                    provider,
                ));
            }
        };
        if !valid_slug(handle) || (provider == "github" && handle.len() > 39) {
            return Err(Error::new(
                ErrorCode::InvalidName,
                "invalid forge account handle",
            ));
        }
        let handle = if matches!(provider, "github" | "gitlab" | "codeberg") {
            handle.to_ascii_lowercase()
        } else {
            handle.to_owned()
        };
        Ok(Self { provider, handle })
    }
}

impl fmt::Display for RemoteSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.provider, self.handle)
    }
}

impl RemoteSource {
    /// Returns the provider identifier (`"github"`, `"gitlab"`, `"codeberg"`, or `"srht"`).
    #[must_use]
    pub const fn provider(&self) -> &'static str {
        self.provider
    }

    /// Returns the normalized account handle.
    #[must_use]
    pub fn handle(&self) -> &str {
        &self.handle
    }

    /// Returns the fixed HTTPS `.keys` endpoint. Redirects are never followed by [`fetch_keys`].
    #[must_use]
    pub fn endpoint(&self) -> String {
        let origin = match self.provider {
            "github" => "https://github.com/",
            "gitlab" => "https://gitlab.com/",
            "codeberg" => "https://codeberg.org/",
            "srht" => "https://meta.sr.ht/~",
            _ => unreachable!(),
        };
        format!("{origin}{}.keys", self.handle)
    }
}

pub(crate) fn valid_slug(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b))
}

/// An untrusted, read-only observation of a forge account's compatible public keys.
#[derive(Clone, Debug)]
pub struct FetchedKeys {
    pub(crate) source: RemoteSource,
    pub(crate) keys: Vec<Recipient>,
    skipped: BTreeMap<String, usize>,
}

impl FetchedKeys {
    /// Parses a bounded UTF-8 key response, dropping duplicate keys and counting
    /// unsupported SSH key types (`ecdsa-sha2-*`, `sk-ssh-*`, etc.).
    ///
    /// Performs no network I/O and asserts no provenance.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::RemoteResponse`] if `body` exceeds [`MAX_FORGE_BODY_BYTES`],
    /// [`ErrorCode::RemoteInvalidKeys`] if `body` is non-UTF-8, malformed, or empty,
    /// [`ErrorCode::RemoteUnsupported`] if all keys were unsupported SSH algorithms, or
    /// [`ErrorCode::LimitExceeded`] if more than `128` distinct keys are present.
    pub fn parse(source: RemoteSource, body: &[u8]) -> Result<Self> {
        parse_keys_response(source, body)
    }

    /// Returns the account whose keys were requested.
    #[must_use]
    pub const fn source(&self) -> &RemoteSource {
        &self.source
    }

    /// Returns all usable, deduplicated recipients sorted by canonical text.
    #[must_use]
    pub fn keys(&self) -> &[Recipient] {
        &self.keys
    }

    /// Returns usable post-quantum hybrid recipients (`age1pq1...`, `age1tagpq1...`).
    #[must_use]
    pub fn pq_keys(&self) -> Vec<&Recipient> {
        self.keys
            .iter()
            .filter(|key| key.is_post_quantum())
            .collect()
    }

    /// Returns usable classical recipients (`ssh-ed25519`, `ssh-rsa`, `age1...`).
    #[must_use]
    pub fn classical_keys(&self) -> Vec<&Recipient> {
        self.keys
            .iter()
            .filter(|key| !key.is_post_quantum())
            .collect()
    }

    /// Returns counts of skipped entries grouped by unsupported SSH key algorithm.
    #[must_use]
    pub const fn skipped(&self) -> &BTreeMap<String, usize> {
        &self.skipped
    }
}

/// Parses a bounded UTF-8 forge `.keys` payload offline, separating usable PQ and
/// classical recipients from unsupported SSH key lines (`ecdsa-sha2-*`, `sk-ssh-*`, etc.).
///
/// # Errors
///
/// Returns [`ErrorCode::RemoteResponse`], [`ErrorCode::RemoteInvalidKeys`],
/// [`ErrorCode::RemoteUnsupported`], or [`ErrorCode::LimitExceeded`].
pub fn parse_keys_response(source: RemoteSource, body: &[u8]) -> Result<FetchedKeys> {
    if body.len() > MAX_FORGE_BODY_BYTES {
        return Err(Error::new(
            ErrorCode::RemoteResponse,
            "forge response exceeds 1 MiB size bound",
        ));
    }
    let text = std::str::from_utf8(body)
        .map_err(|_| Error::new(ErrorCode::RemoteInvalidKeys, "forge response is not UTF-8"))?;

    let mut keys = Vec::new();
    let mut skipped = BTreeMap::new();
    let mut seen = BTreeSet::new();

    for (index, raw_line) in text.lines().enumerate() {
        if index >= MAX_LINES || raw_line.len() > MAX_LINE_BYTES {
            return Err(Error::new(
                ErrorCode::RemoteInvalidKeys,
                "forge response exceeds line count or line length limits",
            ));
        }
        let line = raw_line.trim_ascii();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_ascii_whitespace();
        let kind = fields.next().ok_or_else(|| {
            Error::new(
                ErrorCode::RemoteInvalidKeys,
                "empty key line in forge response",
            )
        })?;

        if matches!(kind, "ssh-ed25519" | "ssh-rsa") || kind.starts_with("age1") {
            let key = Recipient::parse(line).map_err(|_| {
                Error::new(
                    ErrorCode::RemoteInvalidKeys,
                    "malformed public key in forge response",
                )
            })?;
            if seen.insert(key.as_str().to_owned()) {
                if keys.len() >= MAX_RECIPIENTS {
                    return Err(Error::new(
                        ErrorCode::LimitExceeded,
                        "forge response exceeds maximum recipient count",
                    ));
                }
                keys.push(key);
            }
        } else if is_unsupported_ssh_line(kind, fields.next()) {
            *skipped.entry(kind.to_owned()).or_insert(0) += 1;
        } else {
            return Err(Error::new(
                ErrorCode::RemoteInvalidKeys,
                "unrecognized or malformed line in forge response",
            ));
        }
    }

    if keys.is_empty() {
        let skipped_count: usize = skipped.values().sum();
        return Err(if skipped_count == 0 {
            Error::new(
                ErrorCode::RemoteInvalidKeys,
                "forge response contained no public keys",
            )
        } else {
            Error::remote_unsupported(skipped_count)
        });
    }

    keys.sort_unstable_by(|left, right| left.as_str().cmp(right.as_str()));
    Ok(FetchedKeys {
        source,
        keys,
        skipped,
    })
}

fn is_unsupported_ssh_line(kind: &str, blob: Option<&str>) -> bool {
    let valid_kind = !kind.is_empty()
        && kind.len() <= 64
        && kind
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-@._".contains(&b))
        && (kind.starts_with("ecdsa-sha2-")
            || kind.starts_with("sk-ssh-")
            || kind.starts_with("sk-ecdsa-")
            || kind.starts_with("webauthn-sk-")
            || matches!(kind, "ssh-dss" | "ssh-ed448"));
    if !valid_kind {
        return false;
    }
    blob.is_some_and(|b| {
        b.len() >= 16
            && b.bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'+' | b'/' | b'='))
    })
}

/// Fetches an explicit forge account's `.keys` over HTTPS using synchronous `ureq`
/// (`max_redirects(0)`, explicit connect/body/global timeouts, no proxies, HTTPS-only,
/// and `<= 1 MiB` response body limit).
///
/// Does not read or modify local keybook pins.
///
/// # Errors
///
/// Returns [`ErrorCode::RemoteRequest`] on transport/TLS/timeout failures,
/// [`ErrorCode::RemoteResponse`] on non-200 status (including redirects) or oversized responses,
/// [`ErrorCode::RemoteInvalidKeys`] on malformed key text, or
/// [`ErrorCode::RemoteUnsupported`] when only unsupported SSH key types are published.
#[cfg(feature = "forge-http")]
pub fn fetch_keys(source: RemoteSource) -> Result<FetchedKeys> {
    use std::time::Duration;

    let config = ureq::Agent::config_builder()
        .user_agent(concat!("vaelcrypt/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .max_redirects(0)
        .proxy(None)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(5)))
        .timeout_recv_body(Some(Duration::from_secs(10)))
        .timeout_global(Some(Duration::from_secs(15)))
        .build();
    let agent: ureq::Agent = config.into();
    let body = fetch_body_with_agent(&agent, &source.endpoint())?;
    parse_keys_response(source, &body)
}

#[cfg(feature = "forge-http")]
fn fetch_body_with_agent(agent: &ureq::Agent, url: &str) -> Result<Vec<u8>> {
    use std::io::Read as _;

    let mut response = agent.get(url).call().map_err(|err| {
        Error::with_source(ErrorCode::RemoteRequest, "forge HTTP request failed", err)
    })?;
    if response.status().as_u16() != 200 {
        return Err(Error::with_detail(
            ErrorCode::RemoteResponse,
            "forge returned non-200 HTTP status",
            format!("status={}", response.status().as_u16()),
        ));
    }
    if response
        .body()
        .content_length()
        .is_some_and(|len| len > MAX_FORGE_BODY_BYTES as u64)
    {
        return Err(Error::new(
            ErrorCode::RemoteResponse,
            "forge Content-Length exceeds 1 MiB limit",
        ));
    }
    let mut body = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take((MAX_FORGE_BODY_BYTES + 1) as u64)
        .read_to_end(&mut body)
        .map_err(|err| {
            Error::with_source(
                ErrorCode::RemoteRequest,
                "reading forge response failed",
                err,
            )
        })?;
    if body.len() > MAX_FORGE_BODY_BYTES {
        return Err(Error::new(
            ErrorCode::RemoteResponse,
            "forge response body exceeded 1 MiB limit",
        ));
    }
    Ok(body)
}

#[cfg(all(test, feature = "forge-http"))]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
        time::Duration,
    };

    use super::*;

    // Unit test (case 1 & 2: exercises internal `fetch_body_with_agent` with an `https_only(false)`
    // `ureq::Agent` against a localhost `TcpListener`; public `fetch_keys` hardcodes live HTTPS
    // forge endpoints and encapsulates `ureq::Agent` so localhost HTTP timeout testing cannot be
    // reached via the public API).
    #[test]
    fn body_drips_do_not_reset_global_timeout() {
        let server = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = server.local_addr().unwrap();
        let worker = thread::spawn(move || {
            let (mut stream, _) = server.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n.")
                .unwrap();
            for _ in 0..7 {
                thread::sleep(Duration::from_millis(80));
                if stream.write_all(b".").is_err() {
                    break;
                }
            }
        });

        let config = ureq::Agent::config_builder()
            .https_only(false)
            .max_redirects(0)
            .proxy(None)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_millis(350)))
            .build();
        let agent: ureq::Agent = config.into();
        let result = fetch_body_with_agent(&agent, &format!("http://{address}"));
        worker.join().unwrap();
        assert!(matches!(
            result,
            Err(ref err) if err.code() == ErrorCode::RemoteRequest
        ));
    }

    // Unit test (case 1 & 2: exercises internal `fetch_body_with_agent` with an `https_only(false)`
    // `ureq::Agent` against a localhost `TcpListener` to verify redirect and Content-Length rejection).
    #[test]
    fn redirects_and_oversized_responses_are_rejected() {
        let server = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = server.local_addr().unwrap();
        let worker = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = server.accept().unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                }
                if request.starts_with(b"GET /redir ") {
                    stream
                        .write_all(
                            b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/keys\r\nContent-Length: 0\r\n\r\n",
                        )
                        .unwrap();
                } else {
                    let over = MAX_FORGE_BODY_BYTES + 1;
                    let hdr = format!("HTTP/1.1 200 OK\r\nContent-Length: {over}\r\n\r\n");
                    let _ = stream.write_all(hdr.as_bytes());
                }
            }
        });

        let config = ureq::Agent::config_builder()
            .https_only(false)
            .max_redirects(0)
            .proxy(None)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(2)))
            .build();
        let agent: ureq::Agent = config.into();
        let redir = fetch_body_with_agent(&agent, &format!("http://{address}/redir"));
        assert!(matches!(
            redir,
            Err(ref err) if err.code() == ErrorCode::RemoteResponse
        ));
        let big = fetch_body_with_agent(&agent, &format!("http://{address}/big"));
        assert!(matches!(
            big,
            Err(ref err) if err.code() == ErrorCode::RemoteResponse
        ));
        worker.join().unwrap();
    }
}
