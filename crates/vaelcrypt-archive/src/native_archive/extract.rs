//! Safe bounded archive extraction over `.vcrypt` v1 and binary `.age`.

#![forbid(unsafe_code)]

use std::{
    fs::File,
    io::{self, Read},
    path::Path,
    sync::{Mutex, TryLockError},
    time::{Duration, Instant},
};

use neotales_crypto_file::{DecryptOptions, VCRYPT_MAGIC, open_stream};

use super::error::ArchiveError;
use crate::{
    Publication,
    error::{Error, ErrorCode, Result},
    pipe::bounded_pipe,
    platform::platform_tree::Destination,
};

#[path = "parser.rs"]
mod parser;

const MAX_CIPHERTEXT_BYTES: u64 = 10 * 1024 * 1024 * 1024;
const EXTRACTION_DEADLINE: Duration = Duration::from_mins(30);
const AGE_BINARY_PREFIX: &[u8] = b"age-encryption.org/v1\n";
const AGE_ARMOR_BEGIN: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";

/// Admit one extraction and authenticate the encrypted stream through verified EOF.
#[allow(clippy::too_many_lines)]
pub(super) fn checked(
    mut input: impl Read,
    destination: &Path,
    credentials: &[neotales_crypto_file::UnlockCredential<'_>],
    options: DecryptOptions<'_>,
    check: &dyn Fn(&[File]) -> Result<()>,
) -> Result<super::ArchiveExtractReport> {
    static EXTRACTION: Mutex<()> = Mutex::new(());
    let _slot = match EXTRACTION.try_lock() {
        Ok(slot) => slot,
        Err(TryLockError::WouldBlock) => {
            return Err(Error::new(
                ErrorCode::LimitExceeded,
                "another extraction is active in this process",
            ));
        }
        Err(TryLockError::Poisoned(error)) => {
            EXTRACTION.clear_poison();
            error.into_inner()
        }
    };

    options.limits.validate()?;
    let deadline = Instant::now() + EXTRACTION_DEADLINE;
    let destination = Destination::open_extraction(destination)?;

    let prefix = probe_archive_format(&mut input)?;
    let mut stage = destination.begin_transaction(check)?;
    let mut budget = InputBudget {
        input: PrefixedReader::new(prefix, input),
        remaining: MAX_CIPHERTEXT_BYTES,
        deadline,
        exceeded: false,
    };

    let (mut writer, reader) = bounded_pipe();
    let check_deadline = || {
        if Instant::now() >= deadline {
            Err(ArchiveError::LimitExceeded("extraction deadline elapsed"))
        } else {
            Ok(())
        }
    };

    let extract_opts = ExtractOptions::default();
    let (open_res, parse_res) = std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let summary = parser::extract(reader, &mut stage, &extract_opts, check_deadline)?;
            stage
                .sync_descendants(|| check_deadline().map_err(ArchiveError::into_extract_error))
                .map_err(ArchiveError::from)?;
            Ok::<ExtractSummary, ArchiveError>(summary)
        });
        let open_res = open_stream(&mut budget, &mut writer, credentials, options);
        if open_res.is_ok() {
            writer.finish();
        } else {
            drop(writer);
        }
        let parse_res = worker.join().unwrap_or_else(|_| {
            Err(ArchiveError::Io(io::Error::other(
                "archive extraction worker panicked",
            )))
        });
        (open_res, parse_res)
    });

    if budget.exceeded {
        let limit = Error::new(
            ErrorCode::LimitExceeded,
            "ciphertext byte budget or extraction deadline exceeded",
        );
        return Err(stage.rollback(limit));
    }

    let report = match (open_res, parse_res) {
        (Ok(report), Ok(_summary)) => report,
        (Err(open_err), Ok(_)) => return Err(stage.rollback(Error::from(open_err))),
        (Ok(_), Err(parse_err)) => return Err(stage.rollback(parse_err.into_extract_error())),
        (Err(open_err), Err(parse_err)) => {
            let primary = if open_err.code() == neotales_crypto_file::ErrorCode::Io {
                parse_err.into_extract_error()
            } else {
                Error::from(open_err)
            };
            return Err(stage.rollback(primary));
        }
    };

    // Note: Stage::commit handles rechecking destination ancestry, directory privacy,
    // `check`, and atomic exclusive publication. On pre-publish errors, Stage::Drop
    // cleans up staging; if cleanup fails explicitly, we use a temporary guard or
    // explicit commit_or_rollback.
    let publication = commit_with_rollback(stage, check, || {
        if Instant::now() >= deadline {
            Err(Error::new(
                ErrorCode::LimitExceeded,
                "extraction deadline elapsed",
            ))
        } else {
            Ok(())
        }
    })?;
    Ok(super::ArchiveExtractReport {
        publication,
        open: report,
    })
}

fn commit_with_rollback(
    stage: crate::platform::platform_tree::Stage,
    check: &dyn Fn(&[File]) -> Result<()>,
    before_publish: impl FnOnce() -> Result<()>,
) -> Result<Publication> {
    stage.commit(check, before_publish)
}

fn probe_archive_format<R: Read>(input: &mut R) -> Result<Vec<u8>> {
    const PROBE_MAX: usize = 64;
    let mut probe = Vec::with_capacity(PROBE_MAX);
    let mut tmp = [0u8; 64];
    while probe.len() < PROBE_MAX {
        let want = PROBE_MAX - probe.len();
        match input.read(&mut tmp[..want]) {
            Ok(0) => break,
            Ok(n) => {
                probe.extend_from_slice(&tmp[..n]);
                if probe.starts_with(VCRYPT_MAGIC) || probe.starts_with(AGE_BINARY_PREFIX) {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }

    if probe.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidStream,
            "archive stream is empty",
        ));
    }

    if probe.starts_with(VCRYPT_MAGIC) || probe.starts_with(AGE_BINARY_PREFIX) {
        return Ok(probe);
    }

    if starts_with_age_armor_begin(&probe) {
        return Err(Error::new(
            ErrorCode::ArchiveUnsupported,
            "ASCII-armored age archives are not supported for extraction; expected .vcrypt v1 or binary .age",
        ));
    }

    if probe.starts_with(b"PK\x03\x04")
        || probe.starts_with(b"PK\x05\x06")
        || probe.starts_with(b"PK\x01\x02")
    {
        return Err(Error::new(
            ErrorCode::ArchiveUnsupported,
            "ZIP archive extraction is disabled; expected .vcrypt v1 or binary .age",
        ));
    }

    if probe.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return Err(Error::new(
            ErrorCode::ArchiveUnsupported,
            "unencrypted Zstandard/TAR archives are not accepted; expected .vcrypt v1 or binary .age",
        ));
    }

    Err(Error::new(
        ErrorCode::ArchiveUnsupported,
        "unrecognized archive container format; expected .vcrypt v1 or binary .age",
    ))
}

fn starts_with_age_armor_begin(bytes: &[u8]) -> bool {
    let trimmed = bytes
        .iter()
        .position(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .map_or(&[][..], |idx| &bytes[idx..]);
    trimmed.starts_with(AGE_ARMOR_BEGIN)
}

struct PrefixedReader<R> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R> PrefixedReader<R> {
    const fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<R: Read> Read for PrefixedReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.prefix.len() {
            let count = (self.prefix.len() - self.pos).min(out.len());
            out[..count].copy_from_slice(&self.prefix[self.pos..self.pos + count]);
            self.pos += count;
            return Ok(count);
        }
        self.inner.read(out)
    }
}

struct InputBudget<R> {
    input: R,
    remaining: u64,
    deadline: Instant,
    exceeded: bool,
}

impl<R: Read> Read for InputBudget<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        use io::ErrorKind;
        if buffer.is_empty() {
            return Ok(0);
        }
        if Instant::now() >= self.deadline {
            self.exceeded = true;
            return Err(ErrorKind::TimedOut.into());
        }
        if self.remaining == 0 {
            return if self.input.read(&mut [0])? == 0 {
                Ok(0)
            } else {
                self.exceeded = true;
                Err(ErrorKind::InvalidData.into())
            };
        }
        let len = usize::try_from(self.remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
        let read = self.input.read(&mut buffer[..len])?;
        self.remaining -= read as u64;
        Ok(read)
    }
}

/// Options for raw TAR+Zstd extraction.
#[derive(Debug, Clone)]
#[allow(
    clippy::struct_field_names,
    reason = "explicit resource cap field names"
)]
pub(crate) struct ExtractOptions {
    pub(crate) max_entries: usize,
    pub(crate) max_directories: usize,
    pub(crate) max_total_bytes: u64,
    pub(crate) max_metadata_bytes: u64,
    pub(crate) max_extension_bytes: u64,
    pub(crate) max_path_bytes: usize,
    pub(crate) max_path_depth: usize,
    pub(crate) max_window_log: u32,
    pub(crate) max_trailer_bytes: u64,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            max_entries: super::MAX_ENTRIES,
            max_directories: super::MAX_ENTRIES,
            max_total_bytes: super::MAX_FILE_BYTES,
            max_metadata_bytes: 32 * 1024 * 1024,
            max_extension_bytes: 16 * 1024,
            max_path_bytes: super::MAX_PATH_BYTES,
            max_path_depth: super::MAX_PATH_DEPTH,
            max_window_log: 23,
            max_trailer_bytes: 64 * 1024,
        }
    }
}

/// What a completed extraction wrote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ExtractSummary {
    pub(crate) entries: u64,
    pub(crate) files: u64,
    pub(crate) directories: u64,
    pub(crate) bytes: u64,
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn extract<R: Read>(
    reader: R,
    dest: &Path,
    options: &ExtractOptions,
    check_deadline: impl Fn() -> std::result::Result<(), ArchiveError>,
) -> std::result::Result<ExtractSummary, ArchiveError> {
    let dest = Destination::open_extraction(dest)?;
    let mut stage = dest.begin_transaction(&|_| Ok(()))?;
    let summary = match parser::extract(reader, &mut stage, options, &check_deadline) {
        Ok(s) => s,
        Err(err) => {
            let _ = stage.rollback(Error::new(ErrorCode::InvalidStream, "test rollback"));
            return Err(err);
        }
    };
    stage
        .sync_descendants(|| check_deadline().map_err(ArchiveError::into_extract_error))
        .map_err(ArchiveError::from)?;
    let _pub = stage.commit(&|_| Ok(()), || {
        check_deadline().map_err(ArchiveError::into_extract_error)
    })?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Unit test rationale (code-ergonomics.md case 1 & 3): exercises exact byte-budget
    // boundary and EOF preservation on the crate-private `InputBudget` reader wrapper.
    #[test]
    fn ciphertext_budget_does_not_forge_eof() {
        for (data, should_fail) in [(b"a".as_slice(), false), (b"ab".as_slice(), true)] {
            let mut reader = InputBudget {
                input: data,
                remaining: 1,
                deadline: Instant::now() + Duration::from_secs(60),
                exceeded: false,
            };
            let mut buffer = [0; 8];
            assert_eq!(reader.read(&mut buffer).unwrap(), 1);
            assert_eq!(buffer[0], b'a');
            let result = reader.read(&mut buffer);
            if should_fail {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
                assert!(reader.exceeded);
            } else {
                assert_eq!(result.unwrap(), 0);
                assert!(!reader.exceeded);
            }
        }
    }
}
