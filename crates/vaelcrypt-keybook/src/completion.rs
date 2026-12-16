//! Read-only, fail-closed tab completion candidate lookup for shell integration.

use std::{path::Path, time::Duration};

use rusqlite::{Connection, OpenFlags, limits::Limit, params};
use serde::{Deserialize, Serialize};

use crate::{
    keybook::{APPLICATION_ID, KEYBOOK_VERSION, normalize_contact},
    remote::{RemoteSource, valid_slug},
};

const MAX_PREFIX_BYTES: usize = 128;
const MAX_CANDIDATES: usize = 200;
const MAX_TOKEN_BYTES: usize = 4096;
const COMPLETION_BUSY_TIMEOUT: Duration = Duration::from_millis(25);

/// Target category queried by [`completion_candidates_readonly`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CompletionTarget {
    /// All saved contact names (local contacts and pinned forge accounts).
    Contacts,
    /// Only pinned forge accounts (`provider:handle`).
    ForgeAccounts,
    /// Recipient list (group) names.
    Lists,
    /// Direct members of `list_name` (formatted for `vcrypt list remove`).
    ListMembers,
}

/// Queries completion candidates in strict read-only, non-blocking, fail-closed mode.
///
/// Security and latency invariants:
/// - Rejects `prefix.len() > 128` or any control character immediately.
/// - Never creates directories, database files, or SQLite sidecars.
/// - On Unix, validates parent directory, database file, and sidecars via `lstat` and
///   `O_NOFOLLOW` (owner == `geteuid()`, mode `& 0o077 == 0`, no symlinks).
/// - Opens SQLite with `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX | SQLITE_OPEN_NOFOLLOW`,
///   `25 ms` busy timeout, `PRAGMA query_only = ON`, `PRAGMA trusted_schema = OFF`, and
///   verifies `application_id == 0x5643_5259` and `user_version IN (1, 2)`.
/// - Performs zero network I/O, zero prompts, and zero stdout/stderr output.
/// - Re-validates every returned token (rejects whitespace, quotes, `$`, backticks, `\`, `;`,
///   and control characters), sorts deterministically, and caps output at `200` entries.
#[must_use]
pub fn completion_candidates_readonly(
    explicit_db: Option<&Path>,
    target: CompletionTarget,
    prefix: &str,
    list_name: Option<&str>,
) -> Vec<String> {
    if prefix.len() > MAX_PREFIX_BYTES || prefix.chars().any(char::is_control) {
        return Vec::new();
    }

    let validated_list = if target == CompletionTarget::ListMembers {
        let Some(raw) = list_name else {
            return Vec::new();
        };
        let stripped = raw.strip_prefix('@').unwrap_or(raw);
        if !valid_slug(stripped) {
            return Vec::new();
        }
        Some(stripped)
    } else {
        None
    };

    let db_path = if let Some(path) = explicit_db {
        path.to_path_buf()
    } else {
        let Some(dirs) = directories::ProjectDirs::from("", "", "vaelcrypt") else {
            return Vec::new();
        };
        dirs.data_local_dir().join("keybook.sqlite3")
    };

    if !matches!(db_path.try_exists(), Ok(true)) {
        return Vec::new();
    }

    if !verify_readonly_db_path(&db_path) {
        return Vec::new();
    }

    query_candidates(&db_path, target, prefix, validated_list).unwrap_or_default()
}

fn query_candidates(
    db_path: &Path,
    target: CompletionTarget,
    prefix: &str,
    list_name: Option<&str>,
) -> Option<Vec<String>> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(db_path, flags).ok()?;
    conn.busy_timeout(COMPLETION_BUSY_TIMEOUT).ok()?;
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0).ok()?;
    conn.set_limit(Limit::SQLITE_LIMIT_WORKER_THREADS, 0).ok()?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, 64 * 1024).ok()?;
    conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 8 * 1024)
        .ok()?;
    conn.execute_batch("PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;")
        .ok()?;

    let app_id: i64 = conn
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .ok()?;
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .ok()?;
    if app_id != APPLICATION_ID || !(1..=KEYBOOK_VERSION).contains(&version) {
        return None;
    }

    let mut raw_candidates = fetch_raw_candidates(&conn, target, prefix, list_name)?;
    raw_candidates.retain(|item| is_safe_completion_token(item));
    raw_candidates.sort_unstable();
    raw_candidates.dedup();
    raw_candidates.truncate(MAX_CANDIDATES);
    Some(raw_candidates)
}

fn next_prefix_bound(prefix: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while let Some(last) = chars.pop() {
        let mut next = u32::from(last).saturating_add(1);
        if (0xD800..=0xDFFF).contains(&next) {
            next = 0xE000;
        }
        if let Some(ch) = char::from_u32(next) {
            chars.push(ch);
            return Some(chars.into_iter().collect());
        }
    }
    None
}

fn query_prefix_names(
    conn: &Connection,
    table: &str,
    extra_filter: Option<&str>,
    prefix: &str,
    limit: i64,
) -> Option<Vec<String>> {
    let filter_prefix = extra_filter.map_or_default(|cond| format!("{cond} AND "));
    if prefix.is_empty() {
        let where_clause = extra_filter.map_or_default(|cond| format!("WHERE {cond} "));
        let sql = format!("SELECT name FROM {table} {where_clause}ORDER BY name LIMIT ?1");
        let mut stmt = conn.prepare(&sql).ok()?;
        let rows = stmt
            .query_map([limit], |row| row.get::<_, String>(0))
            .ok()?;
        Some(rows.filter_map(Result::ok).collect())
    } else if let Some(end) = next_prefix_bound(prefix) {
        let sql = format!(
            "SELECT name FROM {table} WHERE {filter_prefix}name >= ?1 AND name < ?2 ORDER BY name LIMIT ?3"
        );
        let mut stmt = conn.prepare(&sql).ok()?;
        let rows = stmt
            .query_map(params![prefix, end, limit], |row| row.get::<_, String>(0))
            .ok()?;
        Some(rows.filter_map(Result::ok).collect())
    } else {
        let sql = format!(
            "SELECT name FROM {table} WHERE {filter_prefix}name >= ?1 ORDER BY name LIMIT ?2"
        );
        let mut stmt = conn.prepare(&sql).ok()?;
        let rows = stmt
            .query_map(params![prefix, limit], |row| row.get::<_, String>(0))
            .ok()?;
        Some(rows.filter_map(Result::ok).collect())
    }
}

fn fetch_raw_candidates(
    conn: &Connection,
    target: CompletionTarget,
    prefix: &str,
    list_name: Option<&str>,
) -> Option<Vec<String>> {
    let limit = i64::try_from(MAX_CANDIDATES).unwrap_or(200);
    match target {
        CompletionTarget::Contacts => {
            let names = query_prefix_names(conn, "contacts", None, prefix, limit)?;
            Some(
                names
                    .into_iter()
                    .filter(|name| normalize_contact(name).is_ok_and(|norm| norm == *name))
                    .collect(),
            )
        }
        CompletionTarget::ForgeAccounts => {
            let names = query_prefix_names(
                conn,
                "contacts",
                Some("instr(name, ':') > 0"),
                prefix,
                limit,
            )?;
            Some(
                names
                    .into_iter()
                    .filter(|name| {
                        name.parse::<RemoteSource>()
                            .is_ok_and(|src| src.to_string() == *name)
                    })
                    .collect(),
            )
        }
        CompletionTarget::Lists => {
            let names = query_prefix_names(conn, "groups", None, prefix, limit)?;
            Some(names.into_iter().filter(|name| valid_slug(name)).collect())
        }
        CompletionTarget::ListMembers => {
            let list = list_name?;
            let mut stmt = conn
                .prepare(
                    "SELECT kind, value FROM members
                     WHERE parent = ?1
                     ORDER BY kind, value LIMIT 512",
                )
                .ok()?;
            let rows = stmt
                .query_map([list], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .ok()?;
            let mut out = Vec::new();
            for row in rows {
                let Ok((kind, value)) = row else {
                    continue;
                };
                let formatted = match kind.as_str() {
                    "contact" if normalize_contact(&value).is_ok_and(|n| n == value) => value,
                    "group" if valid_slug(&value) => format!("@{value}"),
                    "key" => {
                        let Ok(rec) = neotales_crypto_file::Recipient::parse(&value) else {
                            continue;
                        };
                        rec.as_str().to_owned()
                    }
                    _ => continue,
                };
                if formatted.starts_with(prefix) {
                    out.push(formatted);
                }
            }
            Some(out)
        }
    }
}

fn is_safe_completion_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN_BYTES
        && token.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'_' | b':' | b'@' | b'+' | b'/' | b'=' | b'-')
        })
}

fn resolve_db_parent(db_path: &Path) -> Option<&Path> {
    match db_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => Some(p),
        Some(_) => Some(Path::new(".")),
        None => None,
    }
}

#[cfg(unix)]
fn verify_readonly_db_path(db_path: &Path) -> bool {
    use rustix::{
        fs::{FileType, Mode, OFlags, fstat, lstat, open, openat},
        io::Errno,
        process::geteuid,
    };

    let user = geteuid().as_raw();
    let Some(parent) = resolve_db_parent(db_path) else {
        return false;
    };
    let Some(file_name) = db_path.file_name() else {
        return false;
    };

    let Ok(parent_link_meta) = lstat(parent) else {
        return false;
    };
    if FileType::from_raw_mode(parent_link_meta.st_mode) != FileType::Directory
        || parent_link_meta.st_uid != user
        || (parent_link_meta.st_mode & 0o077) != 0
    {
        return false;
    }

    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let Ok(parent_fd) = open(parent, dir_flags, Mode::empty()) else {
        return false;
    };
    let Ok(parent_fd_meta) = fstat(&parent_fd) else {
        return false;
    };
    if FileType::from_raw_mode(parent_fd_meta.st_mode) != FileType::Directory
        || parent_fd_meta.st_uid != user
        || (parent_fd_meta.st_mode & 0o077) != 0
        || parent_fd_meta.st_dev != parent_link_meta.st_dev
        || parent_fd_meta.st_ino != parent_link_meta.st_ino
    {
        return false;
    }

    let Ok(db_link_meta) = lstat(db_path) else {
        return false;
    };
    if FileType::from_raw_mode(db_link_meta.st_mode) != FileType::RegularFile
        || db_link_meta.st_uid != user
        || (db_link_meta.st_mode & 0o077) != 0
        || db_link_meta.st_nlink != 1
    {
        return false;
    }

    let file_flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let Ok(db_fd) = openat(&parent_fd, file_name, file_flags, Mode::empty()) else {
        return false;
    };
    let Ok(db_fd_meta) = fstat(&db_fd) else {
        return false;
    };
    if FileType::from_raw_mode(db_fd_meta.st_mode) != FileType::RegularFile
        || db_fd_meta.st_uid != user
        || (db_fd_meta.st_mode & 0o077) != 0
        || db_fd_meta.st_nlink != 1
        || db_fd_meta.st_dev != db_link_meta.st_dev
        || db_fd_meta.st_ino != db_link_meta.st_ino
    {
        return false;
    }

    let base_name = file_name.to_string_lossy();
    for suffix in ["-journal", "-wal", "-shm"] {
        let sidecar = format!("{base_name}{suffix}");
        match openat(&parent_fd, sidecar.as_str(), file_flags, Mode::empty()) {
            Ok(fd) => {
                let Ok(meta) = fstat(&fd) else {
                    return false;
                };
                if FileType::from_raw_mode(meta.st_mode) != FileType::RegularFile
                    || meta.st_uid != user
                    || (meta.st_mode & 0o077) != 0
                    || meta.st_nlink != 1
                {
                    return false;
                }
            }
            Err(Errno::NOENT) => {}
            Err(_) => return false,
        }
    }

    true
}

#[cfg(not(unix))]
fn verify_readonly_db_path(db_path: &Path) -> bool {
    let Some(parent) = resolve_db_parent(db_path) else {
        return false;
    };
    let Ok(parent_meta) = std::fs::symlink_metadata(parent) else {
        return false;
    };
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return false;
    }
    let Ok(file_meta) = std::fs::symlink_metadata(db_path) else {
        return false;
    };
    !file_meta.file_type().is_symlink() && file_meta.is_file()
}
