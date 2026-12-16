# CI and native test fixtures

## Default CI

[`Default CI`](../.github/workflows/ci.yml) builds and tests the locked Rust
workspace with **default features** on Ubuntu 24.04 (x86-64), macOS 15
(Apple Silicon), and Windows Server 2025 (x86-64 MSVC). It checks formatting,
`cargo-deny`, and `cargo-audit` on Linux and runs Clippy on all three targets.
The Windows check verifies the native build's CLI PE subsystem (`vcrypt.exe`).
macOS and Windows include default-off assertions for document password prompts,
private files, and archives; the workflow does not turn those features on.

Run locally from the repository root:

```sh
rustup show
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo build --locked --workspace
cargo test --locked --workspace
```

Use the toolchain in [`rust-toolchain.toml`](../rust-toolchain.toml) (no
`RUSTUP_TOOLCHAIN` or directory override), and run Linux tests as a non-root
user with a trusted home directory and a supported `TMPDIR` (no `..` components
in its path). The workspace lockfile, Rust toolchain, Checkout action commit,
and [Ubuntu dependency snapshot](ci/ubuntu-noble.list) are pinned. Missing
dependencies and failing tests fail the job.

## Fixture acceptance (opt-in)

Use the same checkout and pinned Rust toolchain on the actual OS. For a local
run, from the repository root:

```sh
python3 -I eng/scripts/native-acceptance.py apfs-sensitive --root /absolute/private/fixture
```

Use `python` instead of `python3` on Windows. `--root` takes precedence over
`VAELCRYPT_TEST_PRIVATE_ROOT`; the path must already exist. The runner creates
per-run directories for synthetic data and cleans them on normal exit,
including normal test failures.

| Lane | Host and fixture | What it runs |
| --- | --- | --- |
| `ext4` | Linux; private local ext4, procfs, supported PTYs, stock `age`, `age-keygen`, OpenSSH and a C compiler | Private-file lifecycle, CLI, and core checks; `.vcrypt` and ordinary age PTY smoke |
| `apfs-sensitive` | macOS; private case-sensitive local APFS with ownership enabled, PTYs, stock `age`, `age-keygen`, OpenSSH | Default-off and opt-in private-file, archive/ZIP, library/backend, and `.vcrypt` tests, plus ordinary and experimental PTY smoke |
| `apfs-insensitive` | Same as above on case-insensitive APFS | Same tests; this result cannot stand in for case-sensitive APFS |
| `ntfs` | Windows; private fixed local NTFS, persistent ACLs and hard links, OpenSSH and an ordinary interactive session that can create isolated classic consoles | Default-off and opt-in private-file, archive/ZIP, library/backend, `.vcrypt` and classic-console tests |
| `windows-distinct-volumes` | Windows; NTFS and three fixed local non-NTFS fixture paths | Ignored separate-volume filesystem tests |

Run `python3 eng/scripts/native-acceptance-test.py` to verify the launcher
and checkpoint failure paths without native fixtures.
