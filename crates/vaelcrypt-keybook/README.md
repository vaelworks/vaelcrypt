# vaelcrypt-keybook

Persistent SQLite recipient keybook, recipient groups, sender settings, and optional HTTP forge key import (`0.0.0-alpha.0` scaffold).

- `#![forbid(unsafe_code)]`
- SQLite is built with `LIBSQLITE3_FLAGS` disabling extension loading (`-USQLITE_ENABLE_LOAD_EXTENSION -DSQLITE_OMIT_LOAD_EXTENSION`).
- Default feature `forge-http` enables `ureq` for remote SSH/age key fetching.
