# Windows port

## Status

Milestone 2 is in progress (the engine and the terminal): `klavd` on a named
pipe, owner-only files and the process protections. The decision is
[ADR 0054](decisiones/0054-windows-port.md).

Milestone 1 made the crates build and their portable tests pass on Windows.
Until milestone 2 closes, `klav` refuses to run there unless
`KLAV_WINDOWS_PREVIEW=1`, and `klavd` refuses to serve: the file protections
and the transport are not all built yet. Use test data only.

## Files are written without protection

The libraries do not protect the files they write on Windows. In
`klav-client`, `home::create_private` and `home::set_mode` do nothing
outside Unix, so `write_private`, the secret key, `session.bin` and the
cache get the permissions they inherit. `klav-sdk` does the same for the
agent keys (`keystore.rs`) and the config (`config.rs`), whose
`check_private` checks also pass on any file, and `secret_file.rs` applies
`0o600` only on Unix.

Today only `klav` reaches these paths on Windows, and the
`KLAV_WINDOWS_PREVIEW` guard blocks it. Any new binary that links
`klav-client` or `klav-sdk` would write unprotected files on Windows.

The first step of milestone 2 (protection P2) is to make these functions
fail closed on non-Unix targets until owner-only access lists exist.

## Not on Windows

- `klav sandbox`, `klav proxy local`, `klav inject --fifo`
- the `klav-proxy` and `klav-forward` programs
- everything that needs `klavd`: it fails with "klavd is not available on
  Windows yet"

## Client settings, skills and the extension host

Only the file writes that call `Target::refusal` (`clients/files.rs`) are
refused on Windows: it fails closed there because file ownership is not
checked yet. Three things are not covered, and milestone 1 does not change
them:

- `klav client` and `klav skill` keep their own Windows behaviour. The
  Claude CLI write path (`Writer::ClaudeCli`) and `skill::write` do not go
  through `refusal()`, so they are not blocked by it.
- `clients::Env::from_env` and `extension.rs` still read `HOME`. In Git Bash
  `HOME` is set and in PowerShell it usually is not, so the two shells can
  disagree there. Milestone 4 moves them to the user profile.
- `klav extension install-host` writes a `/bin/sh` wrapper and Unix browser
  paths, which is useless on Windows. Milestone 3 handles it.

## Line endings

`.gitattributes` makes every checked-in text file LF in every working tree,
and marks the files whose exact bytes are signed or checked
(`deploy/nitro/manifests/*`, `docs/vectores/**`) as `-text`, so Git never
converts them. Without it, a Windows checkout with `core.autocrlf=true`
turns the signed manifests into CRLF and their signatures stop verifying.

## Tests that run only on Unix

| Test or module | Why |
|---|---|
| `klav-sdk` `secret_file::tests` | file modes, symlinks and hard-link errors |
| `klav-sdk` `config::tests::a_config_others_can_change_is_refused` | it checks Unix file modes |
| `klav-cli` `clients::files::tests::links_are_followed_and_dangling_ones_refused` | symlinks |
| `klav-cli` `clients::tests::system_directories_on_path_are_read_under_the_root` | it sets Unix executable bits and reads a Unix `PATH` |
| `klav-cli` `commands::env::tests::scan_never_follows_links_or_takes_directories` | symlinks |
| `klav-cli` `project::tests::files_cannot_leave_the_project_through_a_link` | symlinks |
| `klav-cli` `commands::inject` tests | they exercise the named-pipe and file-cleanup paths, which are Unix-only for now |
| `klav-daemon` `server::socket_tests` | the Unix socket's file: staging name, mode, inode. The pipe's equivalents are `tests/pipe.rs` and `klav-touchid` `windows::pipe` |
| `klav-daemon` `peer::tests` | `/proc`, forked peers and Unix sockets. The Windows peer is only the user's SID (ADR 0054, R6) |
| `klav-daemon` `tests/socket.rs` | `UnixStream` and the socket's and folder's modes. Twins: `tests/pipe.rs` (one instance per home, shutdown, owner-only pipe) and `klav-touchid` `windows::files` |
| `klav-daemon` `tests/browser.rs` | the fake extension is a raw `UnixStream`. The same exchange runs on Windows in `server::gate_tests` (`Ext`, through `transport`) |
| `klav-daemon` `tests/presence.rs` `a_socket_renamed_and_replaced_stops_klavd` | it swaps the socket's file for another socket. On Windows "still ours" is "the home and `klavd.lock` exist" (R8), tested in `tests/pipe.rs` |
| `klav-daemon` `tests/borrar_cuenta.rs`, the `0600` assertion | a Unix mode. The file is created owner-only by `klav-client`, tested there |
| `klav-daemon` `tests/native_host.rs` `the_host_bridges_the_extension_to_klavd` | the host starts `klavd` on demand and `spawn_daemon` does not on Windows yet (browsers and the native host are a later milestone) |
| `klav-cli` integration tests | they need `klavd`, which does not serve on Windows yet |

Some tests that do run on Windows skip their file-mode assertions there
(`0o600` and `0o700` checks): Windows has no such modes yet.

## Known gaps in the tests

The test servers of `klav-client` (shared with `klav-sdk` and `klav-proxy`)
and `klav-daemon` (`tests/common/mod.rs`) write their config with TOML
literal strings and a `sqlite:///C:/dir/file.db` URL on Windows, and the
tests that open the database themselves ask the helper
(`ServerProcess::database_url`). They run on Windows. The helpers of
`klav-server`, `klav-ffi` and `klav-cli` still write `sqlite://<path>`, which
Windows parses as a host and a port (and in double-quoted TOML `\` is an
escape), so their integration tests do not run there yet. The library tests
use `db::sqlite_url`. The test server cannot be stopped with `SIGTERM` on
Windows: the helpers kill it by its `Child`. `ServerProcess::freeze`
(`SIGSTOP`) is Unix only.

`sqlite_url` is not verified with non-ASCII paths, for example a profile
named `José`: no test checks it.

## What CI does not cover

The Windows CI job (`.github/workflows/windows-port.yml`) checks and lints
the crates of milestone 2, runs their library tests (`klav-touchid` included)
and the integration tests of `klav-daemon`, `klav-client` and `klav-sdk`
against a real `klav-server`. It does not run the integration tests of
`klav-cli`, `klav-ffi`, `klav-server` and `klav-proxy`. It compiles
`klav-forward` as a dependency of `klav-sdk`, but it does not run its tests.

This fork's CI does not build macOS. Code gated on `unix` is compiled only
on Linux, and code gated on `target_os = "macos"` is not compiled at all, so
a macOS-only break would not show here.
