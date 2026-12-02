# Windows port

## Status

Milestone 2 (the engine and the terminal) is built: `klavd` serves on a
named pipe that only your user can open, `klav` starts it and asks for the
master password on the console, and the files that hold secrets are
owner-only from the call that creates them. The decision and its rulings
(R1 to R14) are [ADR 0054](decisiones/0054-windows-port.md).

The milestone closes when the manual tests M1 to M10 of
[`windows-hito2-manual.md`](windows-hito2-manual.md) pass on a real Windows
desktop and their results are in the milestone ledger. Until then, use test
data only.

Still to come: the browsers and the native messaging host (milestone 3),
the installer, and the agents' client settings (milestone 4).

## What protects what

| # | What | On Windows | Automatic check |
|---|---|---|---|
| P1 | Who talks to `klavd` | Pipe `\\.\pipe\klav-<SID>-<hash of KLAV_HOME>`, with an access list for your user only and the first instance required; the client's SID is read once on accept; the client checks the server (same SID, `klavd.exe` next to itself) before it sends anything (R6, R7) | `klav-daemon` `tests/pipe.rs`, `klav-touchid` `windows::pipe` and `windows::peer` |
| P2 | Files with secrets | One allow entry for your user, protected access list, set by `CreateFileW` / `CreateDirectoryW` itself; a volume without access lists (FAT, exFAT) and paths over about 240 characters are refused (R12) | `klav-touchid` `windows::files`, `klav-client` `home` |
| P3 | Agent keys and pinned identity | Same access lists, checked on load | `klav-sdk` `keystore` and `config` |
| P4 | Emergency kit | Same access list, from creation | `klav-client` `kit` |
| P5 | Injected files | Born owner-only, removed when `--ttl` ends, on Ctrl+C and when the console closes; a kill, a logoff or a shutdown leaves them, and the next write to that path refuses until it is removed (or `--force`) and names any `.klav-tmp` left beside it | `klav-cli` `secret_files::tests`, `klav-sdk` `secret_file::windows_tests`; manual M8 |
| P6 | `klavd`'s memory | Process access list `0x101401` plus OWNER RIGHTS with `READ_CONTROL` only, the token's default access list and every thread; `klavd.exe` excluded from error reports (R3, R4, R5) | `klav-touchid` `windows::protect`, `tests/pipe.rs` `klavd_restricts_its_own_process`; manual M4, M5, M9 |
| P7 | Which program connected | The program's path from its PID, after its SID is proven | `klav-daemon` `prompt` tests |
| P8 | Password before a value | One password window per connection (`Identity::Unknown`) | `klav-daemon` `server::gate_tests` |
| P9 | Screen lock | WTS session state and `OpenInputDesktop`, every 2 s (R10) | manual M2 |
| P10 | Sleep | `QueryInterruptTime` against `QueryUnbiasedInterruptTime` (R9) | manual M1 |
| P11 | Password on a terminal | Asked only on `CONIN$` / `CONOUT$` of a console that has a window (R11); see the known gaps | `klav-touchid` `windows::console`; manual M6, M7 |

## Starting `klavd`

`klav unlock` (and `klav-native-host`, and the account deletion when Touch
ID would be asked) start `klavd` when none serves the home. On Windows:

- Only `klavd.exe` in the same folder as the running program is started,
  never one found in `PATH`. It is the image the client then accepts (R7).
- It gets no console (`DETACHED_PROCESS`), its own process group
  (`CREATE_NEW_PROCESS_GROUP`) and, if the caller's job allows it, leaves
  that job (`CREATE_BREAKAWAY_FROM_JOB`). A job that does not allow it
  refuses with access denied, and `klavd` is then started inside the job: a
  terminal that ends its whole job when its window closes would then end
  `klavd` too. Manual test M10 checks it.
- stdin and stdout are null and stderr goes to `KLAV_HOME\klavd.log`,
  created owner-only. The caller's own standard handles are made
  non-inheritable first, so `klavd` does not keep open the stdin, stdout or
  stderr pipe of whoever started it (`klav ... | more`, a browser, an
  agent's tool). Any other inheritable handle the caller holds (one it
  inherited itself, say) can still reach `klavd`; closing that needs
  `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` and is not done.
- Restricting `klavd` (P6) stops it from creating anonymous pipes (R4).
  That does not matter here: the process that starts `klavd` is `klav`.

Automatic check: `klav-daemon` `tests/native_host.rs`
`the_host_bridges_the_extension_to_klavd`, where `klav-native-host.exe`
starts the `klavd.exe` next to it. It runs the same `spawn_daemon` that
`klav` uses; `klav unlock` itself is checked by hand (M10), because the
integration tests of `klav-cli` do not run on Windows yet.

## Not on Windows

- `klav sandbox`, `klav proxy local`, `klav inject --fifo`
- the `klav-proxy` and `klav-forward` programs
- the browsers: `klav extension install-host` writes a `/bin/sh` wrapper and
  Unix browser paths (milestone 3)

## Client settings, skills and the extension host

Only the file writes that call `Target::refusal` (`clients/files.rs`) are
refused on Windows: it fails closed there because the owner of a client's
settings file is not checked yet. Milestone 4 handles it. Not covered:

- `klav client` and `klav skill` keep their own Windows behaviour. The
  Claude CLI write path (`Writer::ClaudeCli`) and `skill::write` do not go
  through `refusal()`, so they are not blocked by it.
- `clients::Env::from_env` and `extension.rs` still read `HOME`. In Git Bash
  `HOME` is set and in PowerShell it usually is not, so the two shells can
  disagree there. Milestone 4 moves them to the user profile.
- `user_can_write` (always true), `is_executable` (it needs an extension)
  and `home_for_entry` (a plain path comparison) are simplified on Windows
  (milestone 4).

## Known gaps

Decided on 2026-12-02 not to fix in milestone 2:

- **P11 does not cover every question.** Only the master password question
  of the presence gate (`klav-cli` `presence.rs`) goes through the console
  check of R11. `klav unlock` without `--password-stdin`, the new password
  of `new_password` and the `-s` prompts read through `rpassword`
  (`input.rs` `prompt_hidden`), which only checks that stdin or stderr is a
  terminal. In a console with no window (the console of an agent's tool)
  such a question can wait for ever instead of ending with "no terminal".
  Give the password with `--password-stdin` there.
- **Ctrl+Break at a question leaves the console without echo.** In the
  console question of R11, Ctrl+C is read as a character and the console
  mode is restored; Ctrl+Break ends `klav` without restoring it. The
  `rpassword` prompts were not measured. Close that tab or window and open a
  new one.

## Residual risks

- An administrator, SYSTEM or any process with `SeDebugPrivilege` gets past
  P2 and P6. The CI runner is such an administrator (see below).
- A program of your own user that can replace `klavd.exe` passes the
  client's check, as on Linux and macOS.
- Memory can reach the paging file or the hibernation file. BitLocker is
  advised.
- Error reporting (WER) with reporting on is not verified to write no dump
  of `klavd` (manual M9). `abort()` and out of memory leave through
  fast-fail and skip every defence but the exclusion by name.
- The Windows clipboard history (Win+V) keeps what is copied (P12, not in
  this milestone).
- Do not mix elevated and normal terminals on the same `KLAV_HOME`: elevated,
  files are owned by Administrators and a normal run refuses them with an
  error that says how to fix it (R1).
- Long paths (over about 240 characters) and volumes without access lists
  (FAT, exFAT, most network shares) are refused (R12).
- A forced kill, a logoff or a shutdown leaves injected files on disk (the
  console gets no notice it can act on in time). Nothing lists them later:
  a new write to the same path refuses because the file exists.
- Every connection asks for the password again (P8): there is no peer
  identity to remember across connections.

## Line endings

`.gitattributes` makes every checked-in text file LF in every working tree,
and marks the files whose exact bytes are signed or checked
(`deploy/nitro/manifests/*`, `docs/vectores/**`) as `-text`, so Git never
converts them. Without it, a Windows checkout with `core.autocrlf=true`
turns the signed manifests into CRLF and their signatures stop verifying.

## What the Windows CI job runs

`.github/workflows/windows-port.yml`, job `windows` on `windows-latest`:

- `cargo check` of `klav-core`, `klav-proto`, `klav-import`, `klav-client`,
  `klav-touchid`, `klav-daemon`, `klav-sdk`, `klav-cli` and `klav-server`;
- clippy with `-D warnings`: `--lib --bins` for `klav-core`, `klav-proto`,
  `klav-import`, `klav-cli` and `klav-server`, and `--all-targets` for
  `klav-client`, `klav-touchid`, `klav-daemon` and `klav-sdk`;
- the library tests of those crates, `klav-touchid` included (its Windows
  modules, the P6 probes among them);
- the unit tests of `klav` (`--bins`);
- `klav-daemon --test pipe` (`klavd` on its pipe: P1, P6, R8);
- the integration tests of `klav-daemon`, `klav-client` and `klav-sdk`
  against a real `klav-server`, `native_host.rs` among them (the detached
  start of `klavd`).

There is no `probe` feature: the P6 probes are ordinary tests
(`klav-touchid` `windows::protect::tests` and `tests/pipe.rs`
`klavd_restricts_its_own_process`).

What CI taught about the runner:

- It runs as an elevated administrator holding `SeDebugPrivilege`, which
  passes every access list P6 sets. The P6 tests drop that privilege from
  their own token first (`windows::protect::drop_debug_privilege`), or they
  would measure nothing.
- It runs as the built-in Administrator account, which SDDL prints as `LA`
  instead of `S-1-5-...-500`. Tests compare an access entry by its SID,
  never by the SDDL text.
- A thread the system creates after the token's default access list is set
  (a loader or thread-pool worker) gets exactly the expected entries but not
  the `SE_DACL_PROTECTED` flag. Threads are checked by their entries, without
  that flag (commit `e5edde1`); the process keeps the stricter check.

## Tests that run only on Unix

| Test or module | Why |
|---|---|
| `klav-sdk` `secret_file::tests` | file modes, symlinks and hard-link errors. Windows has `secret_file::windows_tests` |
| `klav-sdk` `config::tests::a_config_others_can_change_is_refused` | Unix file modes; the Windows check is in `klav-touchid` `windows::files` |
| `klav-cli` `clients::files::tests::links_are_followed_and_dangling_ones_refused` | symlinks |
| `klav-cli` `clients::tests::system_directories_on_path_are_read_under_the_root` | Unix executable bits and a Unix `PATH` |
| `klav-cli` `commands::env::tests::scan_never_follows_links_or_takes_directories` | symlinks |
| `klav-cli` `project::tests::files_cannot_leave_the_project_through_a_link` | symlinks |
| `klav-cli` `commands::inject` tests | named pipes (`--fifo`) and Unix signals |
| `klav-daemon` `server::socket_tests` | the Unix socket's file: staging name, mode, inode. Twins: `tests/pipe.rs` and `klav-touchid` `windows::pipe` |
| `klav-daemon` `peer::tests` | `/proc`, forked peers and Unix sockets. The Windows peer is only the user's SID (R6) |
| `klav-daemon` `prompt` `the_source_comes_from_the_executable_path` | Unix paths and macOS bundles; twin `the_source_comes_from_a_windows_path` |
| `klav-daemon` `tests/socket.rs` | `UnixStream` and the socket's and folder's modes. Twins: `tests/pipe.rs` and `klav-touchid` `windows::files` |
| `klav-daemon` `tests/browser.rs` | the fake extension is a raw `UnixStream`. The same exchange runs on Windows in `server::gate_tests` |
| `klav-daemon` `tests/presence.rs` `a_socket_renamed_and_replaced_stops_klavd` | it swaps the socket's file. On Windows "still ours" is "the home and `klavd.lock` exist" (R8), tested in `tests/pipe.rs` |
| `klav-daemon` `tests/borrar_cuenta.rs`, the `0600` assertion | a Unix mode; the file is created owner-only by `klav-client`, tested there |
| `klav-touchid` `tests/enclave.rs` `device_names_from_concurrent_calls_never_mix` | the macOS Secure Enclave shim |
| `klav-cli` integration tests | their helpers use Unix sockets and modes, and write `sqlite://<path>` (see below), so they do not build on Windows yet |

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

The Windows CI job does not run the integration tests of `klav-cli`,
`klav-ffi`, `klav-server` and `klav-proxy`. It compiles `klav-forward` as a
dependency of `klav-sdk`, but it neither tests nor lints it on its own.
Nothing in CI types on a real keyboard, locks a screen, sleeps the machine
or closes a terminal window: those are the manual tests.

This fork's CI does not build macOS. Code gated on `unix` is compiled only
on Linux, and code gated on `target_os = "macos"` is not compiled at all, so
a macOS-only break would not show here.
