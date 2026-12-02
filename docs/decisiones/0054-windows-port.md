# 0054 · Windows port: a named pipe for `klavd`, owner-only files from their first instant, process protections, and the `unsafe` in `klav-touchid/src/windows`

- Status: accepted in the fork (2026-12-01). Not proposed upstream yet: the project's contribution guide asks for the idea to be accepted in the Discussions before a new platform is sent.
- Date: 2026-12-01
- Builds on and does not replace: [ADR 0012](0012-daemon-klavd.md) (`klavd`), [ADR 0013](0013-touch-id-secure-enclave.md) (the platform shim crate and its `unsafe`), [ADR 0041](0041-presence-for-values-and-the-inject-card.md) (the password before a value, and the terminal prompt).

## Context

Klav supports Unix only: macOS (the app and Touch ID) and Linux. `klavd` listens on a Unix socket, the files with secrets are protected with Unix modes (`0o600`, `0o700`), and the clients identify who connects with `SO_PEERCRED`, `LOCAL_PEERPID` and `/proc`. None of that exists on Windows. Milestone 1 of this fork made the portable crates build and pass their tests on Windows, and made `klav` and `klavd` refuse to run there, because nothing protects the files or the transport yet.

This ADR is the decision for milestone 2: `klavd` serves on Windows, `klav` asks for the master password in the console, and every file with a secret is created protected. The approved design is the fork's spec (sections 4.1 and 5, protections P1 to P11); the numbers and rulings below come from measuring each Win32 piece on Windows 11 (build 26200, a non-elevated administrator account) before porting it.

The goal is to use Klav on one's own Windows PC. Nothing here changes the cryptography, the protocol or the server.

## Decision

### 1. Transport: a named pipe

`klavd` listens on a named pipe. Two alternatives were rejected: Unix sockets on Windows (tokio and the rest of the stack do not support them) and TCP on loopback (any local user, and any program of the same user, could try to connect, and there is no peer identity to check).

The pipe follows five rules (spec section 4.1):

1. **Explicit access for the user only.** The default access list of a named pipe lets any local user read it. Every instance is created with a security descriptor that gives access to the user's SID alone.
2. **No remote clients.** `PIPE_REJECT_REMOTE_CLIENTS` on every instance.
3. **First instance required.** `klavd` does not start if the name is already taken (`first_pipe_instance`). The next instance is always created before the current one is served. Another program of the same user can still add instances to a name later, because the access list only keeps other users out; rule 5 is the defence against that.
4. **A name that cannot collide.** `\\.\pipe\klav-<SID>-<hash>`, where the hash is FNV-1a 64 over the canonical `KLAV_HOME` (lowercase, without `\\?\`, without a trailing separator), written inline: not `DefaultHasher` (not stable across versions) and not `sha2` (no crypto outside `klav-core`). Two Klav folders get two pipes.
5. **Both ends check each other.**
   - `klavd` (R6): on accept, once, in a synchronous function with no `await`, it calls `ImpersonateNamedPipeClient`, then `OpenThreadToken` with `OpenAsSelf`, reads the `TokenUser`, and calls `RevertToSelf`. If any step fails, the connection is closed (fail closed). The client's PID is only a hint to find the program's path (the `Source`); it is never the proof of identity. On Windows the `Identity` of a connection is `Unknown`, so there is one password window per connection.
   - The client (R7, R13): it connects with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, reads the server's SID and image path, and checks that the SID is its own and that the image is `klavd.exe` next to its own executable, **before it sends anything**. For tests, whose binaries have no `klavd.exe` beside them, `klav_daemon::client::set_expected_server(path)` stores a path in a `OnceLock` of the process itself; another program cannot call it, and whoever runs code inside `klav` already controls that process.

R8: Unix compares inodes to know that the socket on disk is still the one `klavd` bound (`still_ours`). Windows has no equivalent. There, "still ours" means that the Klav folder and `klavd.lock` still exist. The listening instance is lost only through an `accept` error, which stops the daemon. A home deleted while `klavd` runs is noticed within one watch cycle (2 s).

### 2. `unsafe` lives in `klav-touchid/src/windows`

[ADR 0013](0013-touch-id-secure-enclave.md) made `klav-touchid` the only platform shim of the workspace, and the only crate besides `klav-ffi` where `unsafe` is allowed. The crate's name is historical (it started as the Touch ID shim). Windows code goes there, in `crates/klav-touchid/src/windows/`, behind `#[cfg(windows)]`; `lib.rs` allows `unsafe_code` with `#![cfg_attr(any(klav_se_shim, windows), allow(unsafe_code))]`. Every `unsafe` block carries a `// SAFETY:` comment (the crate's `undocumented_unsafe_blocks = deny` already enforces it). Everywhere else `unsafe_code = "forbid"` stays, and the rest of the workspace calls this module through small safe functions.

**Why `windows-sys` and not `windows`.** `windows-sys` 0.61.2 is already in `Cargo.lock` (tokio depends on it), so no new crate and no new version enters the build. It is plain declarations, with no runtime and no wrapper types, which is what a shim that builds its own safe API wants. The `windows` crate would add `windows-core` and friends for wrappers this code would not use. `cargo deny check` must keep showing no second version of `windows-sys` (`multiple-versions = "warn"` only warns, so a new warning is reviewed). tokio is added to `klav-touchid` for Windows only, to build the named pipe types.

**Win32 functions used**, by area (the exact feature list of `windows-sys` is in `crates/klav-touchid/Cargo.toml`):

- Security descriptors and SIDs: `GetTokenInformation`, `SetTokenInformation`, `OpenProcessToken`, `OpenThreadToken`, `IsValidSid`, `GetLengthSid`, `CopySid`, `EqualSid`, `ConvertSidToStringSidW`, `ConvertStringSidToSidW`, `ConvertStringSecurityDescriptorToSecurityDescriptorW`, `GetSecurityDescriptorDacl`, `GetSecurityDescriptorControl`, `GetAclInformation`, `GetAce`, `LocalFree`.
- Files and folders: `CreateFileW` and `CreateDirectoryW` with a `SECURITY_ATTRIBUTES` (the access list is applied by the call that creates), `GetNamedSecurityInfoW`, `SetNamedSecurityInfoW`, `GetSecurityInfo`, `GetVolumePathNameW`, `GetVolumeInformationW` (to refuse a volume with no access lists).
- Pipe and peer: `ImpersonateNamedPipeClient`, `RevertToSelf`, `GetNamedPipeClientProcessId`, `GetNamedPipeServerProcessId`, `OpenProcess`, `QueryFullProcessImageNameW`, `GetCurrentProcess`, `GetCurrentThread`.
- Process protection: `SetSecurityInfo`, `SetTokenInformation(TokenDefaultDacl)`, `CreateToolhelp32Snapshot`, `Thread32First`, `Thread32Next`, `OpenThread`, `SetErrorMode`, `WerAddExcludedApplication`, `WerSetFlags`.
- Clocks and screen lock: `QueryInterruptTime`, `QueryUnbiasedInterruptTime`, `WTSQuerySessionInformationW`, `WTSFreeMemory`, `OpenInputDesktop`, `CloseDesktop`.
- Console prompt: `CreateFileW` on `CONIN$` and `CONOUT$`, `GetConsoleMode`, `SetConsoleMode`, `FlushConsoleInputBuffer`, `ReadConsoleW`, `WriteConsoleW`, `GetConsoleWindow`.

### 3. Protections P1 to P11

Rule for all of them: if a protection cannot be applied or checked, `klavd` does not start and says why, and a function that cannot protect a file returns an error, never `Ok` on an unprotected file. All of them are built in milestone 2; the status column says how each is checked.

| # | Protection | On Windows | Check |
|---|---|---|---|
| P1 | Who talks to `klavd` | Section 1. The pipe's access list, first instance required, the peer SID on accept, and the client's check of the server before it sends | Automatic: another user and a fake server are refused |
| P2 | Files with secrets | State in `%LOCALAPPDATA%\klav` or `KLAV_HOME`. One allow entry for the user, a protected access list, applied **by the call that creates** the file or folder, never afterwards. Also outside that folder | Automatic: read the access list of each kind of file |
| P3 | The agents' key and pinned identity | Same access lists, checked on load (`klav-sdk` `keystore.rs` and `config.rs`, which did nothing outside Unix) | Automatic: a file with open access is refused |
| P4 | The emergency kit | Same access list, from creation (`klav-client` `kit.rs`) | Automatic |
| P5 | Injected files | Deleted on exit, on Ctrl+C and when the console closes (Windows gives a few seconds). If the process is killed, or the session is closed or the PC is shut down (console programs do not get that notice), the files stay on disk, as on Linux: a new write to the same path refuses because the file exists, and Klav names any `.klav-tmp` left beside it | Automatic and manual |
| P6 | `klavd`'s memory | The process access list allows `0x101401` (limited query, query, synchronize, terminate) plus OWNER RIGHTS with only `READ_CONTROL`, so the owner cannot give itself access again; the token's default access list and every existing thread get the same protection; `klavd.exe` is excluded from error reports | Manual: try to read it, dump it and change its permissions |
| P7 | Who connects | The path of the program that connects, found from the PID after the SID is proven, accepting names with `.exe`. Without it the extension would get revocation notices that are not its own | Automatic |
| P8 | Password before a value | One password window per connection (code that already exists) | Automatic and manual |
| P9 | Screen lock | Two signals, the WTS session state and `OpenInputDesktop`, read inline in the 2 s watch cycle. The main defence | Manual: Win+L |
| P10 | Lock on suspend | `QueryInterruptTime` (counts the suspension) against `QueryUnbiasedInterruptTime` (does not) feed the `slept()` that already exists | Manual M1: suspend for a minute |
| P11 | Prompt in a terminal | Asks only if `CONIN$` and `CONOUT$` open, `GetConsoleMode` works **and `GetConsoleWindow()` is not null**; otherwise it ends with the "no terminal" error | Manual in Windows Terminal, conhost, the VS Code terminal, Git Bash and the Claude Code tool console, which must end, not hang |

Two rows differ from the first version of the spec because of what the measurements showed:

- **P6** gave no mask and said the OWNER RIGHTS entry was still to verify. The mask is `0x101401` (R3: `0x101001` makes `taskkill /F` and `Stop-Process` fail, and `PROCESS_QUERY_INFORMATION` does not give memory reads, so `VM_READ` stays denied). The default access list of the token and of the threads is part of it (R4: with only the process list, another program of the same user can open `klavd`'s threads with `GET_CONTEXT` and `SET_CONTEXT`). Microsoft's documentation says an entry for the OWNER RIGHTS SID makes the system ignore the owner's implicit `READ_CONTROL` and `WRITE_DAC`, and a measurement confirmed it.
- **P11** said only `CONIN$` and `GetConsoleMode`. The console of Claude Code's tool opens `CONIN$` and then waits forever; `GetConsoleWindow()` is null there and not null in ConPTY (Windows Terminal, VS Code) and in mintty (R11).
- **P1** said "first instance required". It also records that a program of the same user can add instances to the name, and that the client's check (R7) is the defence.

**Other measured decisions** that shape the code:

- R1: the owner accepted for a protected file is the user's SID or the process token's `TokenOwner`. Elevated, the owner is Administrators; mixing elevated and normal runs rejects files with an error that says how to fix it. Do not mix them.
- R2: `write_atomic` replaces with `std::fs::rename`, retried up to 10 times, 100 ms apart, on errors 5, 32 and 33. `MoveFileExW(REPLACE_EXISTING)` was measured to fail with access denied when a reader has the target open, even with delete sharing. If every try fails, the previous file stays whole.
- R5: `klavd.exe` is added to the error-reporting exclusions at each start (idempotent) and not removed on exit, and `SetErrorMode` and `WerSetFlags` are set. No exception filter and no `panic = "abort"`: `abort()` and out-of-memory leave through fast-fail (`0xC0000409`) and skip every one of those defences.
- R9: on Windows 11 with modern standby (S0 low power idle), nothing proves yet that the unbiased clock stops during sleep.
- R10: an unknown screen-lock state returns `false` and is logged. Returning `true` on an error would lock the vault every cycle; the suspend and idle defences stay.
- R12: a `KLAV_HOME` on a volume with no access lists (FAT, exFAT), or with a path of more than about 240 characters, makes `klavd` and `klav` refuse with a clear error. The raw calls take no `\\?\` prefix and `create_dir_all` would first make the parents with the default list.
- Mode bits: a Unix mode requested from `set_mode` means "private" when `mode & 0o077 == 0`, and then on Windows it is "the user only". A mode with group or other bits (0o640, 0o644, 0o755) asks for a shared file, which is not a secret, and on Windows it keeps the inherited access list.

### 4. What the seam in `klavd` is

`crates/klav-daemon/src/server.rs` (about 6.8 thousand lines) is split first with a seam, `server/platform/{unix,windows}.rs`, that holds how the daemon listens, who may connect, who connected and which clocks tell a sleep. The first step moves the Unix code unchanged and is checked by the Linux CI before the Windows half is written, so upstream behaviour does not change.

### 5. How `klav` starts `klavd`

Decided by Ernesto on 2026-12-02, in milestone 2 (it was left for the browsers' milestone before). `spawn_daemon` starts only the `klavd.exe` in the same folder as the running program, never one found in `PATH`: it is the image the client then accepts (R7, R13). The creation flags are `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB`; when the caller's job does not allow breaking away the call fails with access denied, and it is retried without `CREATE_BREAKAWAY_FROM_JOB`. stdin and stdout are null, and stderr is `klavd.log`, created owner-only. The flags are safe Rust (`CommandExt::creation_flags`); the helper that also makes the caller's standard handles non-inheritable, so `klavd` does not keep the caller's stdin, stdout or stderr pipe open, is `klav-touchid` `windows::process::spawn_detached`. Other inheritable handles of the caller can still reach `klavd` (std starts children with handle inheritance on); restricting them needs `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` and is left out. R4 does not apply: the process that creates the child (and std's handles for it) is `klav`, not the restricted `klavd`.

Two gaps of the terminal were decided to stay for this milestone and are documented in `docs/windows-port.md`: the questions that still read through `rpassword` (`klav unlock`, `new_password`, `-s`) do not check for a console window (R11), and Ctrl+Break during a question leaves the console without echo.

## What this does not cover

- An administrator or SYSTEM can get past P2 and P6.
- An elevated process with `SeDebugPrivilege` can read `klavd`'s memory and threads whatever their access lists say. This is expected: administrators and SYSTEM are outside the model. The P6 tests drop the privilege from their own token first, because the CI runner is such an administrator.
- A program of the same user that can replace `klavd.exe` still passes the client's check (spec 4.1). This is the same limit as on Linux and macOS: a malicious program running as the user is the boundary.
- Memory can reach the paging file or the hibernation file. BitLocker is advised.
- Error reporting: WER is turned off on the test machine, so it was not verified that the exclusion prevents a dump. A manual test on a machine with WER on is pending.
- Side effect of P6 (R4): once `klavd` is protected, objects it creates without an explicit security descriptor are closed to its user too. Anonymous pipes (`Stdio::piped()`) fail with error 5, and processes it starts cannot be opened by the user. `klavd` starts no piped subprocess; a change that needs one creates the pipes with explicit security attributes.
- Suspension on modern standby is not verified until the manual test M1 (R9). If M1 shows a difference of zero, milestone 2 is not closed: a suspend notification (`PowerRegisterSuspendResumeNotification`) is added first.
- Fast-fail exits (`abort`, out of memory) and a forced kill do not run cleanup; injected files stay; a new write to the same path refuses because the file exists.
- The Windows clipboard history (Win+V) keeps what the extension copies (P12). Milestone 2 does not touch it.
- Runs mixing an elevated and a normal terminal (R1), long paths (R12), and volumes without access lists.
- Anything a sandbox account (for example `CodexSandboxUsers`) needs: an injected file in another user's folder is not supported, because the file is only the user's.

## What changes for upstream

Outside `cfg(windows)`, only two things:

- The seam `server/platform` in `klav-daemon`, with the Unix code moved without changes.
- The functions `create_private_keep` and `create_private_new` in `klav-client/src/home.rs`, which on Unix are the same `OpenOptions` calls that were inline in `home.rs`, `server.rs` and `kit.rs`.

Everything else is new code behind `#[cfg(windows)]`, or Windows branches of `cfg(unix)` / `cfg(windows)` pairs.

## Consequences

- `unsafe` grows in `klav-touchid`, and nowhere else. Each block has its `SAFETY` comment, and each protection has a Windows test, as the Unix ones have (a test only for Unix is marked `#[cfg(unix)]` with the reason, and is never deleted).
- A second platform now needs the CI of the fork (`windows-latest` and `ubuntu-latest`) as a gate; macOS is not built there, so a macOS-only break would not show.
- The Windows daemon asks for the password on every connection, since there is no peer identity to remember.
- Some residual risks stay documented instead of closed: the replacement of `klavd.exe`, WER and modern standby are only closed by the manual tests of milestone 2.

## Not verified

- Elevated runs (R1).
- WER with reporting on (R5), and the suspension clock on modern standby (R9).
- P6 from outside the tests: `taskkill /F` is tested, but Task Manager "End task", `Stop-Process` and `Get-Process` are the manual tests M4 and M5; the WER dump is M9 (on a machine with WER on). CI runs as an elevated administrator with `SeDebugPrivilege`, so the P6 tests drop that privilege first; an administrator who keeps it gets past P6, as stated above.
- That `klavd` outlives the closing of each terminal's window (section 5): CI only checks that another program starts it detached; the window is the manual test M10. A terminal whose job refuses breaking away and ends with its window would end `klavd` too.
- Whether a real terminal ever returns a null `GetConsoleWindow()` (R11); if one does, the prompt gets a read timeout instead.
- A Windows version that requires reading before identifying the client (R6). On such a version every client would be refused, which fails closed; the fix is to move the admission after the first line.
- Edge, Brave and Firefox, and everything outside the terminal and the daemon: later milestones.
