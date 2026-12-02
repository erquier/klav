//! Named pipe transport for `klavd` and its clients (ADR 0054, P1).
//!
//! Owner-only DACL, no remote clients, first instance required, next instance
//! created before the current connection is served, name derived from the user
//! SID and the Klav folder, client identity checks by the server and server
//! identity checks by the client (see `peer`).

use std::io;
use std::path::Path;
use std::ptr::null_mut;
use std::time::{Duration, Instant};

use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, PipeMode, ServerOptions,
};
use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;

use super::peer::current_user_sid_string;
use super::security::LocalGuard;

/// How long `connect` keeps retrying while every instance is busy.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Pause between retries on `ERROR_PIPE_BUSY`.
const BUSY_RETRY: Duration = Duration::from_millis(10);

const FNV64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV64_PRIME: u64 = 0x0000_0100_0000_01b3;

/// FNV-1a, 64 bit, written out inline so the pipe name never depends on a
/// Rust version or a hashing crate.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(FNV64_OFFSET_BASIS, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(FNV64_PRIME)
    })
}

/// Canonical form of the Klav folder that gets hashed: `to_lowercase()` on the
/// (lossy) UTF-8 `String`, then the `\\?\` prefix removed, then trailing `\`
/// and `/` removed. Pure: no filesystem access, no `canonicalize`; separators
/// inside the path are left as given.
fn canonical_home(home: &Path) -> String {
    let lower = home.to_string_lossy().to_lowercase();
    let without_prefix = lower.strip_prefix(r"\\?\").unwrap_or(&lower);
    without_prefix.trim_end_matches(['\\', '/']).to_owned()
}

/// `\\.\pipe\klav-<sid>-<hash>`, `hash` = FNV-1a 64 of the canonical folder
/// path as 16 lowercase hex digits. Pure and deterministic.
pub fn pipe_name(user_sid: &str, home: &Path) -> String {
    let hash = fnv1a64(canonical_home(home).as_bytes());
    format!(r"\\.\pipe\klav-{user_sid}-{hash:016x}")
}

fn is_os_error(err: &io::Error, code: u32) -> bool {
    i32::try_from(code).is_ok_and(|c| err.raw_os_error() == Some(c))
}

/// Builder for one pipe instance. `first` marks the instance that must create
/// the pipe (`FILE_FLAG_FIRST_PIPE_INSTANCE`: fails if the name is taken).
fn server_options(first: bool) -> ServerOptions {
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true)
        .access_inbound(true)
        .access_outbound(true)
        .pipe_mode(PipeMode::Byte);
    options
}

/// Client builder: identification level only, so a fake server can learn who
/// we are but can never act as us. `SECURITY_SQOS_PRESENT` is OR-ed in by the
/// setter itself.
fn client_options() -> ClientOptions {
    let mut options = ClientOptions::new();
    options.security_qos_flags(SECURITY_IDENTIFICATION);
    options
}

/// SECURITY_ATTRIBUTES whose descriptor grants the given user (and nobody
/// else) full access, with a protected DACL.
struct OwnerOnlySecurity {
    /// Keeps the `LocalAlloc` block the attributes point at alive.
    _descriptor: LocalGuard,
    attributes: SECURITY_ATTRIBUTES,
}

impl OwnerOnlySecurity {
    fn new(user_sid: &str) -> io::Result<Self> {
        // The SID goes into an SDDL string: accept nothing but SID syntax.
        let sid_ok = user_sid.starts_with("S-")
            && user_sid
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S');
        if !sid_ok {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "user SID string is not valid SID syntax",
            ));
        }
        let sddl: Vec<u16> = format!("D:P(A;;GA;;;{user_sid})")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `sddl` is NUL-terminated and outlives the call; `descriptor`
        // is a valid out pointer; the size out parameter may be null.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // On success the descriptor is a LocalAlloc block owned by us.
        let descriptor = LocalGuard(descriptor);
        let length = u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: length,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        Ok(Self {
            _descriptor: descriptor,
            attributes,
        })
    }
}

/// Creates one pipe instance with the owner-only DACL. Sync on purpose: the
/// raw descriptor pointer never lives across an await, so futures that call
/// this stay `Send`.
fn create_instance(name: &str, user_sid: &str, first: bool) -> io::Result<NamedPipeServer> {
    let mut security = OwnerOnlySecurity::new(user_sid)?;
    let options = server_options(first);
    // SAFETY: `security.attributes` is a fully initialised SECURITY_ATTRIBUTES
    // whose descriptor is kept alive by `security._descriptor` until the end of
    // this function, and CreateNamedPipeW copies what it needs during the call.
    let server = unsafe {
        options.create_with_security_attributes_raw(
            name,
            std::ptr::from_mut(&mut security.attributes).cast(),
        )
    };
    drop(security);
    server
}

/// The listening side of the daemon's pipe.
pub struct PipeServer {
    name: String,
    user_sid: String,
    /// The instance a client can connect to right now. `None` after a failure
    /// that could have let the name be taken: the server is then dead.
    listening: Option<NamedPipeServer>,
}

impl PipeServer {
    /// First instance (`first_pipe_instance(true)`, `reject_remote_clients(true)`,
    /// explicit owner-only DACL). Err if the name is already taken (observed:
    /// `ERROR_ACCESS_DENIED`, 5). Must be called inside a tokio runtime.
    pub fn bind(name: &str) -> io::Result<PipeServer> {
        let user_sid = current_user_sid_string()?;
        let first = create_instance(name, &user_sid, true)?;
        Ok(PipeServer {
            name: name.to_owned(),
            user_sid,
            listening: Some(first),
        })
    }

    /// Waits for a client, then immediately creates the NEXT instance, then
    /// returns the connected end. If creating the next instance fails the
    /// connected end is dropped, the server stays dead (fail closed: the name
    /// could be gone) and the caller must bind again.
    pub async fn accept(&mut self) -> io::Result<NamedPipeServer> {
        let listening = self
            .listening
            .as_ref()
            .ok_or_else(|| io::Error::other("pipe server has no listening instance"))?;
        listening.connect().await?;
        let connected = self
            .listening
            .take()
            .ok_or_else(|| io::Error::other("pipe server has no listening instance"))?;
        self.listening = Some(create_instance(&self.name, &self.user_sid, false)?);
        Ok(connected)
    }
}

/// Retries on `ERROR_PIPE_BUSY` (every 10 ms up to a 5 s timeout) and opens
/// with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`. Any other error,
/// `NotFound` (no daemon) included, is returned at once.
pub async fn connect(name: &str) -> io::Result<NamedPipeClient> {
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    loop {
        match client_options().open(name) {
            Ok(client) => return Ok(client),
            Err(err) if is_os_error(&err, ERROR_PIPE_BUSY) => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "every pipe instance stayed busy",
                    ));
                }
                tokio::time::sleep(BUSY_RETRY).await;
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::windows::io::AsRawHandle;

    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_CANNOT_IMPERSONATE, ERROR_NO_TOKEN, HANDLE,
    };
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce,
        GetSecurityDescriptorControl, RevertToSelf, SE_DACL_PROTECTED, TOKEN_QUERY,
    };
    use windows_sys::Win32::Storage::FileSystem::{SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT};
    use windows_sys::Win32::System::Pipes::{
        GetNamedPipeInfo, ImpersonateNamedPipeClient, PIPE_REJECT_REMOTE_CLIENTS, PIPE_SERVER_END,
    };
    use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    use super::*;
    use crate::windows::peer::{
        ServerIdentity, client_pid, client_user_sid, normalize_path, server_identity, verify_server,
    };
    use crate::windows::security::Sid;

    fn uniq(tag: &str) -> String {
        format!(r"\\.\pipe\klav-test-{tag}-{}", std::process::id())
    }

    /// Sends `line` and returns the server's reply, over a split client.
    async fn client_round_trip(client: NamedPipeClient, line: &str) -> io::Result<String> {
        let (read, mut write) = tokio::io::split(client);
        write.write_all(format!("{line}\n").as_bytes()).await?;
        let mut reply = String::new();
        BufReader::new(read).read_line(&mut reply).await?;
        Ok(reply)
    }

    /// Reads one line from the connection and answers `echo:<line>`.
    async fn serve_echo(conn: NamedPipeServer) -> io::Result<()> {
        let (read, mut write) = tokio::io::split(conn);
        let mut line = String::new();
        BufReader::new(read).read_line(&mut line).await?;
        write.write_all(format!("echo:{line}").as_bytes()).await?;
        write.flush().await
    }

    /// Accepts `count` connections, serving each in its own task.
    fn spawn_echo_server(
        mut server: PipeServer,
        count: usize,
    ) -> tokio::task::JoinHandle<io::Result<()>> {
        tokio::spawn(async move {
            let mut tasks = Vec::new();
            for _ in 0..count {
                let conn = server.accept().await?;
                tasks.push(tokio::spawn(serve_echo(conn)));
            }
            for task in tasks {
                task.await.map_err(io::Error::other)??;
            }
            Ok(())
        })
    }

    // ---- 9. name stability -------------------------------------------------

    #[test]
    fn fnv1a64_published_vectors() {
        assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(fnv1a64(b"foobar"), 0x8594_4171_f739_67e8);
    }

    #[test]
    fn pipe_name_golden_non_ascii() {
        // Hash computed independently (Python) over the UTF-8 bytes of
        // "c:\users\\u{f1}and\u{fa}\appdata\local\klav" (ñ = C3 B1, ú = C3 BA).
        let name = pipe_name(
            "S-1-5-21-1-2-3-1001",
            Path::new("C:\\Users\\\u{d1}and\u{fa}\\AppData\\Local\\klav"),
        );
        assert_eq!(name, r"\\.\pipe\klav-S-1-5-21-1-2-3-1001-32514a9e73bd1bd0");
        let canonical = canonical_home(Path::new(
            "C:\\Users\\\u{d1}and\u{fa}\\AppData\\Local\\klav",
        ));
        assert_eq!(
            canonical,
            "c:\\users\\\u{f1}and\u{fa}\\appdata\\local\\klav"
        );
        let bytes = canonical.as_bytes();
        assert!(
            bytes.windows(2).any(|w| w == [0xc3, 0xb1]),
            "n-tilde must be hashed as C3 B1"
        );
        assert!(
            bytes.windows(2).any(|w| w == [0xc3, 0xba]),
            "u-acute must be hashed as C3 BA"
        );
    }

    #[test]
    fn pipe_name_case_prefix_and_trailing_separators_do_not_matter() {
        let sid = "S-1-5-21-1-2-3-1001";
        let base = pipe_name(sid, Path::new(r"C:\Users\Ana\AppData\Local\Klav"));
        for variant in [
            r"c:\users\ana\appdata\local\klav",
            r"C:\USERS\ANA\APPDATA\LOCAL\KLAV",
            r"C:\Users\Ana\AppData\Local\Klav\",
            r"C:\Users\Ana\AppData\Local\Klav\\",
            r"C:\Users\Ana\AppData\Local\Klav/",
            r"\\?\C:\Users\Ana\AppData\Local\Klav",
            r"\\?\c:\users\ana\appdata\local\klav\",
        ] {
            assert_eq!(pipe_name(sid, Path::new(variant)), base, "{variant}");
        }
    }

    #[test]
    fn pipe_name_differs_per_folder_and_per_sid_and_is_short() {
        let sid = "S-1-5-21-1-2-3-1001";
        let a = pipe_name(sid, Path::new(r"C:\Users\Ana\klav"));
        let b = pipe_name(sid, Path::new(r"C:\Users\Ana\klav2"));
        let c = pipe_name("S-1-5-21-1-2-3-1002", Path::new(r"C:\Users\Ana\klav"));
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert!(a.starts_with(r"\\.\pipe\klav-S-1-5-21-1-2-3-1001-"));
        let hash = a.rsplit('-').next().unwrap_or_default();
        assert_eq!(hash.len(), 16);
        assert!(
            hash.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        // Pipe names are limited to 256 characters after `\\.\pipe\`, and a
        // real SID (up to 15 sub-authorities) still fits easily.
        let long_sid = format!("S-1-5-{}", ["4294967295"; 15].join("-"));
        let long = pipe_name(&long_sid, Path::new(&"x".repeat(5000)));
        assert!(long.len() < 256, "{}", long.len());
    }

    #[test]
    fn pipe_name_edge_cases_are_documented_behaviour() {
        let sid = "S-1-5-21-1-2-3-1001";
        // Drive root: the trailing separator is stripped, "c:" is hashed.
        assert_eq!(
            pipe_name(sid, Path::new(r"C:\")),
            pipe_name(sid, Path::new("c:"))
        );
        // Separators inside the path are NOT normalised (caller canonicalises).
        assert_ne!(
            pipe_name(sid, Path::new("C:/Users/Ana")),
            pipe_name(sid, Path::new(r"C:\Users\Ana"))
        );
    }

    // ---- 1. round trip, split on both ends ---------------------------------

    #[tokio::test(flavor = "multi_thread")]
    async fn round_trip_with_split_on_both_ends() {
        let name = uniq("round-trip");
        let mut server = PipeServer::bind(&name).unwrap();
        let client_task = tokio::spawn({
            let name = name.clone();
            async move {
                let client = connect(&name).await?;
                let (read, mut write) = tokio::io::split(client);
                write.write_all(b"hello\n").await?;
                let mut reader = BufReader::new(read);
                let mut reply = String::new();
                reader.read_line(&mut reply).await?;
                // Dropping `write` and `reader` (both halves) closes the client.
                io::Result::Ok(reply)
            }
        });
        let conn = server.accept().await.unwrap();
        let (read, mut write) = tokio::io::split(conn);
        let mut reader = BufReader::new(read);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(line, "hello\n");
        // Reader and writer used from different tasks, like the daemon does.
        let writer_task = tokio::spawn(async move {
            write.write_all(b"world\n").await?;
            write.flush().await?;
            io::Result::Ok(write)
        });
        assert_eq!(client_task.await.unwrap().unwrap(), "world\n");
        let _write = writer_task.await.unwrap().unwrap();
        // After the client closed, the server's read sees the end of the stream.
        let mut rest = Vec::new();
        let eof = reader.read_to_end(&mut rest).await;
        assert!(
            matches!(eof, Ok(0)) || eof.as_ref().is_err_and(|e| e.raw_os_error() == Some(109)),
            "{eof:?}"
        );
    }

    // ---- 2. first instance required ----------------------------------------

    #[tokio::test(flavor = "multi_thread")]
    async fn second_bind_with_the_same_name_fails() {
        let name = uniq("bind-twice");
        let first = PipeServer::bind(&name).unwrap();
        let second = PipeServer::bind(&name);
        let err = second.err().unwrap();
        assert_eq!(
            err.raw_os_error(),
            Some(i32::try_from(ERROR_ACCESS_DENIED).unwrap())
        );
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        // Still true after the first server has served a connection (name has
        // a second instance by then).
        let mut first = first;
        let client = connect(&name).await.unwrap();
        let conn = first.accept().await.unwrap();
        assert!(PipeServer::bind(&name).is_err());
        drop((client, conn));
    }

    // ---- 3. next instance exists before the connection is served -----------

    #[tokio::test(flavor = "multi_thread")]
    async fn next_instance_exists_when_accept_returns() {
        let name = uniq("next-instance");
        let mut server = PipeServer::bind(&name).unwrap();
        let first_client = connect(&name).await.unwrap();
        let conn_one = server.accept().await.unwrap();
        // `conn_one` is accepted but not served and still open: a plain open
        // WITHOUT the busy-retry must already succeed, which only happens if
        // accept created the next instance before returning.
        let second_client = client_options()
            .open(&name)
            .expect("next instance must already be listening");
        let conn_two = server.accept().await.unwrap();
        drop((first_client, second_client, conn_one, conn_two));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sequential_clients_never_see_not_found() {
        let name = uniq("sequential");
        let server = PipeServer::bind(&name).unwrap();
        let echo = spawn_echo_server(server, 2);
        // The server task may not even have reached its first accept yet.
        for i in 0..2 {
            let client = connect(&name).await.unwrap();
            assert_eq!(
                client_round_trip(client, &format!("seq{i}")).await.unwrap(),
                format!("echo:seq{i}\n")
            );
        }
        echo.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn four_concurrent_clients_are_all_accepted() {
        let name = uniq("concurrent");
        let server = PipeServer::bind(&name).unwrap();
        let echo = spawn_echo_server(server, 4);
        let clients: Vec<_> = (0..4)
            .map(|i| {
                let name = name.clone();
                tokio::spawn(async move {
                    let client = connect(&name).await?;
                    client_round_trip(client, &format!("c{i}")).await
                })
            })
            .collect();
        for (i, task) in clients.into_iter().enumerate() {
            assert_eq!(task.await.unwrap().unwrap(), format!("echo:c{i}\n"));
        }
        echo.await.unwrap().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn connect_to_a_missing_pipe_is_not_found_immediately() {
        let started = Instant::now();
        let err = connect(&uniq("never-bound")).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "must not retry on NotFound"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn client_that_connects_and_vanishes_does_not_break_accept() {
        let name = uniq("vanishing");
        let mut server = PipeServer::bind(&name).unwrap();
        drop(connect(&name).await.unwrap());
        // The instance whose client already left is accepted or fails, and
        // either way the next instance keeps serving.
        let first = server.accept().await;
        let echo_name = name.clone();
        let late = tokio::spawn(async move {
            let client = connect(&echo_name).await?;
            client_round_trip(client, "late").await
        });
        let conn = server.accept().await.unwrap();
        serve_echo(conn).await.unwrap();
        assert_eq!(late.await.unwrap().unwrap(), "echo:late\n");
        drop(first);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn server_and_accept_future_are_send() {
        fn assert_send<T: Send>(_: &T) {}
        let mut server = PipeServer::bind(&uniq("send")).unwrap();
        assert_send(&server);
        let accept = server.accept();
        assert_send(&accept);
    }

    // ---- 4. identities -----------------------------------------------------

    #[tokio::test(flavor = "multi_thread")]
    async fn client_user_sid_and_server_identity_match_this_process() {
        let name = uniq("identity");
        let mut server = PipeServer::bind(&name).unwrap();
        let mut client = connect(&name).await.unwrap();
        let mut conn = server.accept().await.unwrap();

        // Client side: who owns the server end?
        let me = current_user_sid_string().unwrap();
        let id = server_identity(&client).unwrap();
        assert_eq!(id.user_sid, me);
        assert_eq!(id.pid, std::process::id());
        let exe = std::env::current_exe().unwrap();
        assert_eq!(normalize_path(&id.image), normalize_path(&exe));
        // This test binary is not klavd.exe, so verification must refuse it...
        assert!(verify_server(&id, &me, &exe).is_err());
        // ...and accept the same identity once the image is klavd.exe next to us.
        let twin = ServerIdentity {
            image: exe.with_file_name("klavd.exe"),
            ..id
        };
        verify_server(&twin, &me, &exe).unwrap();

        // Server side: Windows only impersonates after the first read.
        client.write_all(b"x").await.unwrap();
        let mut byte = [0u8; 1];
        conn.read_exact(&mut byte).await.unwrap();
        assert_eq!(client_user_sid(&conn).unwrap(), me);
        assert_eq!(client_pid(&conn).unwrap(), std::process::id());
    }

    // ---- 6. impersonation does not leak ------------------------------------

    /// `Ok(true)` if the CURRENT thread has an impersonation token, `Ok(false)`
    /// on `ERROR_NO_TOKEN`.
    fn thread_is_impersonating() -> io::Result<bool> {
        let mut token: HANDLE = null_mut();
        // SAFETY: pseudo handle for the current thread; valid out pointer.
        let ok = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
        if ok != 0 {
            drop(own_for_test(token));
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        if is_os_error(&err, ERROR_NO_TOKEN) {
            Ok(false)
        } else {
            Err(err)
        }
    }

    fn own_for_test(raw: HANDLE) -> std::os::windows::io::OwnedHandle {
        use std::os::windows::io::FromRawHandle;
        // SAFETY: `raw` was just returned by a successful OpenThreadToken and
        // nothing else owns it.
        unsafe { std::os::windows::io::OwnedHandle::from_raw_handle(raw) }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn impersonation_does_not_leak_on_ok_and_err_paths() {
        let name = uniq("no-leak");
        let mut server = PipeServer::bind(&name).unwrap();
        // Genuine failure path: the instance has no client yet, so impersonation
        // itself fails. Same thread, no await before the check.
        let not_connected = client_user_sid(server.listening.as_ref().unwrap());
        let leaked_after_fail = thread_is_impersonating().unwrap();
        assert!(
            not_connected.is_err(),
            "an instance without a client has nobody to identify"
        );
        assert!(
            !leaked_after_fail,
            "thread left impersonating after a failed impersonation"
        );

        let mut client = connect(&name).await.unwrap();
        let mut conn = server.accept().await.unwrap();

        // Nothing read yet. Microsoft documents ERROR_CANNOT_IMPERSONATE (1368)
        // here; Windows 11 build 26200 was observed to impersonate anyway. Both
        // outcomes are acceptable, a leak is not. No await between the call and
        // the thread check, so both run on the same OS thread.
        let early = client_user_sid(&conn);
        let leaked_after_early = thread_is_impersonating().unwrap();
        match &early {
            Ok(sid) => assert_eq!(sid, &current_user_sid_string().unwrap()),
            Err(err) => assert_eq!(
                err.raw_os_error(),
                Some(i32::try_from(ERROR_CANNOT_IMPERSONATE).unwrap())
            ),
        }
        assert!(
            !leaked_after_early,
            "thread left impersonating after the early call"
        );

        client.write_all(b"x").await.unwrap();
        let mut byte = [0u8; 1];
        conn.read_exact(&mut byte).await.unwrap();

        // Positive control: impersonating for real makes the check see a token,
        // so the check is able to detect a leak at all.
        // SAFETY: valid server handle borrowed from `conn`.
        let impersonated = unsafe { ImpersonateNamedPipeClient(conn.as_raw_handle()) };
        assert_ne!(impersonated, 0);
        let during = thread_is_impersonating().unwrap();
        // SAFETY: no arguments; only affects this thread.
        let reverted = unsafe { RevertToSelf() };
        assert_ne!(reverted, 0);
        assert!(
            during,
            "control: the thread must report a token while impersonating"
        );
        assert!(!thread_is_impersonating().unwrap());

        // Ok path.
        let sid = client_user_sid(&conn);
        let leaked_after_ok = thread_is_impersonating().unwrap();
        assert_eq!(sid.unwrap(), current_user_sid_string().unwrap());
        assert!(
            !leaked_after_ok,
            "thread left impersonating after the Ok path"
        );

        // Err path that fails AFTER impersonation succeeded: with the client
        // gone the call may fail at either step; no leak either way.
        drop(client);
        let _gone = client_user_sid(&conn);
        let leaked_after_gone = thread_is_impersonating().unwrap();
        assert!(
            !leaked_after_gone,
            "thread left impersonating after a client that closed"
        );
    }

    // ---- 7. anonymous client ----------------------------------------------

    #[tokio::test(flavor = "multi_thread")]
    async fn anonymous_client_is_rejected() {
        // tokio 1.54.1 `ClientOptions::new()` defaults security_qos_flags to
        // SECURITY_IDENTIFICATION | SECURITY_SQOS_PRESENT, and the setter ORs in
        // SECURITY_SQOS_PRESENT. `connect` sets them explicitly anyway.
        let name = uniq("anonymous");
        let mut server = PipeServer::bind(&name).unwrap();
        let mut client = ClientOptions::new()
            .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS)
            .open(&name)
            .unwrap();
        let mut conn = server.accept().await.unwrap();
        client.write_all(b"x").await.unwrap();
        let mut byte = [0u8; 1];
        conn.read_exact(&mut byte).await.unwrap();
        let result = client_user_sid(&conn);
        let leaked = thread_is_impersonating().unwrap();
        assert!(
            result.is_err(),
            "an anonymous client must not be identified"
        );
        assert!(!leaked);
    }

    // ---- 8. DACL and remote-client flag ------------------------------------

    struct DaclReport {
        protected: bool,
        aces: Vec<(u8, u32, String)>,
        ace_count: u16,
    }

    fn read_dacl(handle: HANDLE) -> io::Result<DaclReport> {
        let mut dacl: *mut ACL = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `handle` is a live kernel object handle with READ_CONTROL;
        // owner/group/sacl out pointers are allowed to be null for the
        // requested DACL_SECURITY_INFORMATION.
        let rc = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(
                i32::try_from(rc).map_err(io::Error::other)?,
            ));
        }
        // On success the descriptor is a LocalAlloc block we own; the DACL
        // pointer points inside it and must not be freed separately.
        let _free = LocalGuard(descriptor);
        let mut control = 0u16;
        let mut revision = 0u32;
        // SAFETY: `descriptor` is valid (above); out pointers are valid.
        if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if dacl.is_null() {
            return Err(io::Error::other("pipe has a NULL DACL (everyone allowed)"));
        }
        // SAFETY: `dacl` is non-null and points at a valid ACL inside `descriptor`.
        let ace_count = unsafe { (*dacl).AceCount };
        let mut aces = Vec::new();
        for index in 0..u32::from(ace_count) {
            let mut ace: *mut std::ffi::c_void = null_mut();
            // SAFETY: valid ACL, in-range index, valid out pointer.
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: GetAce returned a pointer to an ACE inside the ACL.
            let header = unsafe { *ace.cast::<ACE_HEADER>() };
            if u32::from(header.AceType) == ACCESS_ALLOWED_ACE_TYPE {
                let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
                // SAFETY: an ACCESS_ALLOWED_ACE_TYPE ACE has this layout; the
                // SID starts at `SidStart` and lives inside the ACL.
                let (mask, sid) = unsafe {
                    (
                        (*allowed).Mask,
                        Sid::copy_from_raw(
                            std::ptr::addr_of_mut!((*allowed).SidStart).cast::<std::ffi::c_void>(),
                        )?
                        .to_string_sid()?,
                    )
                };
                aces.push((header.AceType, mask, sid));
            } else {
                aces.push((header.AceType, 0, String::new()));
            }
        }
        Ok(DaclReport {
            protected: control & SE_DACL_PROTECTED != 0,
            aces,
            ace_count,
        })
    }

    fn assert_owner_only(label: &str, handle: HANDLE) {
        let report = read_dacl(handle).unwrap();
        let me = current_user_sid_string().unwrap();
        assert_eq!(report.ace_count, 1, "{label}: exactly one ACE");
        assert_eq!(report.aces.len(), 1);
        let (ace_type, mask, sid) = &report.aces[0];
        assert_eq!(
            u32::from(*ace_type),
            ACCESS_ALLOWED_ACE_TYPE,
            "{label}: allow ACE"
        );
        assert_eq!(sid, &me, "{label}: ACE belongs to the current user");
        assert_ne!(*mask, 0, "{label}: ACE grants something");
        assert!(
            report.protected,
            "{label}: DACL is protected (no inherited ACEs)"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dacl_of_every_instance_is_owner_only() {
        let name = uniq("dacl");
        let mut server = PipeServer::bind(&name).unwrap();
        // First instance, straight after bind.
        let first_handle = server.listening.as_ref().unwrap().as_raw_handle();
        assert_owner_only("first instance", first_handle);
        let _client = connect(&name).await.unwrap();
        let connected = server.accept().await.unwrap();
        assert_owner_only("accepted instance", connected.as_raw_handle());
        // The instance created by accept must carry the same DACL.
        let second_handle = server.listening.as_ref().unwrap().as_raw_handle();
        assert_owner_only("next instance created by accept", second_handle);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn same_user_can_add_an_instance_but_it_gets_the_owner_only_dacl() {
        // The owner-only DACL keeps OTHER users out, but a process of the same
        // user holds FILE_CREATE_PIPE_INSTANCE and can add an instance. Observed:
        // the instance created with NO security attributes still reports the
        // owner-only DACL (the DACL belongs to the pipe, set by the first
        // instance), so a squatter cannot weaken it. The client-side identity
        // check is the defence against the squatter itself.
        let name = uniq("same-user-squatter");
        let _server = PipeServer::bind(&name).unwrap();
        let squatter = server_options(false)
            .create(&name)
            .expect("same user can add an instance");
        let report = read_dacl(squatter.as_raw_handle()).unwrap();
        assert_eq!(
            report.ace_count, 1,
            "a later instance does not get a weaker DACL"
        );
        assert_eq!(report.aces[0].2, current_user_sid_string().unwrap());
        // A different-user squatter is stopped by the DACL, not tested here.
    }

    #[test]
    fn owner_only_security_rejects_non_sid_text() {
        for bad in ["", "WD", "S-1-5-21-1)(A;;GA;;;WD", "S-1-5 ", "x"] {
            assert!(OwnerOnlySecurity::new(bad).is_err(), "{bad:?}");
        }
        assert!(OwnerOnlySecurity::new("S-1-5-21-1-2-3-1001").is_ok());
    }

    fn named_pipe_info_flags(handle: HANDLE) -> u32 {
        let mut flags = 0u32;
        // SAFETY: valid pipe handle; unused out parameters may be null.
        let ok =
            unsafe { GetNamedPipeInfo(handle, &mut flags, null_mut(), null_mut(), null_mut()) };
        assert_ne!(ok, 0, "{}", io::Error::last_os_error());
        flags
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn reject_remote_clients_is_set_in_the_builder_and_read_back_from_the_os() {
        // 1. The builder: tokio's ServerOptions derives Debug.
        let first = format!("{:?}", server_options(true));
        let next = format!("{:?}", server_options(false));
        assert!(first.contains("reject_remote_clients: true"), "{first}");
        assert!(first.contains("first_pipe_instance: true"), "{first}");
        assert!(next.contains("reject_remote_clients: true"), "{next}");
        assert!(next.contains("first_pipe_instance: false"), "{next}");

        // 2. The OS: GetNamedPipeInfo DOES report PIPE_REJECT_REMOTE_CLIENTS
        // on this Windows (observed 0x9 vs 0x1), so check the real instances.
        let name = uniq("remote-flag");
        let mut server = PipeServer::bind(&name).unwrap();
        let first = named_pipe_info_flags(server.listening.as_ref().unwrap().as_raw_handle());
        let _client = connect(&name).await.unwrap();
        let _conn = server.accept().await.unwrap();
        let next = named_pipe_info_flags(server.listening.as_ref().unwrap().as_raw_handle());
        // Control: the same builder with the option turned off must read back 0x1.
        let control_name = uniq("remote-flag-control");
        let control = server_options(true)
            .reject_remote_clients(false)
            .create(&control_name)
            .unwrap();
        let accepting = named_pipe_info_flags(control.as_raw_handle());
        assert_eq!(first, PIPE_SERVER_END | PIPE_REJECT_REMOTE_CLIENTS);
        assert_eq!(next, PIPE_SERVER_END | PIPE_REJECT_REMOTE_CLIENTS);
        assert_eq!(
            accepting, PIPE_SERVER_END,
            "control proves the flag is really read back"
        );
    }

    /// Opens `\\localhost\pipe\<tail of name>`: the SMB loopback path that a
    /// remote client would take (it goes through the redirector, so the server
    /// sees a remote client).
    fn open_via_loopback_share(name: &str) -> io::Result<NamedPipeClient> {
        let tail = name.trim_start_matches(r"\\.\pipe\");
        ClientOptions::new().open(format!(r"\\localhost\pipe\{tail}"))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn loopback_remote_path_is_refused_by_our_pipe_but_not_by_a_control_pipe() {
        let name = uniq("remote-probe");
        let _server = PipeServer::bind(&name).unwrap();
        let control_name = uniq("remote-probe-control");
        let _control = server_options(true)
            .reject_remote_clients(false)
            .create(&control_name)
            .unwrap();

        let control_result = open_via_loopback_share(&control_name);
        if control_result.is_err() {
            // The control pipe must be reachable this way, or the probe proves
            // nothing (e.g. the Server service or SMB loopback is disabled).
            return;
        }
        let ours =
            open_via_loopback_share(&name).expect_err("our pipe must refuse the remote path");
        assert_eq!(
            ours.raw_os_error(),
            Some(i32::try_from(ERROR_ACCESS_DENIED).unwrap())
        );
    }
}
