//! Peer identity: who is at the other end of a named pipe (ADR 0054, P1, P7).
//!
//! Server side: the client's user SID by impersonation. Client side: the
//! server's user SID and image path from its process. Every Win32 failure is an
//! `Err`; nothing here ever answers "ok" when it could not verify.

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, RevertToSelf, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Pipes::{
    GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, ImpersonateNamedPipeClient,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

use super::security::Sid;

/// SID of ANONYMOUS LOGON. A token with this user is never a valid Klav peer.
const ANONYMOUS_LOGON_SID: &str = "S-1-5-7";

/// File name the client expects the daemon image to have.
const DAEMON_EXE: &str = "klavd.exe";

/// What the client learned about the process that owns the server end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerIdentity {
    pub user_sid: String,
    pub image: PathBuf,
    pub pid: u32,
}

// ---------------------------------------------------------------------------
// RAII guards
// ---------------------------------------------------------------------------

/// While alive, the current thread impersonates the pipe client.
///
/// Dropping reverts. If the revert itself fails the thread would keep running
/// with someone else's identity, so the process aborts (fail closed).
struct Impersonation;

impl Impersonation {
    fn start(pipe: HANDLE) -> io::Result<Self> {
        // SAFETY: `pipe` is a live pipe server handle borrowed from a
        // `NamedPipeServer` for the whole call.
        let ok = unsafe { ImpersonateNamedPipeClient(pipe) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self)
    }
}

impl Drop for Impersonation {
    fn drop(&mut self) {
        // SAFETY: RevertToSelf takes no arguments and only affects the
        // calling thread.
        let ok = unsafe { RevertToSelf() };
        if ok == 0 {
            std::process::abort();
        }
    }
}

// ---------------------------------------------------------------------------
// Token helpers
// ---------------------------------------------------------------------------

/// User SID string of an access token opened with at least `TOKEN_QUERY`.
fn token_user_sid_string(token: HANDLE) -> io::Result<String> {
    let mut needed = 0u32;
    // SAFETY: a null buffer with length 0 is the documented size query.
    let ok = unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed) };
    if ok != 0 {
        return Err(io::Error::other(
            "GetTokenInformation size query succeeded with an empty buffer",
        ));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != i32::try_from(ERROR_INSUFFICIENT_BUFFER).ok() {
        return Err(err);
    }
    let bytes = usize::try_from(needed).map_err(io::Error::other)?;
    if bytes < size_of::<TOKEN_USER>() {
        return Err(io::Error::other(
            "TOKEN_USER buffer smaller than the structure",
        ));
    }
    // u64 elements: TOKEN_USER holds pointers, so the buffer must be 8-aligned.
    let mut buf = vec![0u64; bytes.div_ceil(size_of::<u64>())];
    // SAFETY: `buf` is at least `needed` bytes and writable.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the buffer is 8-aligned, holds a TOKEN_USER filled by the call
    // above, and the SID it points at lives inside the same buffer; the SID is
    // validated and copied before the buffer is dropped.
    let sid = unsafe {
        let user = &*buf.as_ptr().cast::<TOKEN_USER>();
        Sid::copy_from_raw(user.User.Sid)?
    };
    sid.to_string_sid()
}

/// Owns a handle returned by an API that reports failure with a null handle.
fn own_handle(raw: HANDLE) -> io::Result<OwnedHandle> {
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a valid handle just returned by the OS and nothing else
    // owns it, so `OwnedHandle` may close it.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

/// `OpenProcessToken` with `TOKEN_QUERY`.
fn open_process_token(process: HANDLE) -> io::Result<OwnedHandle> {
    let mut token: HANDLE = null_mut();
    // SAFETY: `process` is a valid process handle (or the current-process
    // pseudo handle) and `token` is a valid out pointer.
    let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    own_handle(token)
}

/// Token of the impersonated current thread, opened as the process itself so
/// the access check does not run against the (possibly weaker) client token.
fn open_thread_token_as_self() -> io::Result<OwnedHandle> {
    let mut token: HANDLE = null_mut();
    // SAFETY: GetCurrentThread returns a pseudo handle that is always valid;
    // `token` is a valid out pointer.
    let ok = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    own_handle(token)
}

fn open_process_limited(pid: u32) -> io::Result<OwnedHandle> {
    // SAFETY: plain value arguments; the result is checked for null.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    own_handle(raw)
}

/// Full Win32 image path of a process opened with query-limited access.
fn process_image_path(process: HANDLE) -> io::Result<PathBuf> {
    // Start small; grow on ERROR_INSUFFICIENT_BUFFER up to the NT limit.
    let mut capacity = 512usize;
    loop {
        let mut buf = vec![0u16; capacity];
        let mut len = u32::try_from(capacity).map_err(io::Error::other)?;
        // SAFETY: `buf` has `len` writable u16s; `process` is a valid handle.
        let ok = unsafe {
            QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
        };
        if ok != 0 {
            let used = usize::try_from(len).map_err(io::Error::other)?;
            let path = buf
                .get(..used)
                .ok_or_else(|| io::Error::other("image path length out of range"))?;
            return Ok(PathBuf::from(OsString::from_wide(path)));
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == i32::try_from(ERROR_INSUFFICIENT_BUFFER).ok() && capacity < 32_768
        {
            capacity *= 2;
            continue;
        }
        return Err(err);
    }
}

// ---------------------------------------------------------------------------
// Public interface
// ---------------------------------------------------------------------------

/// User SID string of the current process.
pub fn current_user_sid_string() -> io::Result<String> {
    Sid::current_user()?.to_string_sid()
}

/// User SID string of the client at the other end of a pipe SERVER handle, by
/// impersonation: ImpersonateNamedPipeClient -> OpenThreadToken(OpenAsSelf =
/// TRUE) -> TokenUser -> RevertToSelf. SYNC on purpose: the thread must never
/// be impersonating across an await. Fails closed (Err) if impersonation
/// fails, including a client that connected with SECURITY_ANONYMOUS and an
/// ANONYMOUS LOGON token.
///
/// R6: called once, right after `accept`, with no `await` in between and no
/// read first. Microsoft documents ERROR_CANNOT_IMPERSONATE (1368) until the
/// server has read a byte; Windows 11 build 26200 was measured to impersonate
/// right after the connection. If another build refuses, this is an `Err` and
/// the caller closes the connection (fail closed, never open).
pub fn client_user_sid(server: &NamedPipeServer) -> io::Result<String> {
    let sid = impersonated_user_sid(server)?;
    if sid == ANONYMOUS_LOGON_SID {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pipe client is ANONYMOUS LOGON",
        ));
    }
    Ok(sid)
}

/// Impersonates, reads the thread token's user, and reverts on every path.
fn impersonated_user_sid(server: &NamedPipeServer) -> io::Result<String> {
    let _impersonating = Impersonation::start(server.as_raw_handle())?;
    let token = open_thread_token_as_self()?;
    token_user_sid_string(token.as_raw_handle())
    // Locals drop in reverse order: `token` closes, then `_impersonating`
    // reverts, before the caller sees the result.
}

/// Client's process id (GetNamedPipeClientProcessId): a hint only, never used
/// for the identity decision.
pub fn client_pid(server: &NamedPipeServer) -> io::Result<u32> {
    let mut pid = 0u32;
    // SAFETY: valid pipe handle borrowed from `server`; `pid` is a valid out
    // pointer.
    let ok = unsafe { GetNamedPipeClientProcessId(server.as_raw_handle(), &mut pid) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

/// CLIENT side: user SID and image path of the process that owns the server
/// end of the pipe.
pub fn server_identity(client: &NamedPipeClient) -> io::Result<ServerIdentity> {
    let mut pid = 0u32;
    // SAFETY: valid pipe handle borrowed from `client`; `pid` is a valid out
    // pointer.
    let ok = unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut pid) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let process = open_process_limited(pid)?;
    let token = open_process_token(process.as_raw_handle())?;
    let user_sid = token_user_sid_string(token.as_raw_handle())?;
    let image = process_image_path(process.as_raw_handle())?;
    Ok(ServerIdentity {
        user_sid,
        image,
        pid,
    })
}

/// Lowercase and strip the `\\?\` prefix, for comparing image paths.
pub(crate) fn normalize_path(path: &Path) -> PathBuf {
    let lower = path.to_string_lossy().to_lowercase();
    PathBuf::from(lower.strip_prefix(r"\\?\").unwrap_or(&lower))
}

/// The server is us (same user SID) and its image is `klavd.exe`. `own_exe` is
/// either that `klavd.exe` itself (a path whose file name is `klavd.exe`, used
/// as is) or the program that is asking, in which case `klavd.exe` must sit in
/// the same folder. Paths are compared lowercased with the `\\?\` prefix
/// stripped on both sides.
pub fn verify_server(id: &ServerIdentity, own_user_sid: &str, own_exe: &Path) -> io::Result<()> {
    let own = normalize_path(own_exe);
    let expected = if own.file_name().is_some_and(|n| n == DAEMON_EXE) {
        own
    } else {
        let own_dir = own.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "own executable has no directory",
            )
        })?;
        own_dir.join(DAEMON_EXE)
    };
    verify_server_image(id, own_user_sid, &expected)
}

/// The server is us (same user SID) and its image is exactly `image`
/// (compared lowercased, without the `\\?\` prefix). [`verify_server`] works
/// the path out; a program that serves in its own process, as the tests of
/// `klav-daemon` do, passes its own executable.
pub fn verify_server_image(
    id: &ServerIdentity,
    own_user_sid: &str,
    image: &Path,
) -> io::Result<()> {
    if own_user_sid.is_empty() || id.user_sid != own_user_sid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pipe server runs as a different user",
        ));
    }
    if normalize_path(&id.image) != normalize_path(image) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pipe server image is not the expected klavd.exe",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MY_SID: &str = "S-1-5-21-1-2-3-1001";
    const OWN: &str = r"C:\Program Files\Klav\klav.exe";

    fn id(sid: &str, image: &str) -> ServerIdentity {
        ServerIdentity {
            user_sid: sid.to_owned(),
            image: PathBuf::from(image),
            pid: 4242,
        }
    }

    #[test]
    fn verify_ok_exact() {
        verify_server(
            &id(MY_SID, r"C:\Program Files\Klav\klavd.exe"),
            MY_SID,
            Path::new(OWN),
        )
        .unwrap();
    }

    #[test]
    fn verify_ok_other_case_and_extended_prefix() {
        verify_server(
            &id(MY_SID, r"C:\PROGRAM FILES\KLAV\KLAVD.EXE"),
            MY_SID,
            Path::new(OWN),
        )
        .unwrap();
        verify_server(
            &id(MY_SID, r"\\?\C:\Program Files\Klav\klavd.exe"),
            MY_SID,
            Path::new(OWN),
        )
        .unwrap();
        verify_server(
            &id(MY_SID, r"C:\Program Files\Klav\klavd.exe"),
            MY_SID,
            Path::new(r"\\?\c:\program files\klav\KLAV.EXE"),
        )
        .unwrap();
    }

    #[test]
    fn verify_err_different_sid() {
        let e = verify_server(
            &id("S-1-5-21-1-2-3-1002", r"C:\Program Files\Klav\klavd.exe"),
            MY_SID,
            Path::new(OWN),
        )
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        // An empty own SID must never match, even against an empty server SID.
        assert!(
            verify_server(
                &id("", r"C:\Program Files\Klav\klavd.exe"),
                "",
                Path::new(OWN)
            )
            .is_err()
        );
    }

    #[test]
    fn verify_err_different_file_name() {
        for image in [
            r"C:\Program Files\Klav\evil.exe",
            r"C:\Program Files\Klav\klavd.exe.exe",
            r"C:\Program Files\Klav\klav.exe",
            r"C:\Program Files\Klav\klavd",
        ] {
            assert!(
                verify_server(&id(MY_SID, image), MY_SID, Path::new(OWN)).is_err(),
                "{image}"
            );
        }
    }

    #[test]
    fn verify_err_right_name_other_directory() {
        for image in [
            r"C:\Users\Public\klavd.exe",
            r"C:\Program Files\Klav\sub\klavd.exe",
            r"C:\Program Files\klavd.exe",
            r"D:\Program Files\Klav\klavd.exe",
            r"\\?\C:\Temp\Klav\klavd.exe",
        ] {
            assert!(
                verify_server(&id(MY_SID, image), MY_SID, Path::new(OWN)).is_err(),
                "{image}"
            );
        }
    }

    #[test]
    fn verify_accepts_a_full_klavd_path_as_given() {
        let expected = Path::new(r"C:\Program Files\Klav\klavd.exe");
        verify_server(
            &id(MY_SID, r"C:\Program Files\Klav\klavd.exe"),
            MY_SID,
            expected,
        )
        .unwrap();
        // Case and the extended prefix do not matter here either.
        verify_server(
            &id(MY_SID, r"\\?\C:\PROGRAM FILES\KLAV\KLAVD.EXE"),
            MY_SID,
            expected,
        )
        .unwrap();
        // The folder must be the one given, not just any `klavd.exe`.
        for image in [
            r"C:\Users\Public\klavd.exe",
            r"C:\Program Files\Klav\sub\klavd.exe",
            r"C:\Program Files\Klav\klav.exe",
        ] {
            assert!(
                verify_server(&id(MY_SID, image), MY_SID, expected).is_err(),
                "{image}"
            );
        }
        // A different user still fails with a full path.
        assert!(
            verify_server(
                &id("S-1-5-21-1-2-3-1002", r"C:\Program Files\Klav\klavd.exe"),
                MY_SID,
                expected,
            )
            .is_err()
        );
    }

    #[test]
    fn verify_works_with_n_tilde_and_spaces_in_the_folder() {
        let dir = "C:\\Users\\Año Ñandú\\Mis programas\\Klav";
        // The asking program sits next to `klavd.exe`.
        verify_server(
            &id(MY_SID, &format!("{dir}\\klavd.exe")),
            MY_SID,
            Path::new(&format!("{dir}\\klav.exe")),
        )
        .unwrap();
        // A full `klavd.exe` path, with the image in other case.
        verify_server(
            &id(MY_SID, &format!("{}\\klavd.exe", dir.to_uppercase())),
            MY_SID,
            Path::new(&format!("{dir}\\klavd.exe")),
        )
        .unwrap();
        assert!(
            verify_server(
                &id(MY_SID, &format!("{dir}\\klavd.exe")),
                MY_SID,
                Path::new("C:\\Users\\Año\\klav.exe"),
            )
            .is_err()
        );
    }

    #[test]
    fn current_sid_looks_like_a_sid() {
        let sid = current_user_sid_string().unwrap();
        assert!(
            sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-"),
            "{sid}"
        );
        assert_eq!(sid, current_user_sid_string().unwrap());
    }

    #[test]
    fn process_image_path_of_self_is_current_exe() {
        // SAFETY: GetCurrentProcess returns an always valid pseudo handle.
        let me = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcess() };
        let image = process_image_path(me).unwrap();
        let exe = std::env::current_exe().unwrap();
        assert_eq!(normalize_path(&image), normalize_path(&exe));
    }

    #[test]
    fn an_exact_image_is_compared_as_is_whatever_its_name() {
        let me = r"C:\Dev\target\debug\deps\klav_daemon-abc.exe";
        verify_server_image(&id(MY_SID, me), MY_SID, Path::new(me)).unwrap();
        verify_server_image(
            &id(MY_SID, r"\\?\C:\DEV\target\debug\deps\KLAV_DAEMON-ABC.EXE"),
            MY_SID,
            Path::new(me),
        )
        .unwrap();
        assert!(verify_server_image(&id(MY_SID, OWN), MY_SID, Path::new(me)).is_err());
        assert!(verify_server_image(&id("S-1-5-21-9", me), MY_SID, Path::new(me)).is_err());
        assert!(verify_server_image(&id("", me), "", Path::new(me)).is_err());
    }
}
