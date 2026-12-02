//! Executable path of another process.

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

/// First attempt: 1024 UTF-16 units (covers every path below the long-path limit in practice).
const INITIAL_CAP: u32 = 1024;
/// Second and last attempt: the NT maximum of 32767 units plus the terminating NUL.
const MAX_CAP: u32 = 32768;

/// Closes a process handle.
struct ProcHandle(HANDLE);

impl Drop for ProcHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful OpenProcess call and is closed exactly once.
        unsafe { CloseHandle(self.0) };
    }
}

fn os_code(e: &io::Error) -> Option<u32> {
    e.raw_os_error().and_then(|c| u32::try_from(c).ok())
}

fn open_limited(pid: u32) -> io::Result<ProcHandle> {
    // SAFETY: no pointers are passed; the returned handle (null on failure) is owned by ProcHandle.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(ProcHandle(h))
    }
}

/// One call with a buffer of `cap` UTF-16 units; returns the path without the NUL.
fn query_image_name(process: &ProcHandle, cap: u32) -> io::Result<Vec<u16>> {
    let mut buf = vec![0u16; usize::try_from(cap).map_err(io::Error::other)?];
    let mut len = cap;
    // SAFETY: `buf` has `cap` writable u16 and `len` tells the API exactly that; the handle is
    // valid for the call; on success `len` is set to the number of units written (no NUL).
    let ok = unsafe {
        QueryFullProcessImageNameW(process.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(usize::try_from(len).map_err(io::Error::other)?);
    Ok(buf)
}

fn process_path_checked(pid: u32) -> io::Result<PathBuf> {
    let process = open_limited(pid)?;
    let wide = match query_image_name(&process, INITIAL_CAP) {
        Err(e) if os_code(&e) == Some(ERROR_INSUFFICIENT_BUFFER) => {
            query_image_name(&process, MAX_CAP)?
        }
        other => other?,
    };
    Ok(PathBuf::from(OsString::from_wide(&wide)))
}

/// Full executable path of process `pid` (QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION), or None.
pub fn process_path(pid: u32) -> Option<PathBuf> {
    process_path_checked(pid).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    /// Lower-cases and drops a `\\?\` prefix so two spellings of one path compare equal.
    fn norm(p: &std::path::Path) -> String {
        let s = p.to_string_lossy().to_lowercase();
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_owned()
    }

    #[test]
    fn current_process_matches_current_exe() {
        let got = process_path(std::process::id()).expect("own path");
        let want = std::env::current_exe().expect("current_exe");
        assert_eq!(norm(&got), norm(&want));
    }

    #[test]
    fn pid_zero_and_impossible_pid_are_none() {
        assert_eq!(process_path(0), None);
        assert_eq!(process_path(u32::MAX - 3), None);
    }

    #[test]
    fn protected_system_pid_4_is_none() {
        assert!(process_path_checked(4).is_err());
        assert_eq!(process_path(4), None);
    }

    #[test]
    fn child_resolves_to_cmd_exe_and_dead_pid_is_none() {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        let cmd = PathBuf::from(root).join("System32").join("cmd.exe");
        let mut child = Command::new(&cmd)
            .raw_arg("/c ping -n 3 127.0.0.1 > nul")
            .spawn()
            .expect("spawn cmd.exe");
        let pid = child.id();
        let got = process_path(pid);
        child.kill().expect("kill own child");
        child.wait().expect("reap child");
        assert_eq!(got.as_deref().map(norm), Some(norm(&cmd)));
        // The child has exited but `child` still holds its handle (so the pid cannot be reused
        // yet): `OpenProcess` still succeeds and `QueryFullProcessImageNameW` is what fails.
        assert_eq!(process_path(pid), None);
        drop(child);
    }

    #[test]
    fn buffer_grows_when_initial_capacity_is_too_small() {
        let me = open_limited(std::process::id()).expect("open self");
        let err = query_image_name(&me, 4).expect_err("4 units cannot hold the path");
        assert_eq!(os_code(&err), Some(ERROR_INSUFFICIENT_BUFFER));
        let wide = query_image_name(&me, MAX_CAP).expect("large buffer works");
        assert!(wide.len() > 4);
    }
}
