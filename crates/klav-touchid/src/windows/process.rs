//! Starting `klavd` so that it outlives the console and the job of the program
//! that starts it (ADR 0054).

use std::io;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS,
};

/// No console (closing the caller's window does not reach it) and its own
/// process group (a Ctrl+C or Ctrl+Break of the caller's group does not
/// either).
const DETACHED: u32 = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;

/// Spawns `command` detached from this process: no console, its own process
/// group and, when the job this process runs in allows it, outside that job,
/// so a terminal that ends its job when its window closes does not end the
/// child. A job that does not allow breaking away refuses with
/// `ERROR_ACCESS_DENIED`; then the child is started inside it.
///
/// The child gets the standard handles `command` names, not this process's
/// own standard handles: those are made non-inheritable first. Otherwise a
/// `klavd` started from `klav ... | more` or by a browser would keep the
/// caller's stdin, stdout or stderr pipe open for as long as it runs, and
/// whoever reads it would wait for ever. `Stdio::inherit` keeps working for
/// later children: std duplicates the handles it passes on. Any other
/// inheritable handle this process holds can still reach the child; closing
/// that would need `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
pub fn spawn_detached(command: &mut Command) -> io::Result<Child> {
    keep_std_handles_to_ourselves();
    command.creation_flags(DETACHED | CREATE_BREAKAWAY_FROM_JOB);
    match command.spawn() {
        Err(e) if e.raw_os_error() == i32::try_from(ERROR_ACCESS_DENIED).ok() => {
            command.creation_flags(DETACHED);
            command.spawn()
        }
        other => other,
    }
}

/// Clears the inherit flag of this process's standard handles. Best effort: a
/// handle that is missing or refuses the change is left as it is.
fn keep_std_handles_to_ourselves() {
    for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: no pointers; the result is a handle this process already
        // owns (or null / INVALID_HANDLE_VALUE), not a new one to close.
        let handle = unsafe { GetStdHandle(which) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            continue;
        }
        // SAFETY: `handle` is one of this process's open standard handles;
        // only its inherit flag changes, and a failure leaves it as it was.
        unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_detached_child_runs_and_reports_its_exit_code() {
        let mut command = Command::new("cmd.exe");
        command.args(["/d", "/c", "exit 7"]);
        let status = spawn_detached(&mut command)
            .expect("spawn")
            .wait()
            .expect("wait");
        assert_eq!(status.code(), Some(7));
    }

    #[test]
    fn its_output_still_goes_where_the_command_says() {
        let dir = tempfile_dir();
        let log = dir.join("out ñ.txt");
        let file = std::fs::File::create(&log).expect("log");
        let mut command = Command::new("cmd.exe");
        command
            .args(["/d", "/c", "echo klav-ñ 1>&2"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(file);
        let status = spawn_detached(&mut command)
            .expect("spawn")
            .wait()
            .expect("wait");
        assert!(status.success());
        let text = std::fs::read(&log).expect("read");
        assert!(!text.is_empty(), "stderr reached the file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn tempfile_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("klav-detach-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }
}
