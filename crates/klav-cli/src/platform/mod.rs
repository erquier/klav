//! What `klav` asks of the operating system, one file per system.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::*;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::*;

/// Why a `klav` waiting in the foreground should end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
    Interrupt,
    Terminate,
    Hangup,
}

impl Stop {
    /// The Unix signal's name, kept in messages on every system.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Stop::Interrupt => "SIGINT",
            Stop::Terminate => "SIGTERM",
            Stop::Hangup => "SIGHUP",
        }
    }

    /// 128 plus the Unix signal number.
    pub(crate) const fn exit_code(self) -> u8 {
        match self {
            Stop::Interrupt => 130,
            Stop::Terminate => 143,
            Stop::Hangup => 129,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    #[test]
    fn interruptions_keep_their_names_and_exit_codes() {
        let all = [Stop::Interrupt, Stop::Terminate, Stop::Hangup];
        assert_eq!(all.map(Stop::name), ["SIGINT", "SIGTERM", "SIGHUP"]);
        assert_eq!(all.map(Stop::exit_code), [130, 143, 129]);
    }

    #[test]
    fn a_childs_exit_code_comes_through() {
        let (shell, flag) = if cfg!(windows) {
            ("cmd", "/C")
        } else {
            ("sh", "-c")
        };
        let status = Command::new(shell)
            .args([flag, "exit 7"])
            .status()
            .expect("shell");
        assert_eq!(exit_code(status), 7);
    }

    #[test]
    fn only_programs_are_executable() {
        let me = std::env::current_exe().expect("current exe");
        assert!(is_executable(&me));
        let dir = tempfile::tempdir().expect("temp dir");
        let note = dir.path().join("note.txt");
        std::fs::write(&note, "x").expect("write");
        assert!(!is_executable(&note));
        assert!(!is_executable(dir.path()));
    }

    #[test]
    fn the_host_has_a_name() {
        assert!(!hostname().is_empty());
    }
}
