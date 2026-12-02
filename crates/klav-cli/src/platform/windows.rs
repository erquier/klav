use std::path::Path;
use std::process::ExitStatus;

use tokio::signal::windows::{
    CtrlBreak, CtrlC, CtrlClose, CtrlLogoff, CtrlShutdown, ctrl_break, ctrl_c, ctrl_close,
    ctrl_logoff, ctrl_shutdown,
};

use super::Stop;
use crate::error::CliResult;

/// Console events that end a `klav` command waiting in the foreground.
pub(crate) struct Signals {
    int: CtrlC,
    brk: CtrlBreak,
    close: CtrlClose,
    logoff: CtrlLogoff,
    shutdown: CtrlShutdown,
}

impl Signals {
    pub(crate) fn new() -> CliResult<Self> {
        Ok(Self {
            int: ctrl_c()?,
            brk: ctrl_break()?,
            close: ctrl_close()?,
            logoff: ctrl_logoff()?,
            shutdown: ctrl_shutdown()?,
        })
    }

    pub(crate) async fn recv(&mut self) -> Stop {
        tokio::select! {
            _ = self.int.recv() => Stop::Interrupt,
            _ = self.brk.recv() => Stop::Terminate,
            _ = self.close.recv() => Stop::Hangup,
            _ = self.logoff.recv() => Stop::Hangup,
            _ = self.shutdown.recv() => Stop::Hangup,
        }
    }
}

/// Console events reach every process of the console: nothing to pass on.
pub(crate) fn forward(_pid: u32, _stop: Stop) {}

/// `STATUS_CONTROL_C_EXIT`: the child ended on Ctrl+C.
const STATUS_CONTROL_C_EXIT: u32 = 0xC000_013A;

pub(crate) fn exit_code(status: ExitStatus) -> u8 {
    status.code().map_or(1, exit_code_of)
}

/// The child's exit code as `klav`'s own: Ctrl+C is 130, as a shell says of
/// a program that `SIGINT` ended; any other code outside `0..=255` (another
/// NTSTATUS, say) is 1.
fn exit_code_of(code: i32) -> u8 {
    if code.cast_unsigned() == STATUS_CONTROL_C_EXIT {
        return 130;
    }
    u8::try_from(code).unwrap_or(1)
}

pub(crate) fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "klav-cli".to_owned())
}

pub(crate) fn is_executable(path: &Path) -> bool {
    path.is_file()
        && path.extension().is_some_and(|ext| {
            ["exe", "cmd", "bat", "com"]
                .iter()
                .any(|known| ext.eq_ignore_ascii_case(known))
        })
}

/// Access lists are not read yet, so the warning this guards always shows.
pub(crate) fn user_can_write(_dir: &Path) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_keep_their_value_and_ctrl_c_is_130() {
        assert_eq!(exit_code_of(0), 0);
        assert_eq!(exit_code_of(9), 9);
        assert_eq!(exit_code_of(255), 255);
        assert_eq!(exit_code_of(0xC000_013A_u32.cast_signed()), 130);
        // Another NTSTATUS (an access violation), and codes out of range.
        assert_eq!(exit_code_of(0xC000_0005_u32.cast_signed()), 1);
        assert_eq!(exit_code_of(256), 1);
        assert_eq!(exit_code_of(-1), 1);
    }
}
