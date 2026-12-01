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

pub(crate) fn exit_code(status: ExitStatus) -> u8 {
    status
        .code()
        .and_then(|code| u8::try_from(code).ok())
        .unwrap_or(1)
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
