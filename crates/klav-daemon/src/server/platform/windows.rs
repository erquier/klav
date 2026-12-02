//! `klavd` on Windows: one named pipe, owner-only, first instance required
//! (ADR 0054). See `docs/decisiones/0054-windows-port.md`.

use std::time::{Duration, Instant};

use klav_client::Home;
use klav_touchid::windows::{clock, peer, pipe};

use crate::prompt::Source;

pub(in crate::server) type Conn = crate::transport::Stream;

pub(in crate::server) struct Listener(pipe::PipeServer);

#[derive(Clone, Copy)]
pub(in crate::server) struct Claim;

/// Takes the pipe's name for this home. `serve_with` has created the home
/// (`Home::ensure`) before, so the name is the one every client works out.
pub(in crate::server) async fn bind(home: &Home) -> Result<(Listener, Claim), String> {
    let name = home.pipe_name().map_err(|e| e.to_string())?;
    let server = pipe::PipeServer::bind(&name).map_err(|e| {
        format!(
            "cannot listen on {name}: {e} (another klavd of this account may already be running, or another program took the name)"
        )
    })?;
    Ok((Listener(server), Claim))
}

impl Listener {
    pub(in crate::server) async fn accept(&mut self) -> std::io::Result<Conn> {
        self.0.accept().await.map(crate::transport::Stream::Server)
    }
}

impl Claim {
    /// The pipe cannot be taken from us (the name is ours while an instance
    /// listens, and an error of `accept` stops the daemon). What can vanish
    /// is the home: nobody could find `klavd.lock` any more (R8).
    pub(in crate::server) fn ours(&self, home: &Home) -> bool {
        home.dir().is_dir() && home.file("klavd.lock").is_file()
    }

    /// Nothing to remove: the system drops the name with the last instance.
    pub(in crate::server) fn release(&self, _home: &Home) {}
}

/// Only the user running `klavd` may talk to it (T32). Fails closed: if the
/// peer's user cannot be read (including error 1368 on a Windows build that
/// wants a read first), the connection is refused. One synchronous call, no
/// waiting (R6).
pub(in crate::server) fn admit(conn: &Conn) -> bool {
    let crate::transport::Stream::Server(pipe) = conn else {
        return false;
    };
    let Ok(own) = peer::current_user_sid_string() else {
        return false;
    };
    matches!(peer::client_user_sid(pipe), Ok(sid) if sid == own)
}

/// The program that connected, by its path: a hint for the prompt, never
/// proof (the pid is only read, no handle is kept).
pub(in crate::server) fn peer_source(
    exe_dir: Option<&std::path::Path>,
    conn: &Conn,
) -> Option<Source> {
    let crate::transport::Stream::Server(pipe) = conn else {
        return None;
    };
    let pid = peer::client_pid(pipe).ok()?;
    let path = klav_touchid::process_path(i32::try_from(pid).ok()?)?;
    Source::of_executable(&path, exe_dir)
}

/// No process description on Windows (R6): a window per connection.
pub(in crate::server) fn identify(_read: &crate::transport::ReadHalf) -> crate::peer::Identity {
    crate::peer::Identity::Unknown
}

/// The clocks the watchdog reads on each tick.
pub(in crate::server) struct Ticks {
    mono: Instant,
    awake: Option<Duration>,
    asleep: Option<Duration>,
}

impl Ticks {
    pub(in crate::server) fn now() -> Self {
        Self {
            mono: Instant::now(),
            awake: clock::awake_clock(),
            asleep: sleep_clock(),
        }
    }

    /// `awake` is what did not sleep, `asleep` what counts the sleep too: a
    /// sleep shows as the second running ahead of the first (R9). If either
    /// clock cannot be read, `Instant` and no sleep clock, as on Unix without
    /// one.
    pub(in crate::server) fn since(&self, earlier: &Self) -> (Duration, Option<Duration>) {
        match (
            self.awake.zip(earlier.awake),
            self.asleep.zip(earlier.asleep),
        ) {
            (Some((a, b)), Some((s, t))) => (a.saturating_sub(b), Some(s.saturating_sub(t))),
            _ => (self.mono.duration_since(earlier.mono), None),
        }
    }
}

/// Asks on each tick whether the screen is locked: the session's lock flag
/// and the input desktop, one WTS call of about 1 ms (R10). When neither
/// signal can tell, the answer is "not locked" (the sleep and idle locks
/// still run), and three such ticks in a row write one line to the log.
pub(in crate::server) struct ScreenWatch {
    unknown: klav_touchid::windows::session::UnknownRun,
}

impl ScreenWatch {
    pub(in crate::server) fn new() -> Self {
        Self {
            unknown: klav_touchid::windows::session::UnknownRun::default(),
        }
    }

    pub(in crate::server) fn locked(&mut self) -> bool {
        use klav_touchid::windows::session::{self, ScreenState};
        let state = session::screen_state();
        if self.unknown.push(&state)
            && let ScreenState::Unknown(signals) = &state
        {
            crate::server::log_screen_unknown(signals);
        }
        state.is_locked()
    }
}

/// A clock that keeps running while the machine sleeps (`QueryInterruptTime`).
pub(in crate::server) fn sleep_clock() -> Option<Duration> {
    clock::sleep_clock()
}

/// Keeps other processes of the same user out of `klavd`'s memory and
/// threads, and `klavd` out of error reports (P6, ADR 0054). They may still
/// see it, wait for it and end it. Fails closed: `klavd` does not start if a
/// protection cannot be applied and read back.
///
/// Side effect (R4): after this, objects created without an explicit
/// security descriptor are closed to the user too. `Stdio::piped()` and
/// anonymous pipes fail with error 5, so `klavd` never spawns piped
/// subprocesses; its files and pipe carry their own descriptors.
pub fn forbid_same_user_debuggers() -> Result<(), String> {
    use klav_touchid::windows::protect;
    // First thing in `main`, before the runtime and before any thread
    // exists that the sweep could miss (ADR 0054, R3 and R4).
    protect::restrict_process_access()
        .map_err(|e| format!("cannot protect klavd's memory: {e}"))?;
    protect::exclude_from_error_reports("klavd.exe")
        .map_err(|e| format!("cannot keep klavd out of error reports: {e}"))?;
    Ok(())
}
