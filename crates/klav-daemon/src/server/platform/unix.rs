//! `klavd` on Unix: a socket in the home, proven to be its own, and the peer
//! credentials of the kernel (ADR 0054). Most of this is the code that used
//! to sit in `server.rs`, moved without changes; the seam (`Listener`,
//! `Claim`, `Conn`, `admit`, `identify`, `Ticks`) is at the end.

use std::time::Duration;

use klav_client::Home;
use tokio::net::{UnixListener, UnixStream};

use crate::prompt::Source;

/// The name `klavd` binds its socket under before it is proven: in the
/// same directory, and no longer than `klavd.sock`, so it fits wherever
/// the socket's path does.
const STAGING_SOCKET: &str = "klavd.new";

/// How long `klavd` waits for its own connection at start-up.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long `klavd` waits for a queued connection before it tries its own
/// connect again, while the staging socket's backlog is full.
const PROBE_RETRY: Duration = Duration::from_millis(10);

/// A connect refused because the socket's backlog is full: `ECONNREFUSED`
/// on macOS, `EAGAIN` on Linux. A name with no listener is refused the
/// same way on macOS and retried until the timeout says the socket was
/// replaced.
fn backlog_full(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::WouldBlock
    )
}

/// Where [`bound_socket_with`] lets a test act.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(in crate::server) enum Probe {
    /// The socket is bound at the staging name.
    Bound,
    /// `klavd`'s own connection to the staging name went through.
    Connected,
}

/// The device and inode of the socket file `klavd` bound at `staging`,
/// proven and then renamed to `path` (ADR 0041 §8; findings 2 and 4 of the
/// second layer-2 review).
///
/// A socket's own descriptor doesn't give them: `fstat` on it describes the
/// socket, not the file (checked on macOS: device -1 and another inode).
/// So `klavd` reads the staging name, and proves it named its own socket:
/// it connects to it, and accepts until a connection arrives from this very
/// process (a relay bound there would forward from its own pid); any other
/// connection accepted before its own is closed unanswered, also while its
/// own connect is refused because they filled the backlog. The name must
/// still have the same inode, and still be a socket. Only then is it
/// renamed to `path`, which therefore never names a socket that isn't
/// proven, and `path` must then have that inode. A connection queued after
/// `klavd`'s own is left in the backlog: once the name is `path`, the main
/// loop accepts it like any other client's.
pub(in crate::server) async fn bound_socket(
    listener: &UnixListener,
    staging: &std::path::Path,
    path: &std::path::Path,
) -> Result<(u64, u64), String> {
    bound_socket_with(listener, staging, path, PROBE_TIMEOUT, &mut |_| {}).await
}

pub(in crate::server) async fn bound_socket_with(
    listener: &UnixListener,
    staging: &std::path::Path,
    path: &std::path::Path,
    timeout: Duration,
    pause: &mut (dyn FnMut(Probe) + Send),
) -> Result<(u64, u64), String> {
    let before = socket_file(staging)?;
    let proven = prove(listener, staging, path, before, timeout, pause).await;
    if proven.is_err() && still_ours(staging, before) {
        let _ = std::fs::remove_file(staging);
    }
    proven.map(|()| before)
}

async fn prove(
    listener: &UnixListener,
    staging: &std::path::Path,
    path: &std::path::Path,
    before: (u64, u64),
    timeout: Duration,
    pause: &mut (dyn FnMut(Probe) + Send),
) -> Result<(), String> {
    let changed = || {
        format!(
            "{}: the socket was replaced while klavd started; stop whatever else uses this KLAV_HOME and start klavd again",
            path.display()
        )
    };
    let own = i32::try_from(std::process::id()).ok();
    pause(Probe::Bound);
    let probe = async {
        // `klavd`'s own connection. A program connecting to the staging
        // name in a loop can fill its backlog first (the third layer-2
        // review, C): then the connect is refused, so `klavd` accepts and
        // drops what is queued and tries again, within the timeout.
        let mut ours: Option<UnixStream> = None;
        loop {
            if ours.is_none() {
                match UnixStream::connect(staging).await {
                    Ok(stream) => {
                        ours = Some(stream);
                        pause(Probe::Connected);
                    }
                    Err(e) if backlog_full(&e) => {}
                    Err(e) => return Err(format!("{}: {e}", staging.display())),
                }
            }
            let accepted = if ours.is_some() {
                Some(listener.accept().await)
            } else {
                // Room for the next try: one queued connection, or a
                // short wait.
                tokio::time::timeout(PROBE_RETRY, listener.accept())
                    .await
                    .ok()
            };
            let Some(accepted) = accepted else {
                continue;
            };
            let (stream, _) = accepted.map_err(|e| format!("accept: {e}"))?;
            let pid = stream.peer_cred().ok().and_then(|c| c.pid());
            if ours.is_some() && own.is_some() && pid == own {
                return Ok::<(), String>(());
            }
            // Another process at a name no client uses: not ours, and
            // never answered.
            drop(stream);
        }
    };
    tokio::time::timeout(timeout, probe)
        .await
        .map_err(|_| changed())??;
    if socket_file(staging).map_err(|_| changed())? != before {
        return Err(changed());
    }
    std::fs::rename(staging, path).map_err(|e| format!("{}: {e}", path.display()))?;
    if socket_file(path).map_err(|_| changed())? != before {
        return Err(changed());
    }
    Ok(())
}

/// The device and inode of the socket file at `path`, read without
/// following a symbolic link: anything but a socket is an error.
pub(in crate::server) fn socket_file(path: &std::path::Path) -> Result<(u64, u64), String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.file_type().is_socket() {
        return Err(format!("{}: not a socket", path.display()));
    }
    Ok((meta.dev(), meta.ino()))
}

/// Whether `path` still names the socket file `klavd` bound (ADR 0041
/// §8): a relay that renamed it away and bound its own there doesn't, and
/// neither does a symbolic link to it (finding 4 of the second layer-2
/// review).
pub(in crate::server) fn still_ours(path: &std::path::Path, id: (u64, u64)) -> bool {
    socket_file(path).is_ok_and(|found| found == id)
}

/// Keeps other processes of the same user from reading `klavd`'s memory
/// (ADR 0041 §8): on Linux, `prctl(PR_SET_DUMPABLE, 0)` stops `ptrace` and
/// `/proc/<pid>/mem` for them, whatever Yama's setting is. Elsewhere it
/// does nothing (on macOS the hardened runtime of a signed build does it).
pub fn forbid_same_user_debuggers() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    nix::sys::prctl::set_dumpable(false).map_err(|e| format!("PR_SET_DUMPABLE: {e}"))?;
    Ok(())
}

/// Only processes of the user running the daemon may talk to it (T32).
fn same_user(stream: &UnixStream) -> bool {
    match stream.peer_cred() {
        Ok(cred) => cred.uid() == nix::unistd::getuid().as_raw(),
        Err(_) => false,
    }
}

/// The program at the other end of the socket, for the Touch ID prompt
/// (T140): the kernel's pid of the peer and its executable. A hint, not
/// access control; `None` when unknown.
pub(in crate::server) fn peer_source(
    exe_dir: Option<&std::path::Path>,
    stream: &UnixStream,
) -> Option<Source> {
    let pid = stream.peer_cred().ok()?.pid()?;
    let path = klav_touchid::process_path(pid)?;
    Source::of_executable(&path, exe_dir)
}

/// A clock that keeps running while the machine sleeps (macOS
/// `CLOCK_MONOTONIC`, Linux `CLOCK_BOOTTIME`), unlike `Instant`. `None`
/// where there is none that differs from `Instant`'s.
pub(in crate::server) fn sleep_clock() -> Option<Duration> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let id = Some(nix::time::ClockId::CLOCK_BOOTTIME);
    #[cfg(target_vendor = "apple")]
    let id = Some(nix::time::ClockId::CLOCK_MONOTONIC);
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    let id: Option<nix::time::ClockId> = None;
    nix::time::clock_gettime(id?).ok().map(Duration::from)
}

pub(in crate::server) type Conn = crate::transport::Stream;

pub(in crate::server) struct Listener(tokio::net::UnixListener);

#[derive(Clone, Copy)]
pub(in crate::server) struct Claim {
    id: (u64, u64),
}

pub(in crate::server) async fn bind(home: &Home) -> Result<(Listener, Claim), String> {
    let socket = home.socket_path();
    // Bound under a name no client uses, proven to be this socket, and
    // only then renamed to the socket's path (finding 2 of the second
    // layer-2 review): a client that connects while `klavd` starts finds
    // nothing at the path, or a stale socket nobody answers, and tries
    // again; it never lands in the probe. A program that connects to the
    // staging name itself is closed unanswered if it queued before
    // `klavd`'s own connection, and served like any client once `klavd` is
    // ready if it queued after it: nothing is answered before then. The
    // rename also replaces a stale socket of a `klavd` that died (we hold
    // the lock).
    let staging = home.file(STAGING_SOCKET);
    if std::fs::symlink_metadata(&staging).is_ok() {
        std::fs::remove_file(&staging).map_err(|e| format!("{}: {e}", staging.display()))?;
    }
    let listener = tokio::net::UnixListener::bind(&staging).map_err(|e| {
        format!(
            "cannot listen on {}: {e} (paths over ~100 bytes do not fit in a Unix socket)",
            staging.display()
        )
    })?;
    klav_client::home::set_mode(&staging, 0o600).map_err(|e| e.to_string())?;
    let id = bound_socket(&listener, &staging, &socket).await?;
    Ok((Listener(listener), Claim { id }))
}

impl Listener {
    pub(in crate::server) async fn accept(&mut self) -> std::io::Result<Conn> {
        self.0.accept().await.map(|(stream, _)| stream)
    }
}

impl Claim {
    /// Whether the socket's path still names the socket `klavd` bound.
    pub(in crate::server) fn ours(&self, home: &Home) -> bool {
        still_ours(&home.socket_path(), self.id)
    }

    pub(in crate::server) fn release(&self, home: &Home) {
        // Only its own: a path that names another socket now is left alone.
        if self.ours(home) {
            let _ = std::fs::remove_file(home.socket_path());
        }
    }
}

pub(in crate::server) fn admit(conn: &Conn) -> bool {
    same_user(conn)
}

pub(in crate::server) fn identify(read: &crate::transport::ReadHalf) -> crate::peer::Identity {
    crate::peer::identify(read.as_ref())
}

/// The clocks the watchdog reads on each tick.
pub(in crate::server) struct Ticks {
    mono: std::time::Instant,
    boot: Option<Duration>,
}

impl Ticks {
    pub(in crate::server) fn now() -> Self {
        Self {
            mono: std::time::Instant::now(),
            boot: sleep_clock(),
        }
    }

    /// `(awake, asleep)`: what `Instant` moved, and what the clock that runs
    /// during sleep moved (`None` where there is none).
    pub(in crate::server) fn since(&self, earlier: &Self) -> (Duration, Option<Duration>) {
        (
            self.mono.duration_since(earlier.mono),
            self.boot
                .zip(earlier.boot)
                .map(|(n, b)| n.saturating_sub(b)),
        )
    }
}

/// Asks on each tick whether the screen is locked (macOS through the shim,
/// `false` elsewhere).
pub(in crate::server) struct ScreenWatch;

impl ScreenWatch {
    pub(in crate::server) fn new() -> Self {
        Self
    }

    pub(in crate::server) fn locked(&mut self) -> bool {
        klav_touchid::screen_locked()
    }
}
