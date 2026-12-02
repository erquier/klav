//! Screen-lock detection from two independent signals.
//!
//! * Signal A, session flag: `WTSQuerySessionInformationW(WTSSessionInfoEx)` gives the session's
//!   `SessionFlags` (`WTS_SESSIONSTATE_LOCK` = 0 locked, `WTS_SESSIONSTATE_UNLOCK` = 1 unlocked on
//!   every supported Windows; the values are reversed only on Windows 7 / Server 2008 R2, which the
//!   port does not target) and the connection state (`WTSActive`, `WTSDisconnected`, ...).
//! * Signal B, input desktop: `OpenInputDesktop(0, FALSE, DESKTOP_SWITCHDESKTOP)`. When the secure
//!   desktop (Winlogon: lock screen, Ctrl+Alt+Del, UAC consent) owns input, a normal process is
//!   refused with `ERROR_ACCESS_DENIED`; when the user's desktop owns input it gets a handle.
//!
//! Failure policy (`screen_locked`): only positive evidence of "not ours" reports locked
//! (flag says locked, session disconnected, or `ERROR_ACCESS_DENIED` from the input desktop).
//! A failure of either API for any other reason is `Unknown` and `screen_locked()` is false:
//! those failures (service session without a desktop, `ERROR_INVALID_FUNCTION`, RPC trouble in
//! `WTSQuerySessionInformationW`) say nothing about who owns the desktop, and answering `true`
//! forever would make the vault unusable while the idle and sleep defences still run. The caller
//! logs a run of `Unknown`s once with [`UnknownRun`] (R10).
//!
//! Cost: about 1 ms per call (the WTS query is an RPC to the session manager, median 0.8 to
//! 1.1 ms, at most about 2 ms; `OpenInputDesktop` about 0.04 ms), measured in S4. `klavd` calls it
//! inline from its 2 s watch loop (R10).

use std::io;

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, HANDLE};
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CONNECTSTATE_CLASS, WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTS_SESSIONSTATE_LOCK,
    WTS_SESSIONSTATE_UNLOCK, WTSActive, WTSDisconnected, WTSFreeMemory, WTSINFOEXW,
    WTSQuerySessionInformationW, WTSSessionInfoEx,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, DESKTOP_SWITCHDESKTOP, HDESK, OpenInputDesktop,
};

/// Which signal (if any) says the screen is not available to the user's processes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScreenState {
    /// Both signals agree: the user's desktop owns input.
    Unlocked,
    /// `SessionFlags == WTS_SESSIONSTATE_LOCK` (Win+L, lock screen).
    LockedBySessionFlag,
    /// `OpenInputDesktop` refused with `ERROR_ACCESS_DENIED` (secure desktop: lock screen, UAC, Ctrl+Alt+Del).
    LockedByDesktop,
    /// The session is `WTSDisconnected` (RDP disconnect, fast user switch away).
    Disconnected,
    /// Neither signal proved a lock and at least one could not be read; the text says why.
    Unknown(String),
}

impl ScreenState {
    /// Whether this state means the screen is not the user's: a lock, the secure desktop or a
    /// disconnected session. `Unknown` is not (see the module docs).
    pub fn is_locked(&self) -> bool {
        matches!(
            self,
            Self::LockedBySessionFlag | Self::LockedByDesktop | Self::Disconnected
        )
    }
}

/// Counts consecutive [`ScreenState::Unknown`] answers so that the caller logs a run of them
/// once, not every 2 s, and never locks because of them (R10).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UnknownRun {
    run: u32,
}

impl UnknownRun {
    /// How many `Unknown`s in a row make a run worth one log line.
    pub const REPORT_AFTER: u32 = 3;

    /// Records one answer. True exactly when this is the third `Unknown` in a row; any other
    /// state starts the count again, so a later run is reported again.
    pub fn push(&mut self, state: &ScreenState) -> bool {
        if matches!(state, ScreenState::Unknown(_)) {
            self.run = self.run.saturating_add(1);
            self.run == Self::REPORT_AFTER
        } else {
            self.run = 0;
            false
        }
    }
}

/// What the WTS query said (signal A).
#[derive(Debug, Clone, PartialEq, Eq)]
enum WtsSignal {
    Read {
        state: WTS_CONNECTSTATE_CLASS,
        flags: i32,
    },
    Failed(String),
}

/// What `OpenInputDesktop` said (signal B).
#[derive(Debug, Clone, PartialEq, Eq)]
enum DesktopSignal {
    /// A handle was returned: the user's desktop has input.
    Ours,
    /// `ERROR_ACCESS_DENIED`: the secure desktop has input.
    Denied,
    Failed(String),
}

fn os_code(e: &io::Error) -> Option<u32> {
    e.raw_os_error().and_then(|c| u32::try_from(c).ok())
}

/// Frees a buffer returned by `WTSQuerySessionInformationW`.
struct WtsBuffer(*mut u16);

impl Drop for WtsBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a successful WTSQuerySessionInformationW call and is
            // freed exactly once, here.
            unsafe { WTSFreeMemory(self.0.cast()) };
        }
    }
}

/// Closes a desktop handle returned by `OpenInputDesktop`.
struct DesktopGuard(HDESK);

impl Drop for DesktopGuard {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful OpenInputDesktop call and is closed once.
        unsafe { CloseDesktop(self.0) };
    }
}

/// Reads connection state and `SessionFlags` of the current session.
fn query_session_info_ex() -> io::Result<(WTS_CONNECTSTATE_CLASS, i32)> {
    let mut buf: *mut u16 = std::ptr::null_mut();
    let mut bytes: u32 = 0;
    // SAFETY: both out-pointers are valid for the call; WTS_CURRENT_SERVER_HANDLE and
    // WTS_CURRENT_SESSION are the documented "this server, this session" values.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut buf,
            &mut bytes,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = WtsBuffer(buf);
    let needed = std::mem::size_of::<WTSINFOEXW>();
    if guard.0.is_null() || usize::try_from(bytes).is_ok_and(|b| b < needed) {
        return Err(io::Error::other(format!(
            "WTSSessionInfoEx returned {bytes} bytes, expected at least {needed}"
        )));
    }
    // SAFETY: the buffer is non-null and at least size_of::<WTSINFOEXW>() bytes long (checked
    // above) and stays alive until `guard` drops; `read_unaligned` avoids any alignment
    // assumption about the WTS allocation; WTSINFOEXW is plain data (Copy).
    let info: WTSINFOEXW = unsafe { guard.0.cast::<WTSINFOEXW>().read_unaligned() };
    if info.Level != 1 {
        return Err(io::Error::other(format!(
            "WTSINFOEXW.Level is {}, expected 1",
            info.Level
        )));
    }
    // SAFETY: Level == 1 means the `WTSInfoExLevel1` arm of the union is the active one.
    let level1 = unsafe { info.Data.WTSInfoExLevel1 };
    Ok((level1.SessionState, level1.SessionFlags))
}

fn wts_signal() -> WtsSignal {
    match query_session_info_ex() {
        Ok((state, flags)) => WtsSignal::Read { state, flags },
        Err(e) => WtsSignal::Failed(format!("WTSQuerySessionInformationW: {e}")),
    }
}

fn desktop_signal() -> DesktopSignal {
    // SAFETY: no pointers are passed; on success the returned handle is owned by `DesktopGuard`.
    let h: HANDLE = unsafe { OpenInputDesktop(0, 0, DESKTOP_SWITCHDESKTOP) };
    if h.is_null() {
        let e = io::Error::last_os_error();
        return if os_code(&e) == Some(ERROR_ACCESS_DENIED) {
            DesktopSignal::Denied
        } else {
            DesktopSignal::Failed(format!("OpenInputDesktop: {e}"))
        };
    }
    drop(DesktopGuard(h));
    DesktopSignal::Ours
}

/// Pure decision table; precedence: disconnected, session flag, desktop, then agreement.
fn classify(wts: &WtsSignal, desk: &DesktopSignal) -> ScreenState {
    // `SessionFlags` is a LONG; the documented constants are u32 (UNKNOWN = 0xFFFFFFFF).
    let lock = i32::try_from(WTS_SESSIONSTATE_LOCK).ok();
    let unlock = i32::try_from(WTS_SESSIONSTATE_UNLOCK).ok();
    if let WtsSignal::Read { state, flags } = wts {
        if *state == WTSDisconnected {
            return ScreenState::Disconnected;
        }
        if Some(*flags) == lock {
            return ScreenState::LockedBySessionFlag;
        }
    }
    if *desk == DesktopSignal::Denied {
        return ScreenState::LockedByDesktop;
    }
    match (wts, desk) {
        (WtsSignal::Read { state, flags }, DesktopSignal::Ours)
            if *state == WTSActive && Some(*flags) == unlock =>
        {
            ScreenState::Unlocked
        }
        _ => ScreenState::Unknown(format!("wts={wts:?}, desktop={desk:?}")),
    }
}

/// Same decision but exposing which signal said so, for logs and tests.
pub fn screen_state() -> ScreenState {
    classify(&wts_signal(), &desktop_signal())
}

/// True when the interactive session is locked or the secure desktop is showing (Win+L, UAC consent,
/// Ctrl+Alt+Del screen), or the session is disconnected. `Unknown` is reported as false (see the
/// module docs for the justification). Never panics, never blocks beyond the two OS calls.
pub fn screen_locked() -> bool {
    screen_state().is_locked()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn read(state: WTS_CONNECTSTATE_CLASS, flags: i32) -> WtsSignal {
        WtsSignal::Read { state, flags }
    }

    #[test]
    fn decision_table() {
        let failed = || WtsSignal::Failed("x".into());
        let dfailed = || DesktopSignal::Failed("y".into());
        let unknown = |s: &ScreenState| matches!(s, ScreenState::Unknown(_));

        assert_eq!(
            classify(&read(WTSActive, 1), &DesktopSignal::Ours),
            ScreenState::Unlocked
        );
        assert_eq!(
            classify(&read(WTSActive, 0), &DesktopSignal::Ours),
            ScreenState::LockedBySessionFlag
        );
        assert_eq!(
            classify(&read(WTSActive, 0), &DesktopSignal::Denied),
            ScreenState::LockedBySessionFlag
        );
        assert_eq!(
            classify(&read(WTSActive, 1), &DesktopSignal::Denied),
            ScreenState::LockedByDesktop
        );
        assert_eq!(
            classify(&failed(), &DesktopSignal::Denied),
            ScreenState::LockedByDesktop
        );
        assert_eq!(
            classify(&read(WTSDisconnected, 1), &DesktopSignal::Ours),
            ScreenState::Disconnected
        );
        assert_eq!(
            classify(&read(WTSDisconnected, 0), &DesktopSignal::Denied),
            ScreenState::Disconnected
        );
        // One signal missing or uninformative: never "Unlocked", never "locked".
        assert!(unknown(&classify(&failed(), &DesktopSignal::Ours)));
        assert!(unknown(&classify(&read(WTSActive, 1), &dfailed())));
        assert!(unknown(&classify(&failed(), &dfailed())));
        // WTS_SESSIONSTATE_UNKNOWN (0xFFFFFFFF as LONG)
        assert!(unknown(&classify(
            &read(WTSActive, -1),
            &DesktopSignal::Ours
        )));
    }

    #[test]
    fn unlocked_in_this_interactive_session() {
        if std::env::var_os("CI").is_some() {
            // CI runs in a service/non-interactive session: the expected state may differ there.
            return;
        }
        let diag = format!("wts={:?} desktop={:?}", wts_signal(), desktop_signal());
        assert_eq!(screen_state(), ScreenState::Unlocked, "signals: {diag}");
        assert!(!screen_locked(), "signals: {diag}");
    }

    #[test]
    fn session_info_ex_reports_active_and_unlocked_flag() {
        if std::env::var_os("CI").is_some() {
            // Same as above: a CI session need not be an active, unlocked desktop.
            return;
        }
        let (state, flags) = query_session_info_ex().expect("WTSSessionInfoEx must work");
        assert_eq!(state, WTSActive, "WTS state={state} flags={flags}");
        assert_eq!(
            i32::try_from(WTS_SESSIONSTATE_UNLOCK),
            Ok(flags),
            "WTS state={state} flags={flags}"
        );
    }

    #[test]
    fn is_cheap_and_repeatable() {
        // Best of 5 batches of 100 calls: robust against a noisy build machine, still proves cost.
        // S4 measured about 0.5 ms warm; the bound is R10's "about 1 ms".
        const N: u32 = 100;
        let avg = (0..5)
            .map(|_| {
                let t = Instant::now();
                for _ in 0..N {
                    let _ = screen_locked();
                }
                t.elapsed() / N
            })
            .min()
            .unwrap_or_default();
        assert!(
            avg < std::time::Duration::from_millis(1),
            "average {avg:?} >= 1 ms"
        );
    }

    #[test]
    fn only_positive_evidence_is_locked() {
        assert!(!ScreenState::Unlocked.is_locked());
        assert!(!ScreenState::Unknown("x".into()).is_locked());
        assert!(ScreenState::LockedBySessionFlag.is_locked());
        assert!(ScreenState::LockedByDesktop.is_locked());
        assert!(ScreenState::Disconnected.is_locked());
    }

    #[test]
    fn unknown_run_reports_the_third_unknown_in_a_row_once() {
        let unknown = ScreenState::Unknown("wts=Failed".into());
        let mut run = UnknownRun::default();
        assert!(!run.push(&unknown));
        assert!(!run.push(&unknown));
        assert!(run.push(&unknown));
        // The same run is not reported again.
        assert!(!run.push(&unknown));
        assert!(!run.push(&unknown));
    }

    #[test]
    fn unknown_run_starts_again_after_any_other_state() {
        let unknown = ScreenState::Unknown("desktop=Failed".into());
        for other in [
            ScreenState::Unlocked,
            ScreenState::LockedBySessionFlag,
            ScreenState::LockedByDesktop,
            ScreenState::Disconnected,
        ] {
            let mut run = UnknownRun::default();
            assert!(!run.push(&unknown));
            assert!(!run.push(&unknown));
            assert!(!run.push(&other), "{other:?}");
            assert!(!run.push(&unknown));
            assert!(!run.push(&unknown));
            assert!(run.push(&unknown), "a new run after {other:?} is reported");
        }
    }

    #[test]
    fn unknown_run_does_not_overflow() {
        let unknown = ScreenState::Unknown(String::new());
        let mut run = UnknownRun { run: u32::MAX - 1 };
        assert!(!run.push(&unknown));
        assert!(!run.push(&unknown));
        assert_eq!(run.run, u32::MAX);
    }
}
