//! Interrupt-time clocks: one that counts machine sleep, one that does not.
//!
//! `QueryInterruptTime` ("biased") includes time spent in sleep/hibernate;
//! `QueryUnbiasedInterruptTime` excludes it. Both count 100 ns ticks since boot.
//! A machine sleep shows up as `sleep_clock() - awake_clock()` growing.

use std::time::Duration;

use windows_sys::Win32::System::WindowsProgramming::{
    QueryInterruptTime, QueryUnbiasedInterruptTime,
};

const TICKS_PER_SEC: u64 = 10_000_000;
const NANOS_PER_TICK: u64 = 100;

/// Converts 100 ns ticks to a `Duration` with integer math only.
fn ticks_to_duration(ticks: u64) -> Option<Duration> {
    let secs = ticks / TICKS_PER_SEC;
    let nanos = u32::try_from((ticks % TICKS_PER_SEC) * NANOS_PER_TICK).ok()?;
    Some(Duration::new(secs, nanos))
}

/// `QueryInterruptTime` has no failure return value (it returns `void`).
fn read_interrupt_time() -> u64 {
    let mut ticks: u64 = 0;
    // SAFETY: `ticks` is a valid, writable u64 for the whole call; the function only writes it.
    unsafe { QueryInterruptTime(&mut ticks) };
    ticks
}

/// `QueryUnbiasedInterruptTime` fails only for a null pointer; we still check the BOOL.
fn read_unbiased_interrupt_time() -> Option<u64> {
    let mut ticks: u64 = 0;
    // SAFETY: `ticks` is a valid, writable u64 for the whole call; the function only writes it.
    let ok = unsafe { QueryUnbiasedInterruptTime(&mut ticks) };
    (ok != 0).then_some(ticks)
}

/// A clock that keeps running while the machine sleeps (QueryInterruptTime). None if the call fails.
pub fn sleep_clock() -> Option<Duration> {
    ticks_to_duration(read_interrupt_time())
}

/// The clock that stops while the machine sleeps (QueryUnbiasedInterruptTime). None if the call fails.
pub fn awake_clock() -> Option<Duration> {
    ticks_to_duration(read_unbiased_interrupt_time()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::sleep;

    #[test]
    fn tick_conversion_is_exact() {
        assert_eq!(ticks_to_duration(0), Some(Duration::ZERO));
        assert_eq!(ticks_to_duration(1), Some(Duration::from_nanos(100)));
        assert_eq!(ticks_to_duration(10_000_000), Some(Duration::from_secs(1)));
        assert_eq!(
            ticks_to_duration(15_000_001),
            Some(Duration::new(1, 500_000_100))
        );
        // u64::MAX must not overflow or panic.
        assert!(ticks_to_duration(u64::MAX).is_some());
    }

    #[test]
    fn both_clocks_are_monotonic_over_200ms() {
        let (s0, a0) = (sleep_clock().unwrap(), awake_clock().unwrap());
        sleep(Duration::from_millis(200));
        let (s1, a1) = (sleep_clock().unwrap(), awake_clock().unwrap());
        assert!(s1 > s0, "sleep clock did not advance: {s0:?} -> {s1:?}");
        assert!(a1 > a0, "awake clock did not advance: {a0:?} -> {a1:?}");
    }

    #[test]
    fn both_clocks_track_a_500ms_sleep_and_do_not_diverge() {
        let (s0, a0) = (sleep_clock().unwrap(), awake_clock().unwrap());
        sleep(Duration::from_millis(500));
        let (s1, a1) = (sleep_clock().unwrap(), awake_clock().unwrap());
        let tol = Duration::from_millis(100);
        let target = Duration::from_millis(500);
        for (name, d) in [("sleep", s1 - s0), ("awake", a1 - a0)] {
            assert!(
                d + tol >= target && d <= target + tol,
                "{name} clock advanced {d:?}, expected ~500 ms"
            );
        }
        // No machine sleep happened: the gap between the clocks must not grow.
        let gap0 = s0.saturating_sub(a0);
        let gap1 = s1.saturating_sub(a1);
        let growth = gap1.saturating_sub(gap0);
        assert!(
            growth <= Duration::from_millis(20),
            "interrupt - unbiased grew by {growth:?} without a machine sleep"
        );
    }
}
