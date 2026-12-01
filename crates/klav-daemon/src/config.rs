//! `klavd`'s settings, the same on every system.

use std::time::Duration;

use klav_client::Home;

/// A local copy older than this is synced: in the background for reads
/// (ADR 0026), first for everything else.
pub const SYNC_AFTER: Duration = Duration::from_secs(30);

/// Daemon settings.
#[derive(Debug, Clone)]
pub struct Config {
    /// Account directory (the socket lives there).
    pub home: Home,
    /// Lock after this long without requests.
    pub idle_lock: Duration,
    /// Offer Touch ID (macOS, when available).
    pub touch_id: bool,
    /// Sync a local copy older than this ([`SYNC_AFTER`]).
    pub sync_after: Duration,
    /// The build this `klavd` runs, for `status` (`build.rs`); `None` when
    /// unknown (a source without Git, and the tests).
    pub build: Option<Build>,
}

/// The commit a `klavd` was built from and its committer time, which tell
/// two builds apart while the version number stays the same.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Build {
    /// The commit's hash (7 to 40 lowercase hex digits).
    pub commit: String,
    /// The commit's committer time, in Unix seconds.
    pub commit_time: u64,
}
