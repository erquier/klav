//! What differs between systems in `klavd`: how it listens, who may connect,
//! who connected, and which clocks tell a sleep (ADR 0054). `unix.rs` is the
//! code that used to sit in `server.rs`, moved without changes; `windows.rs`
//! is the same seam over a named pipe.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::forbid_same_user_debuggers;
#[cfg(unix)]
pub(super) use unix::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::forbid_same_user_debuggers;
#[cfg(windows)]
pub(super) use windows::*;
