//! What differs between systems in `klavd`: how it listens, who may connect,
//! who connected, and which clocks tell a sleep (ADR 0054). `unix.rs` is the
//! code that used to sit in `server.rs`, moved without changes. The Windows
//! half (`windows.rs`, the same names and signatures) is declared here when
//! it exists.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::forbid_same_user_debuggers;
#[cfg(unix)]
pub(super) use unix::*;
