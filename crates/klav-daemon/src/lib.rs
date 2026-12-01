//! `klavd`: the Klav local daemon. It keeps one account unlocked in
//! memory so that `klav` (and the browser extension, through
//! `klav-native-host`, see [`native`]) do not ask
//! for the master password on every command, and locks it again after a
//! period of inactivity or when the machine sleeps.
//!
//! It listens on a Unix socket in `$KLAV_HOME` (directory 0700, socket
//! 0600) and only talks to processes of the same user (peer credentials).
//! The protocol is newline-delimited JSON, versioned, and documented in
//! `docs/klavd.md`.

//!
//! Without the default `server` feature only the client side is built
//! ([`client`], [`protocol`] and [`native`]), for the Mac app (ADR 0027).

#[cfg(all(feature = "server", unix))]
mod browser;
pub mod client;
#[cfg(feature = "server")]
mod config;
#[cfg(all(feature = "server", unix))]
mod imports;
pub mod native;
#[cfg(all(feature = "server", unix))]
pub mod peer;
#[cfg(all(feature = "server", not(unix)))]
#[path = "peer_unsupported.rs"]
pub mod peer;
#[cfg(all(feature = "server", unix))]
mod presence;
#[cfg(all(feature = "server", unix))]
mod prompt;
pub mod protocol;
#[cfg(all(feature = "server", unix))]
mod server;
#[cfg(all(feature = "server", not(unix)))]
#[path = "server_unsupported.rs"]
mod server;
#[cfg(all(feature = "server", unix))]
mod touchid;
mod transport;
pub mod uv;

#[cfg(feature = "server")]
pub use config::{Build, Config, SYNC_AFTER};
#[cfg(feature = "server")]
pub use server::{forbid_same_user_debuggers, serve};
