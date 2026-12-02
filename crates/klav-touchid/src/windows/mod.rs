//! Windows platform shim (ADR 0054): the only `unsafe` for this port.
//! Each submodule wraps a small set of Win32 calls behind a safe API.

pub mod clock;
pub mod console;
pub mod files;
pub mod peer;
pub mod pipe;
pub mod process;
pub mod procpath;
pub mod protect;
pub mod security;
pub mod session;
