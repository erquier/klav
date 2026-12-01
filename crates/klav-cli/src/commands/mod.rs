//! One module per command group.

pub(crate) mod account;
pub(crate) mod agent;
pub(crate) mod agent_actions;
pub(crate) mod agent_env;
pub(crate) mod client;
pub(crate) mod client_mcp;
pub(crate) mod deletion;
pub(crate) mod env;
pub(crate) mod extension;
pub(crate) mod generate;
pub(crate) mod generated;
pub(crate) mod health;
pub(crate) mod import;
pub(crate) mod inject;
pub(crate) mod item;
pub(crate) mod log;
pub(crate) mod presence;
pub(crate) mod proxy;
#[cfg(unix)]
pub(crate) mod proxy_local;
#[cfg(not(unix))]
#[path = "proxy_local_unsupported.rs"]
pub(crate) mod proxy_local;
pub(crate) mod proxy_pg;
pub(crate) mod proxy_preset;
pub(crate) mod proxy_sandboxes;
pub(crate) mod run;
pub(crate) mod sandbox;
pub(crate) mod secret_request;
pub(crate) mod skill;
pub(crate) mod task;
pub(crate) mod vault;
