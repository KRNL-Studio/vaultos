//! The VaultOS daemon (`vaultosd`): one process owns the vault and serves the agent API,
//! ported from `api.js`, over a Unix socket in the private data folder.
//!
//! `api` routes requests and enforces agent permissions; `server` is the transport, the
//! session file and the background guard. See `docs/AGENTS.md`.

pub mod access;
pub mod api;
pub mod autosync;
pub mod browser;
pub mod enrollment;
pub mod human;
mod jobs;
mod remote;
pub mod server;
pub mod ssh_agent;
pub mod unlock;
