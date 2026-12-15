//! The Veil server's permission model and wire protocol, as pure functions (no I/O, so they build for WASM and the server and `vl` share them).

pub mod access;
pub mod agent;
pub mod changes;
pub mod ci;
pub mod encoding;
pub mod grant;
pub mod land;
pub mod pr;
pub mod project;
pub mod web;
pub mod web_secrets;
pub mod wire;
