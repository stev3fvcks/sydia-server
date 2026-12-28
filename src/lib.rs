//! `sydia-server` — a secure, dependency-light APT repository server for
//! modern jailbreak/Cydia-style repositories.
//!
//! The crate is split into a library (everything testable) and a thin binary
//! (`src/main.rs`). See `README.md` and `docs/` for the HTTP surface, on-disk
//! layout and threat model.

pub mod api;
pub mod apt;
pub mod config;
pub mod deb;
pub mod deb822;
pub mod error;
pub mod hashes;
pub mod index;
pub mod model;
pub mod security;
pub mod server;
pub mod sign;
pub mod state;
pub mod store;
pub mod token;
pub mod version;
pub mod website;
