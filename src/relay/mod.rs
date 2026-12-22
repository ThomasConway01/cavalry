// Written by Thomas Conway
//! The relay: it admits nodes, keeps swarms apart, and hands out work. It
//! cannot read incidents or proposals of a swarm that uses a secret.

pub mod core;
pub mod hub;
pub mod pages;
pub mod stats;

#[cfg(feature = "cli")]
mod http;
#[cfg(feature = "cli")]
mod server;

pub use hub::{Admission, Event};
#[cfg(feature = "cli")]
pub use server::{Relay, Settings, config};
