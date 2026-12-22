// Written by Thomas Conway
//! The relay: it admits nodes, keeps swarms apart, and hands out work. It
//! cannot read incidents or proposals of a swarm that uses a secret.

pub mod core;
mod http;
pub mod server;

pub use server::{Admission, Event, Relay, Settings, config};
