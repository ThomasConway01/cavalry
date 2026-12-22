// Written by Thomas Conway
#![forbid(unsafe_code)]

// What a relay needs. It compiles for Cloudflare too.
pub mod action;
pub mod attack;
pub mod bundle;
pub mod clock;
pub mod crypto;
pub mod proposal;
pub mod protocol;
pub mod relay;
pub mod safety;
pub mod text;

// The program for people.
#[cfg(feature = "cli")]
pub mod apply;
#[cfg(feature = "cli")]
pub mod background;
#[cfg(feature = "cli")]
pub mod cli;
#[cfg(feature = "cli")]
pub mod config;
#[cfg(feature = "cli")]
pub mod consensus;
#[cfg(feature = "cli")]
pub mod defence;
#[cfg(feature = "cli")]
pub mod engine;
#[cfg(feature = "cli")]
pub mod fail;
#[cfg(feature = "cli")]
pub mod hardware;
#[cfg(feature = "cli")]
pub mod helper;
#[cfg(feature = "cli")]
pub mod home;
#[cfg(feature = "cli")]
pub mod link;
#[cfg(feature = "cli")]
pub mod logs;
#[cfg(feature = "cli")]
pub mod models;
#[cfg(feature = "cli")]
pub mod notify;
#[cfg(feature = "cli")]
pub mod ollama;
#[cfg(feature = "cli")]
pub mod process;
#[cfg(feature = "cli")]
pub mod prompt;
#[cfg(feature = "cli")]
pub mod redact;
#[cfg(feature = "cli")]
pub mod render;
#[cfg(feature = "cli")]
pub mod report;
#[cfg(feature = "cli")]
pub mod rescue;
#[cfg(feature = "cli")]
pub mod ui;
#[cfg(feature = "cli")]
pub mod update;
#[cfg(feature = "cli")]
pub mod watch;
