// Written by Thomas Conway
//! Errors meant for people: what went wrong, and what to do about it.

use std::fmt;

/// Exit codes are stable so scripts and agents can branch on them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    General = 1,
    Usage = 2,
    Ollama = 3,
    Relay = 4,
    NoHelp = 5,
}

impl Exit {
    /// Reads the exit code of another Cavalry process.
    pub fn from_code(code: Option<i32>) -> Self {
        let all = [Exit::Usage, Exit::Ollama, Exit::Relay, Exit::NoHelp];
        all.into_iter().find(|exit| Some(*exit as i32) == code).unwrap_or(Exit::General)
    }
}

#[derive(Debug)]
pub struct Failure {
    pub what: String,
    pub fixes: Vec<String>,
    pub exit: Exit,
}

pub fn fail(what: impl Into<String>) -> Failure {
    Failure { what: what.into(), fixes: Vec::new(), exit: Exit::General }
}

impl Failure {
    /// Adds a next step. Text between backticks is shown as a command.
    pub fn fix(mut self, step: impl Into<String>) -> Self {
        self.fixes.push(step.into());
        self
    }

    pub fn exit(mut self, exit: Exit) -> Self {
        self.exit = exit;
        self
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.what)
    }
}

impl std::error::Error for Failure {}
