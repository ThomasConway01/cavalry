// Written by Thomas Conway
//! The terminal. Everything a person sees goes through here.
//!
//! Colour has a meaning and is never the only sign of it: green is agreed or
//! done, yellow needs a second look, red is an attack or a refusal, and cyan is
//! something to type. Output that goes into a file or a pipe is plain text.

use std::fmt::Write as _;
use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use console::{Emoji, Term, measure_text_width, style, truncate_str};
use serde::Serialize;
use serde_json::{Value, json};

use crate::background::Log;
use crate::clock;
use crate::fail::{Exit, Failure};

const MARGIN: &str = "  ";
const LABEL: usize = 12;
/// Longer lines are hard to read.
const MAX_WIDTH: usize = 104;

/// The sign at the start of a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mark {
    Done,
    /// Nothing wrong, but nobody else has confirmed it.
    Open,
    Caution,
    Bad,
    Attack,
    Waiting,
    /// A spinner. The value picks the frame.
    Busy(usize),
}

impl Mark {
    pub fn paint(self) -> String {
        const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        const PLAIN: [&str; 4] = ["|", "/", "-", "\\"];
        match self {
            Mark::Done => style(Emoji("✓", "+")).green().to_string(),
            Mark::Open => style(Emoji("○", "o")).to_string(),
            Mark::Caution => style("!").yellow().bold().to_string(),
            Mark::Bad => style(Emoji("✗", "x")).red().to_string(),
            Mark::Attack => style(Emoji("●", "*")).red().to_string(),
            Mark::Waiting => style(Emoji("·", ".")).dim().to_string(),
            Mark::Busy(n) => {
                style(Emoji(SPINNER[n % SPINNER.len()], PLAIN[n % PLAIN.len()])).cyan().to_string()
            }
        }
    }

    /// The spinner frame for a moment in time.
    pub fn busy(elapsed: Duration) -> Self {
        Mark::Busy((elapsed.as_millis() / 100) as usize)
    }
}

pub fn bold(text: impl ToString) -> String {
    style(text.to_string()).bold().to_string()
}

pub fn dim(text: impl ToString) -> String {
    style(text.to_string()).dim().to_string()
}

pub fn green(text: impl ToString) -> String {
    style(text.to_string()).green().to_string()
}

pub fn yellow(text: impl ToString) -> String {
    style(text.to_string()).yellow().to_string()
}

pub fn red(text: impl ToString) -> String {
    style(text.to_string()).red().to_string()
}

/// Something to type.
pub fn command(text: impl ToString) -> String {
    style(text.to_string()).cyan().to_string()
}

/// Shows text between backticks as a command. Without colour the backticks stay.
pub fn marked(text: &str) -> String {
    if !console::colors_enabled() || !text.matches('`').count().is_multiple_of(2) {
        return text.to_owned();
    }
    let parts = text.split('`').enumerate();
    parts.map(|(i, part)| if i % 2 == 1 { command(part) } else { part.to_owned() }).collect()
}

/// Pads to a width that does not count colours.
pub fn pad(text: &str, width: usize) -> String {
    let gap = width.saturating_sub(measure_text_width(text));
    format!("{text}{}", " ".repeat(gap))
}

/// Pads on the left, for numbers.
pub fn pad_left(text: &str, width: usize) -> String {
    let gap = width.saturating_sub(measure_text_width(text));
    format!("{}{text}", " ".repeat(gap))
}

/// Breaks text at spaces.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut used = 0;
    for word in text.split(' ') {
        let size = measure_text_width(word);
        if used > 0 && used + 1 + size > width {
            lines.push(std::mem::take(&mut line));
            used = 0;
        }
        if used > 0 {
            line.push(' ');
            used += 1;
        }
        line.push_str(word);
        used += size;
    }
    lines.push(line);
    lines
}

#[derive(Clone, Debug)]
pub struct Ui {
    term: Term,
    /// Where a background process writes, since it has no terminal.
    log: Option<Arc<Mutex<Log>>>,
    json: bool,
    /// True when lines that were already printed can be replaced.
    can_redraw: bool,
    /// True right after an empty line, because two of them look like a mistake.
    is_spaced: Arc<AtomicBool>,
}

impl Ui {
    pub fn new(json: bool) -> Self {
        let term = Term::stdout();
        // On Windows this also switches the console to escape sequences.
        let features = term.features();
        let has_escapes = features.colors_supported();
        let is_dumb = std::env::var("TERM").is_ok_and(|t| t == "dumb");
        let can_redraw = !json && features.is_attended() && !is_dumb && (has_escapes || cfg!(unix));
        Ui { term, log: None, json, can_redraw, is_spaced: Arc::default() }
    }

    pub fn to_log(json: bool, log: Log) -> Self {
        let log = Some(Arc::new(Mutex::new(log)));
        Ui { term: Term::stdout(), log, json, can_redraw: false, is_spaced: Arc::default() }
    }

    pub fn is_json(&self) -> bool {
        self.json
    }

    /// True when there is a person who can answer a question.
    pub fn is_interactive(&self) -> bool {
        !self.json && self.log.is_none() && self.term.is_term() && std::io::stdin().is_terminal()
    }

    /// The width for text. Files get lines of any length.
    pub fn width(&self) -> usize {
        match self.term.size_checked() {
            Some((_, columns)) => usize::from(columns).clamp(40, MAX_WIDTH),
            None => usize::from(u16::MAX),
        }
    }

    fn put(&self, line: &str) {
        if !self.json {
            self.write_line(line);
            self.is_spaced.store(line.is_empty(), Relaxed);
        }
    }

    fn write_line(&self, line: &str) {
        match &self.log {
            Some(log) => log.lock().unwrap_or_else(PoisonError::into_inner).write_line(line),
            // Nobody reads the rest once a pipe is closed.
            None => _ = self.term.write_line(line),
        }
    }

    pub fn blank(&self) {
        if !self.is_spaced.load(Relaxed) {
            self.put("");
        }
    }

    /// The first line of a command.
    pub fn title(&self, title: &str, about: &str) {
        self.blank();
        let about = if about.is_empty() { String::new() } else { format!("  {}", dim(about)) };
        self.put(&format!("{MARGIN}{}{about}", bold(title)));
        self.blank();
    }

    pub fn heading(&self, text: &str) {
        self.blank();
        self.put(&format!("{MARGIN}{}", bold(text)));
    }

    /// `Label       value`, with long values wrapped under themselves.
    pub fn row(&self, label: &str, value: impl ToString) {
        let indent = MARGIN.len() + LABEL;
        let value = marked(&value.to_string());
        for (index, line) in wrap(&value, self.width() - indent).iter().enumerate() {
            let label = if index == 0 { label } else { "" };
            self.put(&format!("{MARGIN}{}{line}", pad(&dim(label), LABEL)));
        }
    }

    pub fn text(&self, text: &str) {
        self.indented(MARGIN, text);
    }

    /// A paragraph that starts further to the right.
    pub fn indented(&self, indent: &str, text: &str) {
        for line in wrap(&marked(text), self.width() - indent.len()) {
            self.put(&format!("{indent}{line}"));
        }
    }

    /// A line that is already formatted. It is cut off instead of wrapped.
    pub fn line(&self, line: &str) {
        self.put(&format!("{MARGIN}{}", truncate_str(line, self.width() - MARGIN.len(), "…")));
    }

    pub fn mark(&self, mark: Mark, text: &str) {
        for (index, line) in wrap(&marked(text), self.width() - 4).iter().enumerate() {
            let sign = if index == 0 { mark.paint() } else { " ".into() };
            self.put(&format!("{MARGIN}{sign} {line}"));
        }
    }

    /// Rules or commands. Long lines are cut on a terminal, and the return value
    /// says whether that happened.
    pub fn code(&self, text: &str) -> bool {
        let width = self.width() - 4;
        let mut is_cut = false;
        for line in text.lines() {
            let short = truncate_str(line, width, "…");
            is_cut |= short.len() != line.len();
            let is_comment = line.trim_start().starts_with('#');
            let line = if is_comment { dim(short) } else { short.into_owned() };
            self.put(format!("    {line}").trim_end());
        }
        is_cut
    }

    /// Something that happened, for commands that keep running. `details` is
    /// what `--json` prints.
    pub fn event(&self, name: &str, details: Value, mark: Mark, text: &str) {
        if self.json {
            let mut event = json!({ "at": clock::now_rfc3339(), "event": name });
            if let (Some(event), Value::Object(details)) = (event.as_object_mut(), details) {
                event.extend(details);
            }
            self.write_line(&event.to_string());
            return;
        }
        let time = dim(clock::wall_clock());
        for (index, line) in wrap(&marked(text), self.width() - 14).iter().enumerate() {
            match index {
                0 => self.put(&format!("{MARGIN}{time}  {} {line}", mark.paint())),
                _ => self.put(&format!("{:14}{line}", "")),
            }
        }
    }

    /// The result of a command, for `--json`.
    pub fn json(&self, value: &impl Serialize) {
        if self.json {
            let text = serde_json::to_string_pretty(value).expect("results can be serialized");
            self.write_line(&text);
        }
    }

    /// Asks a question. The answer is empty when nobody is there.
    pub fn ask(&self, question: &str) -> String {
        if !self.is_interactive() {
            return String::new();
        }
        let _ = self.term.write_str(&format!("{MARGIN}{} ", bold(question)));
        self.is_spaced.store(false, Relaxed);
        let mut answer = String::new();
        let _ = std::io::stdin().read_line(&mut answer);
        answer.trim().to_owned()
    }

    /// Anything but a clear yes is a no.
    /// Like [`Ui::ask`], but what is typed does not show up on the screen.
    pub fn ask_secret(&self, question: &str) -> String {
        if !self.is_interactive() {
            return String::new();
        }
        let _ = self.term.write_str(&format!("  {} ", bold(question)));
        self.term.read_secure_line().unwrap_or_default().trim().to_owned()
    }

    pub fn confirm(&self, question: &str) -> bool {
        let answer = self.ask(&format!("{question} [y/N]"));
        matches!(answer.to_lowercase().as_str(), "y" | "yes")
    }

    /// Explains an error and returns the exit code.
    pub fn error(&self, error: &anyhow::Error) -> u8 {
        let failure = error.downcast_ref::<Failure>();
        let exit = failure.map_or(Exit::General, |f| f.exit) as u8;
        let fixes = failure.map(|f| f.fixes.as_slice()).unwrap_or_default();
        let what = capitalized(&format!("{error:#}"));
        if self.json {
            self.json(&json!({ "error": what, "next_steps": fixes, "exit_code": exit }));
            return exit;
        }
        let mut text = format!("\n{MARGIN}{} {}\n", Mark::Bad.paint(), bold(what));
        if !fixes.is_empty() {
            text.push('\n');
        }
        for fix in fixes {
            let _ = writeln!(text, "{MARGIN}  {}", marked(fix));
        }
        match self.log {
            Some(_) => self.write_line(&text),
            None => _ = Term::stderr().write_line(&text),
        }
        exit
    }

    pub fn live(&self) -> Live {
        Live { ui: self.clone(), drawn: 0, was_spaced: false }
    }
}

/// The same text with a capital letter in front.
pub fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map_or(String::new(), |first| first.to_uppercase().collect::<String>() + chars.as_str())
}

/// Lines at the end of the output that change in place.
#[derive(Debug)]
pub struct Live {
    ui: Ui,
    drawn: usize,
    /// True when an empty line comes before the first drawn one.
    was_spaced: bool,
}

impl Live {
    /// False when output goes to a file. Print each change as its own line then.
    pub fn is_live(&self) -> bool {
        self.ui.can_redraw
    }

    /// Replaces what was drawn before. One write per frame, so nothing flickers.
    pub fn draw(&mut self, lines: &[String]) {
        if !self.ui.can_redraw {
            return;
        }
        let (rows, columns) = self.ui.term.size_checked().unwrap_or((24, 80));
        let lines = &lines[..lines.len().min(usize::from(rows).saturating_sub(2))];
        let mut frame = String::new();
        match self.drawn {
            0 => self.was_spaced = self.ui.is_spaced.load(Relaxed),
            drawn => _ = write!(frame, "\x1b[{drawn}A"),
        }
        for line in lines {
            let line = truncate_str(line, usize::from(columns).saturating_sub(3), "…");
            let _ = write!(frame, "\r\x1b[2K{MARGIN}{line}\n");
        }
        // Clears what is left of a longer frame.
        frame.push_str("\r\x1b[J");
        self.drawn = lines.len();
        let _ = self.ui.term.write_str(&frame);
        self.ui.is_spaced.store(lines.is_empty() && self.was_spaced, Relaxed);
    }

    /// Removes the lines again.
    pub fn clear(&mut self) {
        self.draw(&[]);
    }
}

/// `━━━━━━━━──────`, filled up to a share between 0 and 1.
pub fn bar(share: f64, width: usize) -> String {
    let full = (share.clamp(0.0, 1.0) * width as f64).round() as usize;
    let part = |emoji: Emoji, n: usize| emoji.to_string().repeat(n);
    format!(
        "{}{}",
        style(part(Emoji("━", "="), full)).cyan(),
        style(part(Emoji("─", "-"), width - full)).dim()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_wraps_at_spaces() {
        assert_eq!(wrap("one two three", 7), ["one two", "three"]);
        assert_eq!(wrap("incomprehensible is long", 5), ["incomprehensible", "is", "long"]);
        assert_eq!(wrap("", 5), [""]);
        let styled = format!("a {} b", style("red").red().force_styling(true));
        assert_eq!(wrap(&styled, 7).len(), 1, "colours take no space");
    }

    #[test]
    fn padding_ignores_colours() {
        let styled = style("ab").green().force_styling(true).to_string();
        assert_eq!(measure_text_width(&pad(&styled, 6)), 6);
        assert_eq!(pad("abcdef", 3), "abcdef");
        assert_eq!(pad_left("7", 3), "  7");
    }

    #[test]
    fn bars_have_a_fixed_width() {
        for share in [-1.0, 0.0, 0.33, 1.0, 7.0, f64::NAN] {
            assert_eq!(measure_text_width(&bar(share, 20)), 20, "{share}");
        }
    }

    #[test]
    fn errors_start_with_a_capital() {
        assert_eq!(capitalized("could not read x"), "Could not read x");
        assert_eq!(capitalized(""), "");
    }
}
