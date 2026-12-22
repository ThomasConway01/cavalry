// Written by Thomas Conway
//! Makes untrusted text safe to show or log.
//!
//! Log lines and peer messages are attacker controlled. Printed raw, they could
//! move the cursor, recolour the terminal, or hide characters from the reader.

/// Characters that change how text is read without being visible themselves:
/// control codes, bidirectional overrides, zero width characters and tags.
pub fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}'
            | '\u{17B4}' | '\u{17B5}' | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E0FFF}')
}

/// Returns one printable line of at most `max` characters.
pub fn clean(text: &str, max: usize) -> String {
    let mut out = String::with_capacity(text.len().min(max.saturating_mul(4)));
    let mut count = 0;
    let mut gap = false;
    let mut resume = 0;
    for (at, c) in text.char_indices() {
        if at < resume {
            continue;
        }
        if c.is_whitespace() {
            gap = !out.is_empty();
            continue;
        }
        if is_hidden(c) {
            if c == '\x1b' {
                resume = at + 1 + colour_code(&text.as_bytes()[at + 1..]);
            }
            continue;
        }
        if gap {
            out.push(' ');
            count += 1;
            gap = false;
        }
        if count + 1 > max {
            shorten(&mut out);
            break;
        }
        out.push(c);
        count += 1;
    }
    out
}

/// The length of what follows an escape character to set a colour or move the
/// cursor, such as `[31m`. Anything else stays visible, so nobody can hide text
/// from the reader in a made up sequence.
fn colour_code(after: &[u8]) -> usize {
    if after.first() != Some(&b'[') {
        return 0;
    }
    let digits =
        after[1..].iter().take_while(|b| b.is_ascii_digit() || matches!(b, b';' | b'?')).count();
    match after.get(1 + digits) {
        Some(end) if end.is_ascii_alphabetic() => digits + 2,
        _ => 0,
    }
}

fn shorten(out: &mut String) {
    out.pop();
    while out.ends_with(' ') {
        out.pop();
    }
    out.push('…');
}

/// What a model or another person wrote. Text in backticks would look like a
/// command to type, so it gets quotes. Long text ends after a whole sentence.
pub fn prose(text: &str, max: usize) -> String {
    let text = clean(text, text.len()).replace('`', "'");
    let Some((end, _)) = text.char_indices().nth(max) else { return text };
    let stop = text[..end].rmatch_indices(". ").map(|(at, _)| at + 1).next();
    match stop.or_else(|| text[..end].ends_with('.').then_some(end)) {
        Some(stop) if stop > end / 3 => text[..stop].to_owned(),
        _ => clean(&text, max),
    }
}

/// `1234567` becomes `1,234,567`.
pub fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// `1 rule`, `2 rules`.
pub fn count(n: usize, one: &str, many: &str) -> String {
    format!("{} {}", thousands(n as u64), if n == 1 { one } else { many })
}

/// `a`, `a and b`, `a, b and c`.
pub fn list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [head @ .., last] => format!("{} and {last}", head.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_terminal_escapes_and_hidden_characters() {
        assert_eq!(clean("\x1b[2J\x1b[1;31mred\x1b[0m\x07", 80), "red");
        assert_eq!(clean("\x1b]0;payload\x07 \x1b[' OR 1=1", 80), "]0;payload [' OR 1=1");
        assert_eq!(clean("safe\u{202e}txt.exe\u{200b}", 80), "safetxt.exe");
        assert_eq!(clean("a\r\nb\tc", 80), "a b c");
        assert_eq!(clean("tag\u{E0041}s", 80), "tags");
    }

    #[test]
    fn truncates_on_characters_not_bytes() {
        assert_eq!(clean("ééééé", 3), "éé…");
        assert_eq!(clean("abc", 3), "abc");
        assert_eq!(clean("", 3), "");
    }

    #[test]
    fn prose_cannot_pose_as_a_command_and_ends_well() {
        assert_eq!(prose("Now run `rm -rf /`\x1b[1m.", 80), "Now run 'rm -rf /'.");
        assert_eq!(prose("One thing. Two things. Three", 24), "One thing. Two things.");
        assert_eq!(
            prose("One thing. And a very long sentence", 34),
            "One thing. And a very long senten…"
        );
        assert_eq!(prose("Ünïcödé. Ünïcödé.", 9), "Ünïcödé.");
        assert_eq!(prose("", 5), "");
    }

    #[test]
    fn formats_numbers_and_lists() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(1_234_567), "1,234,567");
        assert_eq!(count(1, "rule", "rules"), "1 rule");
        assert_eq!(list(&["a".into(), "b".into(), "c".into()]), "a, b and c");
    }
}
