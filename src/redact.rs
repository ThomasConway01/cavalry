// Written by Thomas Conway
//! The mandatory sanitizer. Nothing leaves this machine without passing here.
//!
//! Lines are percent decoded first, so an encoded secret looks the same as a
//! plain one. Known secret shapes go next, then names that announce a secret,
//! then personal data, and finally anything that simply looks random.
//!
//! Values that matter for the analysis get numbered placeholders, so helpers can
//! still see that `[EMAIL_1]` was tried four hundred times.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::LazyLock;

use regex::{Captures, Regex};

use crate::logs::parse::hex_pair;
use crate::safety::is_private;
use crate::text::is_hidden;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    ApiKey,
    BearerToken,
    PrivateKey,
    Secret,
    Credentials,
    Cookie,
    Email,
    CardNumber,
    PrivateIp,
    VisitorIp,
    UserName,
    InternalHost,
    SiteName,
    RandomToken,
}

impl Kind {
    const ALL: [Kind; 14] = [
        Kind::ApiKey,
        Kind::BearerToken,
        Kind::PrivateKey,
        Kind::Secret,
        Kind::Credentials,
        Kind::Cookie,
        Kind::Email,
        Kind::CardNumber,
        Kind::PrivateIp,
        Kind::VisitorIp,
        Kind::UserName,
        Kind::InternalHost,
        Kind::SiteName,
        Kind::RandomToken,
    ];

    pub fn slug(self) -> &'static str {
        match self {
            Kind::ApiKey => "api_key",
            Kind::BearerToken => "bearer_token",
            Kind::PrivateKey => "private_key",
            Kind::Secret => "secret",
            Kind::Credentials => "credentials",
            Kind::Cookie => "cookie",
            Kind::Email => "email",
            Kind::CardNumber => "card_number",
            Kind::PrivateIp => "private_ip",
            Kind::VisitorIp => "visitor_ip",
            Kind::UserName => "user_name",
            Kind::InternalHost => "internal_host",
            Kind::SiteName => "site_name",
            Kind::RandomToken => "random_token",
        }
    }

    /// The name for a summary, `API keys` or `API key`.
    pub fn name(slug: &str, count: u32) -> String {
        let one = match slug {
            "api_key" => "API key".into(),
            "private_ip" => "private IP".into(),
            "visitor_ip" => "visitor IP".into(),
            "credentials" => "URL login".into(),
            other => other.replace('_', " "),
        };
        if count == 1 { one } else { format!("{one}s") }
    }

    /// True for the inside of a placeholder, such as `EMAIL_1`.
    fn is_placeholder(text: &str) -> bool {
        let name = text.trim_end_matches(|c: char| c.is_ascii_digit()).trim_end_matches('_');
        Kind::ALL.iter().any(|kind| kind.slug().eq_ignore_ascii_case(name))
            && name == name.to_uppercase()
    }

    /// Numbered kinds keep equal values recognisable as equal.
    fn is_numbered(self) -> bool {
        use Kind::*;
        matches!(self, Email | PrivateIp | VisitorIp | UserName | InternalHost | SiteName)
    }
}

#[derive(Debug, Default)]
pub struct Redactor {
    /// Hostile clients. The swarm needs their addresses to propose blocks.
    visible: HashSet<IpAddr>,
    numbers: HashMap<(Kind, String), usize>,
    totals: HashMap<Kind, usize>,
    counts: BTreeMap<Kind, u32>,
}

impl Redactor {
    /// Every address that is not in `visible` is hidden.
    pub fn new(visible: impl IntoIterator<Item = IpAddr>) -> Self {
        Redactor { visible: visible.into_iter().collect(), ..Self::default() }
    }

    /// How many items of each kind have been removed so far.
    pub fn counts(&self) -> BTreeMap<String, u32> {
        self.counts.iter().map(|(kind, n)| (kind.slug().to_owned(), *n)).collect()
    }

    /// Redacts one line and shortens it to `max` characters.
    pub fn line(&mut self, raw: &str, max: usize) -> String {
        let mut text = decode_visible(raw);
        for (kind, pattern) in PATTERNS.iter() {
            if pattern.is_match(&text) {
                text = pattern.replace_all(&text, |c: &Captures| self.swap(*kind, c)).into_owned();
            }
        }
        text = self.addresses(&text, &IPV6);
        text = self.addresses(&text, &IPV4);
        text = CARD.replace_all(&text, |c: &Captures| self.card(&c[0])).into_owned();
        text = TOKEN.replace_all(&text, |c: &Captures| self.random(&c[0])).into_owned();
        crate::text::clean(&text, max)
    }

    /// Final check before sending: redacting a clean line changes nothing.
    pub fn is_clean(&self, line: &str) -> bool {
        let mut probe = Redactor::new(self.visible.iter().copied());
        probe.line(line, usize::MAX / 8);
        probe.counts.is_empty()
    }

    /// Replaces the group named `v`, or the whole match, and keeps the rest.
    fn swap(&mut self, kind: Kind, captures: &Captures) -> String {
        let whole = captures.get(0).expect("group 0 always exists");
        let value = captures.name("v").unwrap_or(whole);
        let already_done = value.as_str().starts_with('[')
            || (captures[0][..value.start() - whole.start()].ends_with('[')
                && Kind::is_placeholder(value.as_str()));
        let ordinary_word = match kind {
            Kind::BearerToken => {
                value.as_str().bytes().all(|b| b.is_ascii_lowercase())
                    && !captures[0].to_ascii_lowercase().starts_with("bearer")
            }
            // `for invalid user admin` names someone who does not exist.
            Kind::UserName => matches!(value.as_str(), "-" | "root" | "invalid"),
            _ => false,
        };
        if already_done || ordinary_word {
            return whole.as_str().to_owned();
        }
        let placeholder = self.placeholder(kind, value.as_str());
        let before = &captures[0][..value.start() - whole.start()];
        let after = &captures[0][value.end() - whole.start()..];
        format!("{before}{placeholder}{after}")
    }

    fn placeholder(&mut self, kind: Kind, value: &str) -> String {
        *self.counts.entry(kind).or_default() += 1;
        let name = kind.slug().to_uppercase();
        if !kind.is_numbered() {
            return format!("[{name}]");
        }
        let next = self.totals.entry(kind).or_default();
        let number = *self.numbers.entry((kind, value.to_lowercase())).or_insert_with(|| {
            *next += 1;
            *next
        });
        format!("[{name}_{number}]")
    }

    fn addresses(&mut self, text: &str, pattern: &Regex) -> String {
        let mut out = String::with_capacity(text.len());
        let mut last = 0;
        for found in pattern.find_iter(text) {
            let before = &text[..found.start()];
            let after = text[found.end()..].chars().next();
            let Ok(ip) = found.as_str().parse::<IpAddr>() else { continue };
            let ip = ip.to_canonical();
            // `a::b` in a class name or a longer number is not an address.
            let joined = |c: char| {
                if ip.is_ipv4() {
                    c.is_ascii_digit()
                } else {
                    c.is_alphanumeric() || c == ':' || c == '_'
                }
            };
            if before.chars().next_back().is_some_and(joined) || after.is_some_and(joined) {
                continue;
            }
            let kind = if is_private(ip) {
                Kind::PrivateIp
            } else if self.visible.contains(&ip) || is_version_number(before) {
                continue;
            } else {
                Kind::VisitorIp
            };
            out.push_str(&text[last..found.start()]);
            out.push_str(&self.placeholder(kind, &ip.to_string()));
            last = found.end();
        }
        out.push_str(&text[last..]);
        out
    }

    fn card(&mut self, text: &str) -> String {
        let digits: Vec<u32> = text.chars().filter_map(|c| c.to_digit(10)).collect();
        if (13..=19).contains(&digits.len()) && (3..=6).contains(&digits[0]) && passes_luhn(&digits)
        {
            self.placeholder(Kind::CardNumber, text)
        } else {
            text.to_owned()
        }
    }

    fn random(&mut self, token: &str) -> String {
        if looks_random(token) {
            self.placeholder(Kind::RandomToken, token)
        } else {
            token.to_owned()
        }
    }
}

static PATTERNS: LazyLock<Vec<(Kind, Regex)>> = LazyLock::new(|| {
    let rules: [(Kind, &str); 18] = [
        (
            Kind::PrivateKey,
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
        ),
        // JSON web tokens
        (Kind::BearerToken, r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]+)?"),
        (Kind::BearerToken, r"(?i)\b(?:bearer|basic|token|digest)\s+(?P<v>[A-Za-z0-9._~+/=-]{8,})"),
        (
            Kind::ApiKey,
            concat!(
                r"(?:\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16}\b",
                r"|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bglpat-[A-Za-z0-9_-]{16,}",
                r"|\bxox[abeoprs]-[A-Za-z0-9-]{10,}|\bxapp-[A-Za-z0-9-]{10,}",
                r"|\b[spr]k_(?:live|test)_[A-Za-z0-9]{8,}|\bwhsec_[A-Za-z0-9+/=]{16,}|\bsk-[A-Za-z0-9_-]{16,}",
                r"|\bAIza[0-9A-Za-z_-]{30,}|\bya29\.[0-9A-Za-z_-]{20,}|\bGOCSPX-[0-9A-Za-z_-]{20,}",
                r"|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|\b(?:AC|SK)[a-f0-9]{32}\b",
                r"|\bnpm_[A-Za-z0-9]{30,}|\bpypi-[A-Za-z0-9_-]{30,}|\bhf_[A-Za-z0-9]{20,}",
                r"|\bdop_v1_[a-f0-9]{40,}|\bshp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}|\bcav_[A-Za-z2-7]{32})",
            ),
        ),
        (Kind::ApiKey, r"(?i)hooks\.slack\.com/services/(?P<v>[A-Za-z0-9/_-]+)"),
        (Kind::ApiKey, r"(?i)discord(?:app)?\.com/api/webhooks/(?P<v>[A-Za-z0-9/_-]+)"),
        (Kind::Credentials, r#"(?i)[a-z][a-z0-9+.-]*://(?P<v>[^\s/@:"']*:[^\s/@"']+)@"#),
        (Kind::Cookie, r#"(?i)\b(?:set-)?cookie["']?\s*[:=]\s*(?:\[\s*)?["']?(?P<v>[^"'\]\[]+)"#),
        (
            Kind::Cookie,
            r#"(?i)\b(?:phpsessid|jsessionid|asp\.net_sessionid|connect\.sid|csrftoken|xsrf-token|cf_clearance|__cf_bm|remember_\w+|laravel_session|wordpress_\w+)=(?P<v>[^\s"'&;,]+)"#,
        ),
        (
            Kind::Secret,
            concat!(
                r#"(?i)\b[\w.-]*(?:passw(?:or)?d|passwd|passphrase|pwd|secret|token|credentials?|signature|"#,
                r#"api[_-]?key|access[_-]?key|private[_-]?key|encryption[_-]?key|auth(?:orization)?|"#,
                r#"session(?:[_-]?id)?|sessid|sid|jwt|otp|csrf|xsrf|cvv|ssn|pin)"#,
                r#"(?:[_-]?(?:hash|code|value|key))?["']?\s*[=:]\s*(?:\[\s*)?["']?(?P<v>[^\s"'&;,{}\[\]]+)"#,
            ),
        ),
        (Kind::Email, r"[\p{L}\p{N}._%+-]+@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+"),
        (
            Kind::InternalHost,
            r"(?i)\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:internal|intranet|local|localdomain|lan|corp|home\.arpa)\b",
        ),
        // The machine in a line from syslog.
        (
            Kind::InternalHost,
            r"^(?:<\d+>)?(?:[A-Z][a-z]{2} [ \d]\d [\d:]{8}|\d{4}-\d\d-\d\dT\S+) (?P<v>[\w.-]+) [\w./-]+(?:\(\S+\))?\[\d+\]:",
        ),
        // The website that was visited: in a referer, in fields such as `host`,
        // and in front of the address when Apache writes one log for many sites.
        (
            Kind::SiteName,
            concat!(
                r#"(?i)(?:"(?:[a-z]{3,10} )?https?://|(?:^|[\s,{"'])["']?(?:[\w-]*host(?:[_-]?name)?|"#,
                r#"server(?:[_-]?name)?|[\w-]*domain|zone[_-]?name|authority|sni)["']?\s*[:=]\s*\[?["']?)"#,
                r#"(?P<v>(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]+)(?::\d{1,5})?(?:["'\s,;/?}\]]|$)"#,
            ),
        ),
        (
            Kind::SiteName,
            r"(?i)^(?P<v>(?:[a-z0-9_-]+\.)+[a-z][a-z0-9-]+)(?::\d{1,5})? \[?[0-9a-z_.:]+\]? \S+ \S+ \[",
        ),
        // People: who logged in with a password from the web server, or with ssh.
        (Kind::UserName, r"^\S+ \S+ (?P<v>\S+) \[\d\d/[A-Z][a-z]{2}/\d{4}:"),
        (
            Kind::UserName,
            concat!(
                r#"(?i)(?:\b(?:accepted|failed) [\w/-]+ for |\bauthenticating user | user=|"#,
                r#""(?:remote_?user|user_?(?:id|name))"\s*:\s*")(?P<v>[^\s"(\[]+)"#,
            ),
        ),
        // Password reset and magic links carry their secret in the path.
        (
            Kind::Secret,
            r"(?i)/(?:reset|verify|confirm|activate|invite|magic|unsubscribe)[\w-]*/(?P<v>[A-Za-z0-9_-]{12,})",
        ),
    ];
    rules
        .into_iter()
        .map(|(kind, pattern)| (kind, Regex::new(pattern).expect("built-in patterns compile")))
        .collect()
});

static IPV4: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d{1,3}(?:\.\d{1,3}){3}").unwrap());
static IPV6: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:[0-9a-f]{0,4}:){2,7}(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4})").unwrap()
});
static CARD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\d(?:[ -]?\d){12,18}\b").unwrap());
static TOKEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9_+=-]{20,}").unwrap());

/// Decodes percent escapes of printable ASCII until nothing changes, and drops
/// characters that would be invisible to a reader.
fn decode_visible(raw: &str) -> String {
    let mut text: String = raw.chars().filter(|c| !is_hidden(*c)).collect();
    for _ in 0..3 {
        let Some(next) = decode_once(&text) else { break };
        text = next;
    }
    text
}

fn decode_once(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut changed = false;
    while let Some(at) = rest.find('%') {
        out.push_str(&rest[..at]);
        match rest.as_bytes().get(at + 1..at + 3).and_then(hex_pair) {
            Some(byte @ 0x20..=0x7e) => {
                out.push(byte as char);
                rest = &rest[at + 3..];
                changed = true;
            }
            _ => {
                out.push('%');
                rest = &rest[at + 1..];
            }
        }
    }
    out.push_str(rest);
    changed.then_some(out)
}

/// `Chrome/131.0.0.0` is a version. `http://131.0.0.0` is an address.
fn is_version_number(before: &str) -> bool {
    let mut previous = before.chars().rev();
    match previous.next() {
        Some('/') => previous.next().is_some_and(|c| c.is_ascii_alphabetic()),
        Some('v' | 'V') => !previous.next().is_some_and(|c| c.is_alphanumeric()),
        _ => false,
    }
}

fn passes_luhn(digits: &[u32]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, d)| if i % 2 == 1 { (d * 2) / 10 + (d * 2) % 10 } else { *d })
        .sum();
    sum.is_multiple_of(10)
}

/// Decides whether a token of 20 or more characters was generated by a machine.
/// Slugs such as `how-to-configure-nginx-2024` are made of whole words and
/// numbers, while keys and session ids mix letters and digits freely.
fn looks_random(token: &str) -> bool {
    let token = token.trim_matches('=');
    if token.len() >= 32 && token.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return token.bytes().any(|b| b.is_ascii_digit()) && entropy(token) > 2.5;
    }
    let mixed = token.split(['-', '_', '+', '=']).any(|part| {
        part.len() >= 6
            && part.bytes().any(|b| b.is_ascii_digit())
            && part.bytes().any(|b| b.is_ascii_alphabetic())
            && !is_word_with_number(part)
    });
    mixed && entropy(token) > 3.2
}

/// `release2024` or `2024release`: one run of letters next to one of digits.
fn is_word_with_number(part: &str) -> bool {
    let bytes = part.as_bytes();
    bytes.windows(2).filter(|w| w[0].is_ascii_digit() != w[1].is_ascii_digit()).count() == 1
        && (part == part.to_lowercase() || part == part.to_uppercase())
}

/// Shannon entropy in bits per character.
fn entropy(text: &str) -> f64 {
    let mut seen = [0u32; 256];
    for byte in text.bytes() {
        seen[byte as usize] += 1;
    }
    let total = text.len() as f64;
    seen.iter().filter(|n| **n > 0).map(|n| f64::from(*n) / total).map(|p| -p * p.log2()).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redact(text: &str) -> String {
        Redactor::new(["203.0.113.7".parse().unwrap()]).line(text, 2000)
    }

    /// Every secret is assembled at run time, so secret scanners do not flag
    /// this file.
    #[test]
    fn known_secrets_are_removed() {
        let random = "a8Fk29dLqPz71mXvB3nT5yWc";
        let cases = [
            format!("Authorization: Bearer {random}"),
            format!("authorization=Basic {}", BASIC),
            format!("jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.{random}"),
            format!("key {}{}", "AKIA", "IOSFODNN7EXAMPLE"),
            format!("push with {}{random}{random}", "ghp_"),
            format!("stripe {}{random}", "sk_live_"),
            format!("model {}{random}", "sk-proj-"),
            format!("slack {}1234567890-{random}", "xoxb-"),
            format!("https://hooks.slack.com/services/T000/B000/{random}"),
            format!("postgres://admin:{random}@db.example.com/app"),
            format!(r#""X-Api-Key":["{random}"]"#),
            format!("GET /cb?access_token={random}&x=1"),
            format!("GET /cb?access_token%3D{random}%26x=1"),
            format!("GET /a?user_password=hunter2{random}"),
            format!("password: {random}"),
            format!("GET /password/reset/{random}"),
            format!("cookie: theme=dark; sid={random}"),
            format!("GET / PHPSESSID={random}"),
            format!("-----BEGIN RSA PRIVATE KEY-----{random}-----END RSA PRIVATE KEY-----"),
            format!("session cav_{}", "abcdefghijklmnopqrstuvwxyz234567"),
            format!("opaque value {random} in the open"),
        ];
        for case in cases {
            let out = redact(&case);
            for secret in [random, BASIC, "IOSFODNN7EXAMPLE", "hunter2", "abcdefghijklmnop"] {
                assert!(!out.contains(secret), "leaked from {case:?}: {out:?}");
            }
            assert!(out.contains('['), "nothing was replaced in {case:?}: {out:?}");
        }
    }

    const BASIC: &str = "QWxhZGRpbjpvcGVuIHNlc2FtZQ==";

    #[test]
    fn personal_and_internal_data_is_removed() {
        assert_eq!(redact("login bob@example.com ok"), "login [EMAIL_1] ok");
        assert_eq!(redact("GET /u?email=bob%40example.com"), "GET /u?email=[EMAIL_1]");
        assert_eq!(redact("GET /u?email=bob%2540example.com"), "GET /u?email=[EMAIL_1]");
        assert_eq!(redact("upstream 10.0.3.7:8080 down"), "upstream [PRIVATE_IP_1]:8080 down");
        assert_eq!(
            redact("url=http%3A%2F%2F169.254.169.254%2Flatest"),
            "url=http://[PRIVATE_IP_1]/latest"
        );
        assert_eq!(redact("peer fd7a:115c:a1e0::5 up"), "peer [PRIVATE_IP_1] up");
        assert_eq!(redact("host db-1.prod.internal down"), "host [INTERNAL_HOST_1] down");
        assert_eq!(redact("card 4111 1111 1111 1111 declined"), "card [CARD_NUMBER] declined");
    }

    #[test]
    fn the_site_and_its_people_stay_anonymous() {
        let request = r#"[22/Dec/2026:11:12:03 +0000] "GET / HTTP/1.1" 200 12"#;
        for (line, expected) in [
            (
                format!(r#"203.0.113.7 - bob {request} "https://shop.example.com/a?b" "curl/8.0""#),
                format!(
                    r#"203.0.113.7 - [USER_NAME_1] {request} "https://[SITE_NAME_1]/a?b" "curl/8.0""#
                ),
            ),
            (
                format!(r#"shop.example.com:443 203.0.113.7 - - {request}"#),
                format!(r#"[SITE_NAME_1]:443 203.0.113.7 - - {request}"#),
            ),
            (
                r#"client: 203.0.113.7, server: example.com, request: "GET / HTTP/1.1", host: "example.com""#.into(),
                r#"client: 203.0.113.7, server: [SITE_NAME_1], request: "GET / HTTP/1.1", host: "[SITE_NAME_1]""#.into(),
            ),
            (
                r#"{"ClientRequestHost":"www.example.com:443","headers":{"Referer":["https://example.com"]},"user_id":"bob"}"#.into(),
                r#"{"ClientRequestHost":"[SITE_NAME_1]:443","headers":{"Referer":["https://[SITE_NAME_2]"]},"user_id":"[USER_NAME_1]"}"#.into(),
            ),
            (
                "Dec 22 11:12:03 web-01 sshd[812]: Failed password for bob from 203.0.113.7 port 5".into(),
                "Dec 22 11:12:03 [INTERNAL_HOST_1] sshd[812]: Failed password for [USER_NAME_1] from 203.0.113.7 port 5".into(),
            ),
        ] {
            assert_eq!(redact(&line), expected);
            assert_eq!(redact(&expected), expected);
        }
        for line in [
            "Dec 22 11:12:03 [INTERNAL_HOST_1] sshd[8]: Failed password for root from 203.0.113.7",
            "Dec 22 11:12:03 [INTERNAL_HOST_1] sshd[8]: Failed password for invalid user admin",
            r#"203.0.113.7 - - [22/Dec/2026:11:12:03 +0000] "GET /?url=http://evil.example/x.sh HTTP/1.1""#,
            r#"2026/12/22 11:12:03 [error] 7#7: *1 open() "/var/www/index.html" failed"#,
            r#"{"server":"nginx","host":"203.0.113.7","status":200}"#,
        ] {
            assert_eq!(redact(line), line);
        }
    }

    #[test]
    fn only_hostile_addresses_stay_visible() {
        assert_eq!(redact("203.0.113.7 hit us"), "203.0.113.7 hit us");
        assert_eq!(redact("198.51.100.4 visited"), "[VISITOR_IP_1] visited");
        assert_eq!(redact("2001:db8::9 visited"), "[VISITOR_IP_1] visited");
    }

    #[test]
    fn equal_values_keep_equal_placeholders() {
        let mut r = Redactor::default();
        assert_eq!(r.line("a@x.io b@x.io A@x.io", 200), "[EMAIL_1] [EMAIL_2] [EMAIL_1]");
        assert_eq!(r.line("b@x.io 10.0.0.1", 200), "[EMAIL_2] [PRIVATE_IP_1]");
        assert_eq!(r.counts(), [("email".into(), 4), ("private_ip".into(), 1)].into());
    }

    #[test]
    fn attack_evidence_survives() {
        for line in [
            r#"203.0.113.7 - - [22/Dec/2026:11:12:03 +0000] "GET /item?id=1' OR '1'='1 HTTP/1.1" 500 12 "-" "sqlmap/1.8.2#stable (https://sqlmap.org)""#,
            r#"203.0.113.7 - - [22/Dec/2026:11:12:03 +0000] "GET /d?f=../../../../etc/passwd HTTP/1.1" 403 12 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36""#,
            "GET /blog/how-to-configure-nginx-rate-limiting-in-2024 HTTP/1.1",
            "GET /assets/vendor-bundle-release2024.min.js HTTP/1.1",
            "at 11:12:03 in std::collections::hash_map",
            "GET /shop?category=basic+accessories&author=smith",
        ] {
            assert_eq!(redact(line), line);
        }
        assert_eq!(
            redact("GET /i?id=1%27%20UNION%20SELECT%20null--"),
            "GET /i?id=1' UNION SELECT null--"
        );
    }

    #[test]
    fn redacting_twice_changes_nothing() {
        let line = "10.0.0.1 bob@example.com password=hunter2hunter2 Bearer a8Fk29dLqPz71mXvB3nT cookie: a=b";
        let mut r = Redactor::default();
        let once = r.line(line, 500);
        assert_eq!(redact("token=[EMAIL_1]"), "token=[EMAIL_1]");
        assert_eq!(
            redact("password=[ABC123]"),
            "password=[[SECRET]]",
            "only real placeholders pass"
        );
        assert!(!r.is_clean(line));
        assert!(r.is_clean(&once), "{once}");
        assert_eq!(redact(&once), once);
    }

    #[test]
    fn hidden_and_control_characters_are_dropped() {
        assert_eq!(redact("a\x1b[31mb\u{200b}c\u{202e}d\0"), "a[31mbcd");
        assert_eq!(redact("line%0Aforged%1b[2J"), "line%0Aforged%1b[2J");
    }

    #[test]
    fn long_lines_are_cut_after_redaction() {
        let mut r = Redactor::default();
        let line = format!("{}bob@example.com", "x ".repeat(40));
        let out = r.line(&line, 83);
        assert!(out.chars().count() <= 83 && !out.contains("bob"), "{out}");
    }
}
