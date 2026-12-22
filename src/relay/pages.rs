// Written by Thomas Conway
//! What a relay shows to browsers and agents.

use std::borrow::Cow;

use serde_json::Value;

const HTML: &str = "text/html; charset=utf-8";
const TEXT: &str = "text/plain; charset=utf-8";
const JSON: &str = "application/json";

const HEADERS: [(&str, &str); 5] = [
    ("Cache-Control", "no-cache"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Frame-Options", "DENY"),
    (
        "Content-Security-Policy",
        "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; \
         form-action 'none'; frame-ancestors 'none'",
    ),
];
/// The count is public, so any website may show it, and it can be a bit old.
const COUNT_HEADERS: [(&str, &str); 3] = [
    ("Cache-Control", "public, max-age=5"),
    ("X-Content-Type-Options", "nosniff"),
    ("Access-Control-Allow-Origin", "*"),
];

const PAGES: [(&str, &str, &str); 6] = [
    ("/", HTML, include_str!("../../site/index.html")),
    ("/llms.txt", TEXT, include_str!("../../llms.txt")),
    ("/install.sh", TEXT, include_str!("../../site/install.sh")),
    ("/install.ps1", TEXT, include_str!("../../site/install.ps1")),
    (
        "/schemas/incident-bundle.schema.json",
        JSON,
        include_str!("../../schemas/incident-bundle.schema.json"),
    ),
    (
        "/schemas/mitigation-proposal.schema.json",
        JSON,
        include_str!("../../schemas/mitigation-proposal.schema.json"),
    ),
];

pub struct Page {
    /// A status code with its reason, such as `200 OK`.
    pub status: &'static str,
    pub kind: &'static str,
    pub headers: &'static [(&'static str, &'static str)],
    pub body: Cow<'static, str>,
}

impl Page {
    fn new(kind: &'static str, body: impl Into<Cow<'static, str>>) -> Self {
        Page { status: "200 OK", kind, headers: &HEADERS, body: body.into() }
    }

    pub fn error(status: &'static str) -> Self {
        Page { status, ..Page::new(TEXT, status) }
    }

    /// Answers a browser. `count` is only there on a relay that shows it.
    pub fn find(method: &str, path: &str, count: impl FnOnce() -> Option<Value>) -> Self {
        if !matches!(method, "GET" | "HEAD") {
            return Page::error("405 Method Not Allowed");
        }
        if let Some((_, kind, body)) = PAGES.iter().find(|(known, ..)| *known == path) {
            return Page::new(kind, *body);
        }
        let count = if path == "/stats" { count() } else { None };
        match (path, count) {
            // For load balancers, and for people who wonder which version runs.
            ("/health", _) => {
                let version = env!("CARGO_PKG_VERSION");
                Page::new(JSON, format!(r#"{{"status":"ok","version":"{version}"}}"#))
            }
            (_, Some(count)) => {
                Page { headers: &COUNT_HEADERS, ..Page::new(JSON, count.to_string()) }
            }
            _ => Page::error("404 Not Found"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(path: &str) -> Page {
        Page::find("GET", path, || Some(serde_json::json!({ "total": 7 })))
    }

    #[test]
    fn browsers_get_a_page() {
        let page = get("/");
        assert!(page.status == "200 OK" && page.body.contains("<title>Cavalry"));
        assert!(get("/health").body.contains(r#""status":"ok""#));
        assert!(get("/install.sh").body.starts_with("#!/bin/sh"));
        assert!(get("/llms.txt").body.starts_with("# Cavalry"));
        assert_eq!(get("/../../etc/passwd").status, "404 Not Found");
        assert_eq!(Page::find("POST", "/", || None).status, "405 Method Not Allowed");
    }

    #[test]
    fn only_the_count_is_for_other_websites() {
        let is_shared = |page: Page| page.headers.contains(&("Access-Control-Allow-Origin", "*"));
        assert_eq!(get("/stats").body, r#"{"total":7}"#);
        assert!(is_shared(get("/stats")));
        assert!(!is_shared(get("/")) && !is_shared(get("/health")));
        assert_eq!(Page::find("GET", "/stats", || None).status, "404 Not Found");
    }
}
