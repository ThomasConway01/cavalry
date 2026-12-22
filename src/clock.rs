// Written by Thomas Conway
//! Time helpers.
//!
//! Log parsing is the hot path, so access log timestamps are parsed by hand
//! into plain unix seconds. Everything that is only for people uses `chrono`.

use std::time::Duration;

use chrono::{DateTime, Datelike, Local, NaiveDateTime, SecondsFormat, Utc};

/// Seconds since the unix epoch.
pub fn now() -> i64 {
    Utc::now().timestamp()
}

pub fn now_millis() -> u64 {
    Utc::now().timestamp_millis().max(0) as u64
}

/// The current time as RFC 3339 in UTC, for example `2026-12-22T11:12:03Z`.
pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Unix seconds as RFC 3339 in UTC.
pub fn rfc3339(time: i64) -> String {
    DateTime::from_timestamp(time, 0).unwrap_or_default().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Local wall clock time for event lines, for example `11:42:03`.
pub fn wall_clock() -> String {
    Local::now().format("%H:%M:%S").to_string()
}

/// `20261222`, used in incident ids so they sort by day.
pub fn day_stamp() -> String {
    Utc::now().format("%Y%m%d").to_string()
}

pub fn parse_rfc3339(text: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(text).ok().map(|t| t.timestamp())
}

/// Writes the nginx and Apache format in UTC, `22/Dec/2026:11:12:03 +0000`.
pub fn clf(time: i64) -> String {
    DateTime::from_timestamp(time, 0).unwrap_or_default().format("%d/%b/%Y:%H:%M:%S %z").to_string()
}

/// Parses the nginx and Apache format, `22/Dec/2026:11:12:03 +0000`.
pub fn parse_clf(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() < 20 || b[2] != b'/' || b[6] != b'/' || b[11] != b':' {
        return None;
    }
    let day = digits(&b[0..2])?;
    let month = month(&b[3..6])?;
    let year = digits(&b[7..11])?;
    let hour = digits(&b[12..14])?;
    let minute = digits(&b[15..17])?;
    let second = digits(&b[18..20])?;
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let local = days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    let offset = match b.get(21..26) {
        Some(z) if z[0] == b'+' || z[0] == b'-' => {
            let seconds = digits(&z[1..3])? * 3600 + digits(&z[3..5])? * 60;
            if z[0] == b'-' { -seconds } else { seconds }
        }
        _ => 0,
    };
    Some(local - offset)
}

/// Parses the classic syslog format, `Dec 22 11:12:03`. It carries no year and
/// no zone, so this assumes the current year and the local zone.
pub fn parse_syslog(text: &str) -> Option<i64> {
    let stamp = text.get(..15)?;
    let year = Local::now().year();
    let parsed =
        NaiveDateTime::parse_from_str(&format!("{year} {stamp}"), "%Y %b %e %H:%M:%S").ok()?;
    parsed.and_local_timezone(Local).earliest().map(|t| t.timestamp())
}

/// Formats a duration for people: `340ms`, `2.1s`, `3m 12s`, `2h 5m`.
pub fn human(duration: Duration) -> String {
    let ms = duration.as_millis();
    let s = duration.as_secs();
    match s {
        0 => format!("{ms}ms"),
        1..=59 => format!("{:.1}s", duration.as_secs_f64()),
        60..=3599 => format!("{}m {}s", s / 60, s % 60),
        3600..=86_399 => format!("{}h {}m", s / 3600, s % 3600 / 60),
        _ => format!("{}d {}h", s / 86_400, s % 86_400 / 3600),
    }
}

fn digits(bytes: &[u8]) -> Option<i64> {
    bytes.iter().try_fold(0i64, |acc, b| b.is_ascii_digit().then(|| acc * 10 + i64::from(b - b'0')))
}

fn month(name: &[u8]) -> Option<i64> {
    const MONTHS: [&[u8; 3]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    MONTHS.iter().position(|m| m.as_slice() == name).map(|i| i as i64 + 1)
}

/// Days since 1970-01-01 for a Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clf_matches_rfc3339() {
        let expected = parse_rfc3339("2026-12-22T11:12:03Z");
        assert_eq!(parse_clf("22/Dec/2026:11:12:03 +0000"), expected);
        assert_eq!(parse_clf("22/Dec/2026:13:12:03 +0200"), expected);
        assert_eq!(parse_clf("22/Dec/2026:05:42:03 -0530"), expected);
        assert_eq!(parse_clf("29/Feb/2028:00:00:00 +0000"), parse_rfc3339("2028-02-29T00:00:00Z"));
    }

    #[test]
    fn clf_round_trips() {
        let time = parse_rfc3339("2026-02-28T23:59:59Z").unwrap();
        assert_eq!(clf(time), "28/Feb/2026:23:59:59 +0000");
        assert_eq!(parse_clf(&clf(time)), Some(time));
    }

    #[test]
    fn clf_rejects_garbage() {
        for bad in ["", "not a time", "22/Foo/2026:11:12:03 +0000", "99/Dec/2026:11:12:03 +0000"] {
            assert_eq!(parse_clf(bad), None, "{bad}");
        }
    }

    #[test]
    fn durations_read_naturally() {
        assert_eq!(human(Duration::from_millis(340)), "340ms");
        assert_eq!(human(Duration::from_millis(2140)), "2.1s");
        assert_eq!(human(Duration::from_secs(192)), "3m 12s");
        assert_eq!(human(Duration::from_secs(7500)), "2h 5m");
    }
}
