// Written by Thomas Conway
//! How many attacks a relay helped to stop. It keeps totals, and nothing that
//! tells who was attacked or by whom.

use std::collections::BTreeMap;

use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::core::Millis;
use crate::attack::Family;

const DAY: Millis = 86_400_000;
/// How many days are kept.
const DAYS: u64 = 90;
/// An attack that goes on calls for help again. It counts once in this time.
const AGAIN: Millis = 3_600_000;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Stats {
    total: u64,
    /// The key is the number of days since 1970.
    days: BTreeMap<u64, BTreeMap<Family, u64>>,
    /// Who counted within the last hour, as a tag that means nothing elsewhere.
    recent: BTreeMap<String, Millis>,
}

impl Stats {
    /// Counts an attack, unless the same place had one counted a moment ago.
    pub fn add(&mut self, family: Family, tag: &str, now: Millis) -> bool {
        self.forget(now);
        if self.recent.contains_key(tag) {
            return false;
        }
        let today = now / DAY;
        self.recent.insert(tag.to_owned(), now);
        self.total += 1;
        *self.days.entry(today).or_default().entry(family).or_default() += 1;
        self.days.retain(|day, _| day + DAYS > today);
        true
    }

    /// Drops the tags that are an hour old. True when there were any.
    pub fn forget(&mut self, now: Millis) -> bool {
        let before = self.recent.len();
        self.recent.retain(|_, at| now.saturating_sub(*at) < AGAIN);
        self.recent.len() < before
    }

    /// When there is something to forget.
    pub fn next_forget(&self) -> Option<Millis> {
        self.recent.values().min().map(|at| at + AGAIN)
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    /// What `/stats` answers. There is a row for every day since the first
    /// attack, in UTC.
    pub fn report(&self, nodes: usize, now: Millis) -> Value {
        let today = now / DAY;
        let first = self.days.keys().next().copied().unwrap_or(today + 1);
        let row = |day: u64| {
            let counts = self.days.get(&day);
            let mut row = json!({ "date": date(day) });
            for family in Family::ALL {
                let count = counts.and_then(|c| c.get(&family)).copied().unwrap_or(0);
                row[family.slug()] = count.into();
            }
            row
        };
        let daily: Vec<Value> =
            (first.max((today + 1).saturating_sub(DAYS))..=today).map(row).collect();
        json!({ "total": self.total, "nodesOnline": nodes, "daily": daily })
    }
}

fn date(day: u64) -> String {
    let start = DateTime::from_timestamp_millis((day * DAY) as i64).unwrap_or_default();
    start.format("%Y-%m-%d").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-12-22 at noon.
    const NOON: Millis = 1_797_940_800_000;

    #[test]
    fn nothing_yet_is_zero() {
        let report = Stats::default().report(3, NOON);
        assert_eq!(report, json!({ "total": 0, "nodesOnline": 3, "daily": [] }));
    }

    #[test]
    fn quiet_days_are_part_of_the_story() {
        let mut stats = Stats::default();
        stats.add(Family::Credential, "a", NOON);
        stats.add(Family::Credential, "b", NOON);
        stats.add(Family::Other, "a", NOON + 2 * DAY);
        let report = stats.report(0, NOON + 2 * DAY);
        assert_eq!(report["total"], 3);
        assert_eq!(
            report["daily"],
            json!([
                { "date": "2026-12-22", "credential": 2, "injection": 0, "traversal": 0, "other": 0 },
                { "date": "2026-12-23", "credential": 0, "injection": 0, "traversal": 0, "other": 0 },
                { "date": "2026-12-24", "credential": 0, "injection": 0, "traversal": 0, "other": 1 },
            ])
        );
    }

    #[test]
    fn old_days_go_but_the_total_stays() {
        let mut stats = Stats::default();
        stats.add(Family::Injection, "a", NOON);
        let later = NOON + 200 * DAY;
        assert_eq!(stats.report(0, later)["daily"].as_array().unwrap().len(), DAYS as usize);
        stats.add(Family::Injection, "a", later);
        let report = stats.report(0, later);
        assert_eq!((report["total"].as_u64(), stats.days.len()), (Some(2), 1));
        assert_eq!(report["daily"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn a_long_attack_counts_once_an_hour() {
        let mut stats = Stats::default();
        assert!(stats.add(Family::Credential, "a", NOON));
        assert!(!stats.add(Family::Credential, "a", NOON + AGAIN - 1));
        assert!(stats.add(Family::Credential, "b", NOON + AGAIN - 1), "somewhere else");
        assert_eq!(stats.next_forget(), Some(NOON + AGAIN));
        assert!(!stats.forget(NOON + AGAIN - 1));
        assert!(stats.forget(NOON + AGAIN));
        assert!(stats.add(Family::Credential, "a", NOON + AGAIN));
        assert_eq!(stats.total(), 3);
    }

    #[test]
    fn it_survives_being_saved() {
        let mut stats = Stats::default();
        stats.add(Family::Traversal, "a", NOON);
        let text = serde_json::to_string(&stats).unwrap();
        assert_eq!(serde_json::from_str::<Stats>(&text).unwrap(), stats);
    }
}
