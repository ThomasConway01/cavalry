// Written by Thomas Conway
//! Notices an attack while it happens.
//!
//! The detector counts what arrives in a sliding window and raises an alarm when
//! a count is above its threshold and also far above what this machine normally
//! sees. A busy site with a steady trickle of 404s stays quiet that way.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::parse::Line;
use crate::attack::{AttackClass, ClassSet};
use crate::text::{list, thousands};

/// How much has to happen within the window before it counts as an attack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Thresholds {
    pub window_secs: u64,
    /// Responses with a 4xx status.
    pub client_errors: u32,
    /// Responses with a 5xx status.
    pub server_errors: u32,
    pub auth_failures: u32,
    /// Requests with an SQL injection, XSS, traversal or command payload.
    pub payloads: u32,
    /// Requests from a single address.
    pub per_client: u32,
    /// Quiet time after an alarm.
    pub cooldown_secs: u64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            window_secs: 60,
            client_errors: 100,
            server_errors: 40,
            auth_failures: 20,
            payloads: 8,
            per_client: 600,
            cooldown_secs: 300,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signal {
    AuthFailures,
    Payloads,
    ServerErrors,
    ClientErrors,
}

const SIGNALS: [Signal; 4] =
    [Signal::AuthFailures, Signal::Payloads, Signal::ServerErrors, Signal::ClientErrors];

/// Why the alarm went off, in plain words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alarm {
    pub reasons: Vec<String>,
    /// The time in which all of that happened.
    pub window_secs: u64,
}

impl fmt::Display for Alarm {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} in {}s", list(&self.reasons), self.window_secs)
    }
}

#[derive(Debug, Default)]
struct Slot {
    started: u64,
    counts: [u32; SIGNALS.len()],
    clients: HashMap<IpAddr, u32>,
    classes: ClassSet,
}

pub struct Detector {
    thresholds: Thresholds,
    slot_secs: u64,
    slots: VecDeque<Slot>,
    totals: [u32; SIGNALS.len()],
    clients: HashMap<IpAddr, u32>,
    /// Smoothed count per window for each signal, learned while it is calm.
    normal: [f64; SIGNALS.len()],
    windows_seen: u32,
    next_lesson: u64,
    quiet_until: u64,
}

impl Detector {
    /// `now` is any clock in seconds that never goes backwards.
    pub fn new(thresholds: Thresholds, now: u64) -> Self {
        let window = thresholds.window_secs.max(1);
        Detector {
            slot_secs: (window / 12).max(1),
            next_lesson: now + window,
            thresholds,
            slots: VecDeque::new(),
            totals: Default::default(),
            clients: HashMap::new(),
            normal: Default::default(),
            windows_seen: 0,
            quiet_until: 0,
        }
    }

    pub fn observe(&mut self, line: &Line, now: u64) {
        self.expire(now);
        if self.slots.back().is_none_or(|slot| now >= slot.started + self.slot_secs) {
            self.slots.push_back(Slot { started: now, ..Slot::default() });
        }
        let slot = self.slots.back_mut().expect("a slot was just added");

        let hits = SIGNALS.map(|signal| match signal {
            Signal::AuthFailures => line.auth_failure,
            Signal::Payloads => line.classes.has_payload(),
            Signal::ServerErrors => (500..600).contains(&line.status),
            // Failed logins have their own, lower threshold.
            Signal::ClientErrors => (400..500).contains(&line.status) && !line.auth_failure,
        });
        for (index, hit) in hits.into_iter().enumerate() {
            slot.counts[index] += u32::from(hit);
            self.totals[index] += u32::from(hit);
        }
        for class in line.classes.iter() {
            slot.classes.insert(class);
        }
        if let Some(ip) = line.ip {
            *slot.clients.entry(ip).or_default() += 1;
            *self.clients.entry(ip).or_default() += 1;
        }
    }

    /// Call this regularly, after feeding in the lines that arrived.
    pub fn check(&mut self, now: u64) -> Option<Alarm> {
        self.expire(now);
        let reasons = self.reasons();
        if reasons.is_empty() {
            self.learn(now);
            return None;
        }
        if now < self.quiet_until {
            return None;
        }
        self.quiet_until = now + self.thresholds.cooldown_secs;
        Some(Alarm { reasons, window_secs: self.thresholds.window_secs })
    }

    /// True while an attack that already raised the alarm goes on.
    pub fn is_still_attacked(&self, now: u64) -> bool {
        now < self.quiet_until && !self.reasons().is_empty()
    }

    fn reasons(&self) -> Vec<String> {
        let mut reasons = Vec::new();
        for (index, signal) in SIGNALS.into_iter().enumerate() {
            let count = self.totals[index];
            let (threshold, learnable) = match signal {
                Signal::AuthFailures => (self.thresholds.auth_failures, true),
                Signal::Payloads => (self.thresholds.payloads, false),
                Signal::ServerErrors => (self.thresholds.server_errors, true),
                Signal::ClientErrors => (self.thresholds.client_errors, true),
            };
            let usual = if learnable { self.normal[index] * 4.0 } else { 0.0 };
            if count < threshold.max(1) || f64::from(count) < usual {
                continue;
            }
            let count = thousands(count.into());
            reasons.push(match signal {
                Signal::AuthFailures => format!("{count} failed logins"),
                Signal::Payloads => format!("{count} requests with {}", self.payload_names()),
                Signal::ServerErrors => format!("{count} server errors"),
                Signal::ClientErrors => format!("{count} rejected requests"),
            });
        }
        if let Some((ip, count)) = self.clients.iter().max_by_key(|(_, count)| **count)
            && *count >= self.thresholds.per_client.max(1)
        {
            reasons.push(format!("{} requests from {ip}", thousands((*count).into())));
        }
        reasons
    }

    fn payload_names(&self) -> String {
        let mut classes: Vec<AttackClass> = AttackClass::ALL
            .into_iter()
            .filter(|c| ClassSet::from(*c).has_payload())
            .filter(|c| self.slots.iter().any(|slot| slot.classes.contains(*c)))
            .collect();
        classes.sort_by_key(|c| std::cmp::Reverse(c.weight()));
        list(&classes.iter().take(3).map(|c| c.title().to_owned()).collect::<Vec<_>>())
    }

    /// Learns the usual counts once per window, and only while nothing is wrong,
    /// so an attacker cannot teach the detector that an attack is normal.
    fn learn(&mut self, now: u64) {
        if now < self.next_lesson {
            return;
        }
        self.next_lesson = now + self.thresholds.window_secs.max(1);
        self.windows_seen = self.windows_seen.saturating_add(1);
        let weight = if self.windows_seen < 5 { 1.0 / f64::from(self.windows_seen) } else { 0.2 };
        for (normal, total) in self.normal.iter_mut().zip(self.totals) {
            *normal += (f64::from(total) - *normal) * weight;
        }
    }

    fn expire(&mut self, now: u64) {
        while let Some(slot) = self.slots.front() {
            if slot.started + self.thresholds.window_secs > now {
                break;
            }
            let slot = self.slots.pop_front().expect("the front slot exists");
            for (total, count) in self.totals.iter_mut().zip(slot.counts) {
                *total -= count;
            }
            for (ip, count) in slot.clients {
                if let Some(total) = self.clients.get_mut(&ip) {
                    *total -= count;
                    if *total == 0 {
                        self.clients.remove(&ip);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logs::parse::parse;

    fn feed(detector: &mut Detector, request: &str, status: u16, ip: &str, times: usize, now: u64) {
        let raw = format!(
            r#"{ip} - - [22/Dec/2026:11:12:03 +0000] "{request} HTTP/1.1" {status} 5 "-" "Mozilla/5.0""#
        );
        for _ in 0..times {
            detector.observe(&parse(&raw).unwrap(), now);
        }
    }

    #[test]
    fn a_login_spike_raises_one_alarm() {
        let mut d = Detector::new(Thresholds::default(), 0);
        feed(&mut d, "POST /login", 401, "203.0.113.7", 19, 10);
        assert_eq!(d.check(10), None);
        feed(&mut d, "POST /login", 401, "203.0.113.7", 1, 12);
        let alarm = d.check(12).expect("the threshold was reached");
        assert_eq!(alarm.reasons, ["20 failed logins"]);

        feed(&mut d, "POST /login", 401, "203.0.113.7", 50, 20);
        assert_eq!(d.check(20), None, "still cooling down");
        assert!(d.is_still_attacked(20));
        assert!(d.check(100).is_none() && !d.is_still_attacked(100), "it is over");
        feed(&mut d, "POST /login", 401, "203.0.113.7", 50, 330);
        assert!(d.check(330).is_some(), "a new attack after the cooldown is a new alarm");
    }

    #[test]
    fn slow_trickles_and_ordinary_traffic_stay_quiet() {
        let mut d = Detector::new(Thresholds::default(), 0);
        for second in 0..600 {
            feed(&mut d, "GET /", 200, "192.0.2.5", 3, second);
            if second % 10 == 0 {
                feed(&mut d, "POST /login", 401, "192.0.2.6", 1, second);
            }
            assert_eq!(d.check(second), None, "at second {second}");
        }
    }

    #[test]
    fn payloads_are_named() {
        let mut d = Detector::new(Thresholds::default(), 0);
        feed(&mut d, "GET /i?id=1%27%20OR%201=1--", 500, "203.0.113.7", 6, 1);
        feed(&mut d, "GET /d?f=../../etc/passwd", 403, "203.0.113.7", 6, 1);
        let alarm = d.check(1).unwrap();
        assert_eq!(alarm.reasons, ["12 requests with SQL injection and path traversal"]);
    }

    #[test]
    fn a_flood_from_one_address_is_seen() {
        let mut d = Detector::new(Thresholds::default(), 0);
        feed(&mut d, "GET /", 200, "203.0.113.7", 600, 5);
        assert_eq!(d.check(5).unwrap().reasons, ["600 requests from 203.0.113.7"]);
    }

    /// A crawler that always finds 150 dead links a minute is not an attack, but
    /// ten times as many is.
    #[test]
    fn the_usual_noise_is_learned() {
        let thresholds = Thresholds { client_errors: 200, ..Thresholds::default() };
        let mut d = Detector::new(thresholds, 0);
        for second in 0..600 {
            feed(
                &mut d,
                "GET /dead",
                404,
                "192.0.2.5",
                if second % 2 == 0 { 5 } else { 0 },
                second,
            );
            assert_eq!(d.check(second), None, "at second {second}");
        }
        feed(&mut d, "GET /dead", 404, "192.0.2.5", 100, 601);
        assert_eq!(d.check(601), None, "above the threshold, but not unusual here");
        for ip in 0..10 {
            feed(&mut d, "GET /dead", 404, &format!("203.0.113.{ip}"), 100, 602);
        }
        assert!(d.check(602).is_some());
    }

    #[test]
    fn old_traffic_is_forgotten() {
        let mut d = Detector::new(Thresholds::default(), 0);
        feed(&mut d, "GET /", 404, "203.0.113.7", 99, 0);
        assert_eq!(d.check(0), None);
        d.check(120);
        assert!(d.slots.is_empty() && d.clients.is_empty());
        assert_eq!(d.totals, [0; 4]);
    }
}
