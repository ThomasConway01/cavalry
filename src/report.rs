// Written by Thomas Conway
//! What is kept about an incident, for `cavalry review` and for other tools.

use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::bundle::{IncidentBundle, IncidentId};
use crate::consensus::Plan;
use crate::crypto::NodeId;
use crate::fail::fail;
use crate::home::{Home, write_private};
use crate::proposal::{EngineInfo, Role};
use crate::rescue::Received;

pub const REPORT_SCHEMA: &str = "cavalry/report/v1";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub schema: String,
    /// Exactly what was shared with the swarm.
    pub incident: IncidentBundle,
    pub helpers: Vec<Helper>,
    /// Answers that failed a check and were thrown away.
    pub rejected: Vec<Rejected>,
    pub plan: Plan,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Helper {
    pub id: NodeId,
    pub name: String,
    pub engine: EngineInfo,
    pub roles: Vec<Role>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rejected {
    pub helper: String,
    pub reason: String,
}

impl Report {
    pub fn new(
        incident: IncidentBundle,
        received: &[Received],
        rejected: Vec<(String, String)>,
        plan: Plan,
    ) -> Self {
        let mut helpers: Vec<Helper> = Vec::new();
        for Received { from, proposal } in received {
            match helpers.iter_mut().find(|h| h.id == from.id) {
                Some(helper) => helper.roles.push(proposal.role),
                None => helpers.push(Helper {
                    id: from.id,
                    name: from.name.clone(),
                    engine: from.engine.clone(),
                    roles: vec![proposal.role],
                }),
            }
        }
        let rejected =
            rejected.into_iter().map(|(helper, reason)| Rejected { helper, reason }).collect();
        Report { schema: REPORT_SCHEMA.into(), incident, helpers, rejected, plan }
    }

    pub fn id(&self) -> &IncidentId {
        &self.incident.incident_id
    }

    fn path(home: &Home, id: &IncidentId) -> PathBuf {
        home.incidents().join(format!("{id}.json"))
    }

    pub fn save(&self, home: &Home) -> Result<PathBuf> {
        let path = Self::path(home, self.id());
        write_private(&path, serde_json::to_string_pretty(self)?.as_bytes())?;
        Ok(path)
    }

    pub fn load(home: &Home, id: &IncidentId) -> Result<Self> {
        let path = Self::path(home, id);
        let bytes = std::fs::read(&path).map_err(|_| {
            fail(format!("There is no report for {id}"))
                .fix("List the ones you have with `cavalry review --list`")
        })?;
        serde_json::from_slice(&bytes).with_context(|| format!("{} is damaged", path.display()))
    }

    /// Every saved report, the newest first.
    pub fn all(home: &Home) -> Vec<Report> {
        let entries = std::fs::read_dir(home.incidents()).into_iter().flatten().flatten();
        let mut reports: Vec<Report> = entries
            .filter_map(|entry| serde_json::from_slice(&std::fs::read(entry.path()).ok()?).ok())
            .collect();
        reports.sort_by(|a, b| b.incident.created_at.cmp(&a.incident.created_at));
        reports
    }

    pub fn latest(home: &Home) -> Result<Self> {
        Self::all(home).into_iter().next().ok_or_else(|| {
            fail("There are no incidents yet")
                .fix("See what one looks like with `cavalry simulate`")
                .into()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::sample;

    #[test]
    fn reports_are_found_again() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path());
        assert!(Report::latest(&home).is_err());

        let mut older = Report::new(sample(), &[], Vec::new(), Plan::default());
        older.incident.created_at = "2026-12-21T00:00:00Z".into();
        older.incident.incident_id =
            IncidentId::try_from("cav-20261221-aaaaaa".to_owned()).unwrap();
        let newer = Report::new(sample(), &[], vec![("x".into(), "y".into())], Plan::default());
        newer.save(&home).unwrap();
        older.save(&home).unwrap();

        assert_eq!(Report::latest(&home).unwrap(), newer);
        assert_eq!(Report::load(&home, older.id()).unwrap(), older);
        assert_eq!(Report::all(&home).len(), 2);
        assert!(Report::load(&home, &IncidentId::new().unwrap()).is_err());
    }
}
