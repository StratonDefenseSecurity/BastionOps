//! Port of `IncidentManager` / `IncidentRecord`.

use crate::json;
use crate::risk::{RiskAssessment, SecurityObservation};
use crate::text::{clean_keep_tab, distinct_ci};
use crate::time::Timestamp;
use serde::Deserialize;

#[derive(Clone, Debug, PartialEq)]
pub struct IncidentRecord {
    pub incident_id: String,
    pub first_seen_utc: Timestamp,
    pub last_seen_utc: Timestamp,
    pub status: String,
    pub max_score: f64,
    pub max_confidence: f64,
    pub event_count: i32,
    pub tactics: Vec<String>,
    pub factors: Vec<String>,
    pub last_source: String,
    pub last_message: String,
}

impl Default for IncidentRecord {
    fn default() -> Self {
        Self {
            incident_id: String::new(),
            first_seen_utc: Timestamp::default(),
            last_seen_utc: Timestamp::default(),
            status: "OPEN".into(),
            max_score: 0.0,
            max_confidence: 0.0,
            event_count: 0,
            tactics: Vec::new(),
            factors: Vec::new(),
            last_source: String::new(),
            last_message: String::new(),
        }
    }
}

impl IncidentRecord {
    /// One `incidents-*.jsonl` line, identical to System.Text.Json output.
    pub fn to_line(&self) -> String {
        json::Object::new()
            .raw("incident_id", &json::string(&self.incident_id))
            .raw("first_seen_utc", &json::timestamp(self.first_seen_utc))
            .raw("last_seen_utc", &json::timestamp(self.last_seen_utc))
            .raw("status", &json::string(&self.status))
            .raw("max_score", &json::f64(self.max_score))
            .raw("max_confidence", &json::f64(self.max_confidence))
            .raw("event_count", &json::i64(self.event_count as i64))
            .raw("tactics", &json::string_array(Some(&self.tactics)))
            .raw("factors", &json::string_array(Some(&self.factors)))
            .raw("last_source", &json::string(&self.last_source))
            .raw("last_message", &json::string(&self.last_message))
            .finish()
    }

    pub fn to_display_string(&self) -> String {
        format!(
            "{} {} score={} confidence={} events={} tactics={} last={}",
            self.incident_id,
            self.status,
            json::fixed(self.max_score, 2),
            json::fixed(self.max_confidence, 2),
            self.event_count,
            self.tactics.join(","),
            self.last_seen_utc.to_o()
        )
    }

    pub fn from_line(line: &str) -> Option<Self> {
        #[derive(Deserialize)]
        #[serde(default)]
        struct Wire {
            incident_id: Option<String>,
            first_seen_utc: Option<String>,
            last_seen_utc: Option<String>,
            status: Option<String>,
            max_score: f64,
            max_confidence: f64,
            event_count: i32,
            tactics: Option<Vec<String>>,
            factors: Option<Vec<String>>,
            last_source: Option<String>,
            last_message: Option<String>,
        }
        impl Default for Wire {
            fn default() -> Self {
                Self {
                    incident_id: Some(String::new()),
                    first_seen_utc: None,
                    last_seen_utc: None,
                    status: Some("OPEN".into()),
                    max_score: 0.0,
                    max_confidence: 0.0,
                    event_count: 0,
                    tactics: Some(Vec::new()),
                    factors: Some(Vec::new()),
                    last_source: Some(String::new()),
                    last_message: Some(String::new()),
                }
            }
        }
        let wire: Wire = serde_json::from_str(line).ok()?;
        let parse = |v: Option<String>| v.and_then(|s| Timestamp::parse(&s)).unwrap_or_default();
        Some(Self {
            incident_id: wire.incident_id.unwrap_or_default(),
            first_seen_utc: parse(wire.first_seen_utc),
            last_seen_utc: parse(wire.last_seen_utc),
            status: wire.status.unwrap_or_default(),
            max_score: wire.max_score,
            max_confidence: wire.max_confidence,
            event_count: wire.event_count,
            tactics: wire.tactics.unwrap_or_default(),
            factors: wire.factors.unwrap_or_default(),
            last_source: wire.last_source.unwrap_or_default(),
            last_message: wire.last_message.unwrap_or_default(),
        })
    }
}

pub struct IncidentManager {
    merge_window_seconds: f64,
    active: Option<IncidentRecord>,
}

impl Default for IncidentManager {
    fn default() -> Self {
        Self::new(600.0)
    }
}

impl IncidentManager {
    pub fn new(merge_window_seconds: f64) -> Self {
        Self { merge_window_seconds, active: None }
    }

    /// Opens or extends an incident for alerting assessments and persists the
    /// snapshot to telemetry. Returns `None` when the assessment does not alert.
    pub fn observe(&mut self, observation: &SecurityObservation, assessment: &RiskAssessment) -> Option<IncidentRecord> {
        if !assessment.should_alert {
            return None;
        }
        let now = if observation.timestamp.is_default() { Timestamp::now() } else { observation.timestamp };
        let can_merge = self.active.as_ref().map_or(false, |active| {
            now.seconds_since(active.last_seen_utc) <= self.merge_window_seconds
                && active.tactics.iter().any(|a| assessment.tactics.iter().any(|b| a.eq_ignore_ascii_case(b)))
        });

        if !can_merge {
            self.active = Some(IncidentRecord {
                incident_id: format!("inc-{}", crate::ids::guid_n()),
                first_seen_utc: now,
                last_seen_utc: now,
                status: "OPEN".into(),
                max_score: assessment.score,
                max_confidence: assessment.confidence,
                event_count: 1,
                tactics: distinct_ci(assessment.tactics.iter().cloned()),
                factors: distinct_ci(assessment.factors.iter().cloned()),
                last_source: clean_keep_tab(&observation.source, 96),
                last_message: clean_keep_tab(&observation.message, 1024),
            });
        } else if let Some(active) = self.active.as_mut() {
            active.last_seen_utc = now;
            active.max_score = active.max_score.max(assessment.score);
            active.max_confidence = active.max_confidence.max(assessment.confidence);
            active.event_count += 1;
            let mut tactics = distinct_ci(active.tactics.iter().cloned().chain(assessment.tactics.iter().cloned()));
            tactics.sort();
            active.tactics = tactics;
            active.factors = distinct_ci(active.factors.iter().cloned().chain(assessment.factors.iter().cloned())).into_iter().take(32).collect();
            active.last_source = clean_keep_tab(&observation.source, 96);
            active.last_message = clean_keep_tab(&observation.message, 1024);
        }

        let snapshot = self.active.clone()?;
        crate::telemetry::publish_incident(&snapshot);
        Some(snapshot)
    }

    pub fn snapshot(&self) -> Vec<IncidentRecord> {
        self.active.iter().cloned().collect()
    }
}
