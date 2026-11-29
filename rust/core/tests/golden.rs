//! Parity tests against vectors produced by the C# implementation
//! (`tools/GoldenVectors`). Pure computation: no files outside the temp
//! directory, no processes, no network, no firewall.

use bastionops_core::incident::{IncidentManager, IncidentRecord};
use bastionops_core::risk::{BehavioralRiskEngine, SecurityObservation};
use bastionops_core::telemetry::{hash_of_stored_line, TelemetryEvent};
use bastionops_core::time::Timestamp;
use bastionops_core::{json, redact, text};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::collections::HashMap;

#[derive(Deserialize)]
struct Golden {
    strings: Vec<StringCase>,
    doubles: Vec<DoubleCase>,
    datetimes: Vec<DateCase>,
    fixed2: Vec<FixedCase>,
    clean: Vec<CleanCase>,
    redact: Vec<RedactCase>,
    events: Vec<EventCase>,
    incidents: Vec<IncidentCase>,
    risk: Vec<Scenario>,
}

#[derive(Deserialize)]
struct StringCase {
    input: String,
    json: String,
}
#[derive(Deserialize)]
struct DoubleCase {
    bits: String,
    json: String,
}
#[derive(Deserialize)]
struct DateCase {
    ticks: String,
    json: String,
    o: String,
    yyyymmdd: String,
}
#[derive(Deserialize)]
struct FixedCase {
    bits: String,
    text: String,
}
#[derive(Deserialize)]
struct CleanCase {
    input: Option<String>,
    max: usize,
    output: String,
}
#[derive(Deserialize)]
struct RedactCase {
    input: String,
    output: String,
}
#[derive(Deserialize)]
struct EventCase {
    line: String,
    hash: String,
}
#[derive(Deserialize)]
struct IncidentCase {
    line: String,
    display: String,
}
#[derive(Deserialize)]
struct Scenario {
    name: String,
    steps: Vec<Step>,
}
#[derive(Deserialize)]
struct Step {
    seconds: f64,
    severity: String,
    source: String,
    message: String,
    score: f64,
    confidence: f64,
    adaptive_score: f64,
    verdict: String,
    is_duplicate: bool,
    should_alert: bool,
    tactics: Vec<String>,
    factors: Vec<String>,
    compact: String,
    incident: Option<IncidentStep>,
}
#[derive(Deserialize)]
struct IncidentStep {
    status: String,
    max_score: f64,
    max_confidence: f64,
    event_count: i32,
    tactics: Vec<String>,
    factors: Vec<String>,
    last_source: String,
    last_message: String,
    first_seen_ticks: String,
    last_seen_ticks: String,
}

fn golden() -> Golden {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/golden.json")).expect("golden.json");
    serde_json::from_str(&text).expect("golden.json shape")
}

fn bits(s: &str) -> f64 {
    f64::from_bits(s.parse::<i64>().unwrap() as u64)
}

#[test]
fn string_escaping_matches_system_text_json() {
    for case in golden().strings {
        assert_eq!(json::string(&case.input), case.json, "input {:?}", case.input);
    }
}

#[test]
fn double_formatting_matches_system_text_json() {
    for case in golden().doubles {
        let v = bits(&case.bits);
        assert_eq!(json::f64(v), case.json, "value {v:e}");
    }
}

#[test]
fn datetime_formatting_matches_dotnet() {
    for case in golden().datetimes {
        let t = Timestamp::from_ticks_utc(case.ticks.parse().unwrap());
        assert_eq!(json::timestamp(t), case.json);
        assert_eq!(t.to_o(), case.o);
        assert_eq!(t.yyyymmdd(), case.yyyymmdd);
        assert_eq!(Timestamp::parse(&case.o).unwrap().ticks, t.ticks);
    }
}

#[test]
fn fixed_two_decimals_matches_dotnet() {
    for case in golden().fixed2 {
        let v = bits(&case.bits);
        assert_eq!(json::fixed(v, 2), case.text, "value {v}");
    }
}

#[test]
fn clean_matches_csharp() {
    for case in golden().clean {
        assert_eq!(text::clean(case.input.as_deref(), case.max, true), case.output, "input {:?}", case.input);
    }
}

#[test]
fn redaction_matches_csharp() {
    for case in golden().redact {
        assert_eq!(redact::redact(&case.input), case.output, "input {:?}", case.input);
    }
}

fn event_from_line(line: &str) -> TelemetryEvent {
    let v: serde_json::Value = serde_json::from_str(line).unwrap();
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(String::from);
    let arr = |k: &str| v.get(k).and_then(|x| x.as_array()).map(|a| a.iter().map(|i| i.as_str().unwrap().to_string()).collect());
    let i = |k: &str| v.get(k).and_then(|x| x.as_i64()).unwrap_or(0);
    let f = |k: &str| v.get(k).and_then(|x| x.as_f64()).unwrap_or(0.0);
    TelemetryEvent {
        sequence: i("sequence"),
        chain_id: s("chain_id"),
        previous_event_hash: s("previous_event_hash"),
        event_hash: s("event_hash"),
        timestamp_utc: Timestamp::parse(&s("timestamp_utc").unwrap()).unwrap(),
        event_id: s("event_id"),
        event_type: s("event_type"),
        incident_id: s("incident_id"),
        severity: s("severity"),
        source: s("source"),
        message: s("message"),
        risk_score: f("risk_score"),
        risk_confidence: f("risk_confidence"),
        risk_verdict: s("risk_verdict"),
        risk_tactics: arr("risk_tactics"),
        risk_factors: arr("risk_factors"),
        process_id: i("process_id"),
        parent_process_id: i("parent_process_id"),
        session_id: i("session_id"),
        process_name: s("process_name"),
        parent_process_name: s("parent_process_name"),
        image_path: s("image_path"),
        command_line: s("command_line"),
        behavior_tags: arr("behavior_tags"),
    }
}

#[test]
fn telemetry_lines_and_hash_chain_match_csharp() {
    for case in golden().events {
        // 1. Verifying a C#-written line (raw tokens).
        let raw: HashMap<String, Box<RawValue>> = serde_json::from_str(&case.line).unwrap();
        assert_eq!(hash_of_stored_line(&raw), case.hash, "raw hash for {}", case.line);
        // 2. Writing the same event from Rust gives the same bytes and hash.
        let event = event_from_line(&case.line);
        assert_eq!(event.to_line(), case.line);
        assert_eq!(event.compute_hash(), case.hash);
    }
}

#[test]
fn incident_lines_match_csharp() {
    for case in golden().incidents {
        let record = IncidentRecord::from_line(&case.line).unwrap();
        assert_eq!(record.to_line(), case.line);
        assert_eq!(record.to_display_string(), case.display);
    }
}

#[test]
fn risk_engine_and_incidents_match_csharp() {
    let start = Timestamp::parse("2026-11-13T12:00:00Z").unwrap();
    for scenario in golden().risk {
        let mut engine = BehavioralRiskEngine::default();
        if scenario.name == "adaptive-memory-bonus" {
            let seed_obs = SecurityObservation::new(start, "THREAT", "Seed", "c2 beacon encoded");
            let seed = engine.observe(&seed_obs);
            for i in 0..6 {
                engine.learn_from_feedback(&seed_obs, &seed, true, &format!("fb-{i}"), true, true);
            }
            engine.reset();
        }
        let mut incidents = IncidentManager::default();
        for (n, step) in scenario.steps.iter().enumerate() {
            let observation = SecurityObservation::new(start.add_seconds(step.seconds), &step.severity, &step.source, &step.message);
            let a = engine.observe(&observation);
            let ctx = format!("{} step {}", scenario.name, n);
            assert_eq!(a.score, step.score, "score {ctx}");
            assert_eq!(a.confidence, step.confidence, "confidence {ctx}");
            assert_eq!(a.adaptive_score, step.adaptive_score, "adaptive {ctx}");
            assert_eq!(a.verdict, step.verdict, "verdict {ctx}");
            assert_eq!(a.is_duplicate, step.is_duplicate, "duplicate {ctx}");
            assert_eq!(a.should_alert, step.should_alert, "alert {ctx}");
            assert_eq!(a.tactics, step.tactics, "tactics {ctx}");
            assert_eq!(a.factors, step.factors, "factors {ctx}");
            assert_eq!(a.to_compact_string(), step.compact, "compact {ctx}");

            let incident = incidents.observe(&observation, &a);
            match (&incident, &step.incident) {
                (None, None) => {}
                (Some(i), Some(e)) => {
                    assert_eq!(i.status, e.status, "{ctx}");
                    assert_eq!(i.max_score, e.max_score, "{ctx}");
                    assert_eq!(i.max_confidence, e.max_confidence, "{ctx}");
                    assert_eq!(i.event_count, e.event_count, "{ctx}");
                    assert_eq!(i.tactics, e.tactics, "{ctx}");
                    assert_eq!(i.factors, e.factors, "{ctx}");
                    assert_eq!(i.last_source, e.last_source, "{ctx}");
                    assert_eq!(i.last_message, e.last_message, "{ctx}");
                    assert_eq!(i.first_seen_utc.ticks.to_string(), e.first_seen_ticks, "{ctx}");
                    assert_eq!(i.last_seen_utc.ticks.to_string(), e.last_seen_ticks, "{ctx}");
                }
                _ => panic!("incident presence differs at {ctx}"),
            }
        }
    }
}
