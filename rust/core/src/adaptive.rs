//! Port of `AdaptiveBehaviorMemory`: a small, bounded online model that only
//! changes on explicit, deduplicated operator feedback.

use crate::risk::{RiskAssessment, SecurityObservation};
use crate::text::eq_ci;
use crate::time::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

pub const KNOWN_FEATURES: [&str; 11] = [
    "tactic_diversity",
    "elevated_severity",
    "execution",
    "credential_access",
    "persistence",
    "injection",
    "defense_evasion",
    "command_control",
    "collection",
    "independent_sources",
    "duplicate",
];

const MAX_WEIGHT: f64 = 3.0;
const MAX_BIAS: f64 = 2.5;
const MAX_FEEDBACK_PER_HOUR: usize = 16;

/// Feature values in `KNOWN_FEATURES` order (the order matters for the
/// floating-point sums to match the C# results exactly).
#[derive(Clone, Debug)]
pub struct FeatureVector {
    pub values: [f64; 11],
}

impl FeatureVector {
    pub fn from(observation: &SecurityObservation, assessment: &RiskAssessment) -> Self {
        let has_tactic = |name: &str| assessment.tactics.iter().any(|t| eq_ci(t, name));
        let tactic_count = crate::text::distinct_ci(assessment.tactics.iter().cloned()).len();
        let severity = observation.severity.as_str();
        let elevated = eq_ci(severity, "WARNING") || eq_ci(severity, "THREAT") || eq_ci(severity, "ERROR");
        let flag = |b: bool| if b { 1.0 } else { 0.0 };
        let raw = [
            (tactic_count as f64 / 5.0).min(1.0),
            flag(elevated),
            flag(has_tactic("EXECUTION")),
            flag(has_tactic("CREDENTIAL_ACCESS")),
            flag(has_tactic("PERSISTENCE")),
            flag(has_tactic("INJECTION")),
            flag(has_tactic("DEFENSE_EVASION")),
            flag(has_tactic("COMMAND_CONTROL")),
            flag(has_tactic("COLLECTION")),
            flag(assessment.factors.iter().any(|f| eq_ci(f, "independent-source-corroboration"))),
            flag(assessment.is_duplicate),
        ];
        let mut values = [0.0; 11];
        for (i, v) in raw.iter().enumerate() {
            values[i] = if v.is_finite() { v.clamp(0.0, 1.0) } else { 0.0 };
        }
        Self { values }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Prediction {
    pub score: f64,
    pub confidence: f64,
    pub learning_frozen: bool,
    pub model_updates: i32,
    pub freeze_reason: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LearningResult {
    pub accepted: bool,
    pub reason: String,
    pub model_updates: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemorySnapshot {
    #[serde(default = "one")]
    pub version: i32,
    #[serde(default)]
    pub bias: f64,
    #[serde(default)]
    pub weights: HashMap<String, f64>,
    #[serde(default)]
    pub updates: i32,
}

fn one() -> i32 {
    1
}

pub struct AdaptiveBehaviorMemory {
    weights: [f64; 11],
    feedback_times: VecDeque<Timestamp>,
    feedback_ids: HashSet<String>,
    learning_rate: f64,
    bias: f64,
    updates: i32,
    freeze_reason: String,
}

impl AdaptiveBehaviorMemory {
    pub fn new(learning_rate: f64) -> Self {
        Self {
            weights: [0.0; 11],
            feedback_times: VecDeque::new(),
            feedback_ids: HashSet::new(),
            learning_rate: learning_rate.clamp(0.01, 0.25),
            bias: 0.0,
            updates: 0,
            freeze_reason: String::new(),
        }
    }

    pub fn has_learned(&self) -> bool {
        self.updates > 0
    }

    fn linear(&self, vector: &FeatureVector) -> f64 {
        let mut linear = self.bias;
        for (i, value) in vector.values.iter().enumerate() {
            linear += self.weights[i] * value;
        }
        linear
    }

    pub fn predict(&self, vector: &FeatureVector) -> Prediction {
        let score = sigmoid(self.linear(vector));
        Prediction {
            score: round_digits(score, 4),
            confidence: round_digits(((score - 0.5).abs() * 2.0).clamp(0.0, 1.0), 4),
            learning_frozen: !self.freeze_reason.is_empty(),
            freeze_reason: self.freeze_reason.clone(),
            model_updates: self.updates,
        }
    }

    pub fn learn(
        &mut self,
        vector: &FeatureVector,
        malicious: bool,
        feedback_id: &str,
        telemetry_integrity_healthy: bool,
        sensor_health_healthy: bool,
    ) -> LearningResult {
        if feedback_id.trim().is_empty() || crate::text::utf16_len(feedback_id) > 128 {
            return reject("explicit-feedback-id-required");
        }
        if !telemetry_integrity_healthy {
            self.freeze("telemetry-integrity-unhealthy");
            return reject("telemetry-integrity-unhealthy");
        }
        if !sensor_health_healthy {
            self.freeze("sensor-health-unhealthy");
            return reject("sensor-health-unhealthy");
        }

        let now = Timestamp::now();
        while let Some(first) = self.feedback_times.front() {
            if now.seconds_since(*first) > 3600.0 {
                self.feedback_times.pop_front();
            } else {
                break;
            }
        }
        let key = feedback_id.to_ascii_lowercase();
        if self.feedback_ids.contains(&key) {
            return reject("feedback-id-already-used");
        }
        if self.feedback_times.len() >= MAX_FEEDBACK_PER_HOUR {
            return reject("feedback-rate-limit");
        }

        let score = sigmoid(self.linear(vector));
        let gradient = (if malicious { 1.0 } else { 0.0 }) - score;
        for (i, value) in vector.values.iter().enumerate() {
            self.weights[i] = (self.weights[i] + (self.learning_rate * gradient * value)).clamp(-MAX_WEIGHT, MAX_WEIGHT);
        }
        self.bias = (self.bias + (self.learning_rate * gradient)).clamp(-MAX_BIAS, MAX_BIAS);
        self.feedback_times.push_back(now);
        self.feedback_ids.insert(key);
        self.updates += 1;
        self.freeze_reason.clear();
        LearningResult { accepted: true, reason: "accepted".into(), model_updates: self.updates }
    }

    pub fn freeze(&mut self, reason: &str) {
        self.freeze_reason = if reason.trim().is_empty() {
            "operator-freeze".into()
        } else {
            crate::text::truncate_utf16(reason, 128)
        };
    }

    pub fn export_snapshot(&self) -> MemorySnapshot {
        MemorySnapshot {
            version: 1,
            bias: self.bias,
            updates: self.updates,
            weights: KNOWN_FEATURES.iter().enumerate().map(|(i, n)| (n.to_string(), self.weights[i])).collect(),
        }
    }

    pub fn try_import(&mut self, snapshot: &MemorySnapshot) -> bool {
        let valid = snapshot.version == 1
            && snapshot.weights.keys().all(|k| KNOWN_FEATURES.contains(&k.as_str()))
            && snapshot.weights.values().all(|v| v.is_finite() && v.abs() <= MAX_WEIGHT)
            && snapshot.bias.is_finite()
            && snapshot.bias.abs() <= MAX_BIAS
            && snapshot.updates >= 0;
        if !valid {
            return false;
        }
        for (i, name) in KNOWN_FEATURES.iter().enumerate() {
            self.weights[i] = snapshot.weights.get(*name).copied().unwrap_or(0.0);
        }
        self.bias = snapshot.bias;
        self.updates = snapshot.updates.min(1_000_000);
        self.freeze_reason.clear();
        true
    }

    /// Linux: plain JSON (root-only directory, file 0600). Windows: the C#
    /// agent keeps it DPAPI-protected; the Rust core does not write it there.
    pub fn try_load(&mut self, path: &Path) -> bool {
        if !crate::paths::is_safe_data_path(path) || cfg!(windows) {
            return false;
        }
        match std::fs::read(path).ok().and_then(|bytes| serde_json::from_slice::<MemorySnapshot>(&bytes).ok()) {
            Some(snapshot) => self.try_import(&snapshot),
            None => false,
        }
    }

    pub fn save(&self, path: &Path) -> bool {
        if !crate::paths::is_safe_data_path(path) || cfg!(windows) {
            return false;
        }
        let Ok(json) = serde_json::to_string(&self.export_snapshot()) else { return false };
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        crate::telemetry::write_private_file(path, json.as_bytes()).is_ok()
    }
}

fn reject(reason: &str) -> LearningResult {
    LearningResult { accepted: false, reason: reason.into(), model_updates: 0 }
}

fn sigmoid(value: f64) -> f64 {
    1.0 / (1.0 + (-value.clamp(-20.0, 20.0)).exp())
}

/// `Math.Round(value, digits)` (banker's rounding, .NET algorithm).
pub fn round_digits(value: f64, digits: i32) -> f64 {
    if value.abs() >= 1e16 {
        return value;
    }
    let power = 10f64.powi(digits);
    (value * power).round_ties_even() / power
}
