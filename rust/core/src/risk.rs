//! Port of `BehavioralRiskEngine`: correlates weak, explainable signals over a
//! bounded window. It never executes, terminates or blocks anything; it only
//! produces an assessment for telemetry and operator review.

use crate::adaptive::{round_digits, AdaptiveBehaviorMemory, FeatureVector};
use crate::text::{clean_keep_tab, distinct_ci, eq_ci};
use crate::time::Timestamp;
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(default)]
pub struct BehavioralDetectionConfig {
    pub enabled: bool,
    pub window_seconds: i32,
    pub suspicious_threshold: f64,
    pub high_confidence_threshold: f64,
    pub max_events: i32,
    pub duplicate_suppression_seconds: i32,
    pub adaptive_memory_enabled: bool,
    pub adaptive_bonus_max: f64,
    pub adaptive_learning_rate: f64,
}

impl Default for BehavioralDetectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window_seconds: 300,
            suspicious_threshold: 6.0,
            high_confidence_threshold: 10.0,
            max_events: 512,
            duplicate_suppression_seconds: 15,
            adaptive_memory_enabled: true,
            adaptive_bonus_max: 1.25,
            adaptive_learning_rate: 0.08,
        }
    }
}

impl BehavioralDetectionConfig {
    fn normalized(&self) -> Self {
        Self {
            enabled: self.enabled,
            window_seconds: self.window_seconds.clamp(30, 3600),
            suspicious_threshold: self.suspicious_threshold.clamp(1.0, 100.0),
            high_confidence_threshold: self.high_confidence_threshold.max(self.suspicious_threshold).clamp(1.0, 100.0),
            max_events: self.max_events.clamp(32, 4096),
            duplicate_suppression_seconds: self.duplicate_suppression_seconds.clamp(0, 300),
            adaptive_memory_enabled: self.adaptive_memory_enabled,
            adaptive_bonus_max: self.adaptive_bonus_max.clamp(0.0, 5.0),
            adaptive_learning_rate: self.adaptive_learning_rate.clamp(0.01, 0.25),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SecurityObservation {
    pub timestamp: Timestamp,
    pub severity: String,
    pub source: String,
    pub message: String,
}

impl SecurityObservation {
    pub fn new(timestamp: Timestamp, severity: &str, source: &str, message: &str) -> Self {
        Self { timestamp, severity: severity.into(), source: source.into(), message: message.into() }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RiskAssessment {
    pub score: f64,
    pub confidence: f64,
    pub adaptive_score: f64,
    pub verdict: String,
    pub is_duplicate: bool,
    pub should_alert: bool,
    pub tactics: Vec<String>,
    pub factors: Vec<String>,
}

impl Default for RiskAssessment {
    fn default() -> Self {
        Self {
            score: 0.0,
            confidence: 0.0,
            adaptive_score: 0.0,
            verdict: "NORMAL".into(),
            is_duplicate: false,
            should_alert: false,
            tactics: Vec::new(),
            factors: Vec::new(),
        }
    }
}

impl RiskAssessment {
    pub fn to_compact_string(&self) -> String {
        format!(
            "verdict={};score={};confidence={};tactics={};factors={}",
            self.verdict,
            crate::json::fixed(self.score, 2),
            crate::json::fixed(self.confidence, 2),
            self.tactics.join(","),
            self.factors.join(";")
        )
    }
}

const RULES: [(&str, &[&str], f64); 7] = [
    ("EXECUTION", &["powershell", "cmd.exe", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "certutil", "bitsadmin", "installutil", "script_interpreter", "lolbin", "scripted_child_process"], 1.4),
    ("CREDENTIAL_ACCESS", &["credential", "password", "browser cookie", "cookie", "dpapi", "lsass", "vault", "secret"], 2.8),
    ("PERSISTENCE", &["runonce", "currentversion\\run", "scheduled task", "schtasks", "startup", "service created", "persistence"], 2.2),
    ("INJECTION", &["injection", "virtualalloc", "writeprocessmemory", "remote thread", "writable-executable", "module load"], 2.7),
    ("DEFENSE_EVASION", &["bypass", "tamper", "disable firewall", "disable defender", "obfuscat", "encoded", "encoded_or_hidden", "user_writable_path", "masquerad", "debugger detected"], 1.8),
    ("COMMAND_CONTROL", &["c2", "command and control", "outbound connection", "suspicious network connection", "network connection detected", "dns tunnel", "socket", "beacon", "remote endpoint", "remote_script_or_download"], 1.8),
    ("COLLECTION", &["screen capture", "keyboard hook", "keylog", "clipboard", "input capture"], 1.8),
];

const LIFECYCLE: [&str; 7] = ["starting", "started", "stopped", "loaded successfully", "disabled in configuration", "already running", "actively protecting"];

struct Classified {
    observation: SecurityObservation,
    tactics: Vec<String>,
    base_weight: f64,
}

pub struct BehavioralRiskEngine {
    config: BehavioralDetectionConfig,
    observations: VecDeque<Classified>,
    last_seen: HashMap<String, Timestamp>,
    adaptive: AdaptiveBehaviorMemory,
}

impl Default for BehavioralRiskEngine {
    fn default() -> Self {
        Self::new(&BehavioralDetectionConfig::default())
    }
}

impl BehavioralRiskEngine {
    pub fn new(config: &BehavioralDetectionConfig) -> Self {
        let config = config.normalized();
        let adaptive = AdaptiveBehaviorMemory::new(config.adaptive_learning_rate);
        Self { config, observations: VecDeque::new(), last_seen: HashMap::new(), adaptive }
    }

    pub fn configure(&mut self, config: &BehavioralDetectionConfig) {
        *self = Self::new(config);
    }

    pub fn adaptive_memory(&mut self) -> &mut AdaptiveBehaviorMemory {
        &mut self.adaptive
    }

    pub fn reset(&mut self) {
        self.observations.clear();
        self.last_seen.clear();
    }

    pub fn observe(&mut self, observation: &SecurityObservation) -> RiskAssessment {
        let timestamp = if observation.timestamp.is_default() { Timestamp::now() } else { observation.timestamp };
        let normalized = SecurityObservation {
            timestamp,
            severity: clean_keep_tab(&observation.severity, 32),
            source: clean_keep_tab(&observation.source, 96),
            message: clean_keep_tab(&observation.message, 4096),
        };

        if !self.config.enabled {
            return RiskAssessment { verdict: "DISABLED".into(), ..Default::default() };
        }

        self.remove_expired(normalized.timestamp);
        let (tactics, base_weight) = classify(&normalized);
        let fingerprint = fingerprint(&normalized, &tactics);
        let duplicate = self
            .last_seen
            .get(&fingerprint)
            .map_or(false, |previous| normalized.timestamp.seconds_since(*previous) < self.config.duplicate_suppression_seconds as f64);
        self.last_seen.insert(fingerprint, normalized.timestamp);

        if !duplicate && (!tactics.is_empty() || is_elevated(&normalized.severity)) {
            self.observations.push_back(Classified { observation: normalized.clone(), tactics: tactics.clone(), base_weight });
            while self.observations.len() > self.config.max_events as usize {
                self.observations.pop_front();
            }
        }

        let assessment = self.build_assessment(normalized.timestamp, &normalized.severity, &tactics, duplicate);
        self.apply_adaptive(&normalized, assessment)
    }

    pub fn learn_from_feedback(
        &mut self,
        observation: &SecurityObservation,
        assessment: &RiskAssessment,
        malicious: bool,
        feedback_id: &str,
        telemetry_integrity_healthy: bool,
        sensor_health_healthy: bool,
    ) -> crate::adaptive::LearningResult {
        if !self.config.adaptive_memory_enabled {
            return crate::adaptive::LearningResult { accepted: false, reason: "adaptive-memory-disabled".into(), model_updates: 0 };
        }
        self.adaptive.learn(
            &FeatureVector::from(observation, assessment),
            malicious,
            feedback_id,
            telemetry_integrity_healthy,
            sensor_health_healthy,
        )
    }

    fn build_assessment(&self, now: Timestamp, current_severity: &str, current_tactics: &[String], duplicate: bool) -> RiskAssessment {
        let current_signal = !current_tactics.is_empty() || is_elevated(current_severity);
        if !current_signal {
            return RiskAssessment::default();
        }

        let mut tactics = distinct_ci(self.observations.iter().flat_map(|x| x.tactics.iter().cloned()).chain(current_tactics.iter().cloned()));
        tactics.sort();
        let mut factors: Vec<String> = Vec::new();
        let mut score = 0.0f64;

        for item in &self.observations {
            let age = now.seconds_since(item.observation.timestamp).max(0.0);
            let decay = (-age / (self.config.window_seconds.max(30) as f64)).exp();
            score += item.base_weight * decay;
        }

        if tactics.len() > 1 {
            let diversity = 3.5f64.min((tactics.len() as f64 - 1.0) * 0.75);
            score += diversity;
            factors.push(format!("tactic-diversity:{}", tactics.len()));
        }

        let combos: [(&str, &str, f64, &str); 5] = [
            ("CREDENTIAL_ACCESS", "PERSISTENCE", 2.5, "credential-access-plus-persistence"),
            ("INJECTION", "COMMAND_CONTROL", 2.5, "injection-plus-command-control"),
            ("EXECUTION", "COMMAND_CONTROL", 1.6, "execution-plus-command-control"),
            ("COLLECTION", "COMMAND_CONTROL", 1.8, "collection-plus-command-control"),
            ("PERSISTENCE", "EXECUTION", 1.5, "persistence-plus-execution"),
        ];
        for (left, right, bonus, factor) in combos {
            if tactics.iter().any(|t| eq_ci(t, left)) && tactics.iter().any(|t| eq_ci(t, right)) {
                score += bonus;
                factors.push(factor.into());
            }
        }

        let sources = distinct_ci(self.observations.iter().map(|x| x.observation.source.clone()));
        if sources.len() >= 3 {
            score += 0.75;
            factors.push("independent-source-corroboration".into());
        }

        let score = round_digits(score.clamp(0.0, 100.0), 2);
        let verdict = self.verdict(score);
        let plus_count = factors.iter().filter(|f| f.contains("plus")).count() as f64;
        let confidence = round_digits(
            ((tactics.len() as f64 / 5.0) + (if self.observations.len() >= 3 { 0.25 } else { 0.0 }) + (plus_count * 0.1)).clamp(0.0, 1.0),
            2,
        );

        if duplicate {
            factors.push("duplicate-suppressed".into());
        }
        if !current_tactics.is_empty() {
            factors.push(format!("current-signal:{}", current_tactics.join(",")));
        }

        RiskAssessment {
            score,
            confidence,
            adaptive_score: 0.0,
            verdict,
            is_duplicate: duplicate,
            should_alert: score >= self.config.suspicious_threshold && !duplicate && !tactics.is_empty(),
            tactics,
            factors,
        }
    }

    fn apply_adaptive(&self, observation: &SecurityObservation, assessment: RiskAssessment) -> RiskAssessment {
        if !self.config.adaptive_memory_enabled || assessment.tactics.is_empty() {
            return assessment;
        }
        let prediction = self.adaptive.predict(&FeatureVector::from(observation, &assessment));
        let bonus = if self.adaptive.has_learned() {
            self.config
                .adaptive_bonus_max
                .min((prediction.score - 0.5).max(0.0) * 2.0 * self.config.adaptive_bonus_max * prediction.confidence)
        } else {
            0.0
        };
        if bonus <= 0.0 {
            return RiskAssessment { adaptive_score: prediction.score, ..assessment };
        }

        let score = round_digits((assessment.score + bonus).clamp(0.0, 100.0), 2);
        let mut factors = assessment.factors.clone();
        factors.push(format!(
            "adaptive-memory:{};bonus:{}",
            crate::json::fixed(prediction.score, 2),
            crate::json::fixed(bonus, 2)
        ));
        RiskAssessment {
            score,
            confidence: round_digits(assessment.confidence.max(prediction.confidence * 0.25).clamp(0.0, 1.0), 2),
            adaptive_score: prediction.score,
            verdict: self.verdict(score),
            is_duplicate: assessment.is_duplicate,
            should_alert: assessment.should_alert || (score >= self.config.suspicious_threshold && !assessment.is_duplicate),
            tactics: assessment.tactics,
            factors,
        }
    }

    fn verdict(&self, score: f64) -> String {
        if score >= self.config.high_confidence_threshold {
            "HIGH_CONFIDENCE".into()
        } else if score >= self.config.suspicious_threshold {
            "SUSPICIOUS".into()
        } else {
            "NORMAL".into()
        }
    }

    fn remove_expired(&mut self, now: Timestamp) {
        let cutoff = now.add_seconds(-(self.config.window_seconds as f64));
        while self.observations.front().map_or(false, |x| x.observation.timestamp < cutoff) {
            self.observations.pop_front();
        }
        self.last_seen.retain(|_, seen| *seen >= cutoff);
    }
}

fn classify(observation: &SecurityObservation) -> (Vec<String>, f64) {
    let haystack = observation.message.to_lowercase();
    let lifecycle_quiet = is_lifecycle(&observation.message) && !is_elevated(&observation.severity);
    let mut tactics = Vec::new();
    let mut base_weight = if lifecycle_quiet { 0.0 } else { severity_weight(&observation.severity) };
    for (tactic, tokens, weight) in RULES {
        if tokens.iter().any(|token| haystack.contains(token)) {
            tactics.push(tactic.to_string());
            base_weight += weight;
        }
    }
    if lifecycle_quiet {
        tactics.clear();
    }
    (tactics, base_weight)
}

fn is_lifecycle(message: &str) -> bool {
    let normalized = message.to_lowercase();
    LIFECYCLE.iter().any(|token| normalized.contains(token))
}

fn fingerprint(observation: &SecurityObservation, tactics: &[String]) -> String {
    let message: String = observation.message.to_lowercase().chars().filter(|c| c.is_alphanumeric()).collect();
    let mut sorted = tactics.to_vec();
    sorted.sort();
    format!("{}|{}|{}|{}", observation.source.to_lowercase(), observation.severity.to_uppercase(), sorted.join(","), message)
}

pub fn is_elevated(severity: &str) -> bool {
    !severity.trim().is_empty() && (eq_ci(severity, "WARNING") || eq_ci(severity, "THREAT") || eq_ci(severity, "ERROR"))
}

fn severity_weight(severity: &str) -> f64 {
    match severity.to_uppercase().as_str() {
        "THREAT" => 2.5,
        "WARNING" => 1.2,
        "ERROR" => 1.0,
        "AUDIT" => 0.5,
        _ => 0.25,
    }
}
