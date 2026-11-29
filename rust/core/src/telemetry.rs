//! Port of `TelemetryStore`: append-only JSONL telemetry with a SHA-256 hash
//! chain, incidents, integrity verification and summaries.
//!
//! Compatibility: lines and hashes are byte-identical to the C# store, and
//! verification hashes the raw JSON tokens of each stored line, so chains
//! written by the C# agent verify here and vice versa.

use crate::incident::IncidentRecord;
use crate::json;
use crate::paths;
use crate::risk::RiskAssessment;
use crate::text::clean_keep_tab;
use crate::time::Timestamp;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

const NEWLINE: &str = if cfg!(windows) { "\r\n" } else { "\n" };

#[derive(Clone, Debug, PartialEq)]
pub struct TelemetryEvent {
    pub sequence: i64,
    pub chain_id: Option<String>,
    pub previous_event_hash: Option<String>,
    pub event_hash: Option<String>,
    pub timestamp_utc: Timestamp,
    pub event_id: Option<String>,
    pub event_type: Option<String>,
    pub incident_id: Option<String>,
    pub severity: Option<String>,
    pub source: Option<String>,
    pub message: Option<String>,
    pub risk_score: f64,
    pub risk_confidence: f64,
    pub risk_verdict: Option<String>,
    pub risk_tactics: Option<Vec<String>>,
    pub risk_factors: Option<Vec<String>>,
    pub process_id: i64,
    pub parent_process_id: i64,
    pub session_id: i64,
    pub process_name: Option<String>,
    pub parent_process_name: Option<String>,
    pub image_path: Option<String>,
    pub command_line: Option<String>,
    pub behavior_tags: Option<Vec<String>>,
}

impl Default for TelemetryEvent {
    /// The C# class defaults: event_type "LOG", empty arrays, null strings.
    fn default() -> Self {
        Self {
            sequence: 0,
            chain_id: None,
            previous_event_hash: None,
            event_hash: None,
            timestamp_utc: Timestamp::default(),
            event_id: None,
            event_type: Some("LOG".into()),
            incident_id: None,
            severity: None,
            source: None,
            message: None,
            risk_score: 0.0,
            risk_confidence: 0.0,
            risk_verdict: None,
            risk_tactics: Some(Vec::new()),
            risk_factors: Some(Vec::new()),
            process_id: 0,
            parent_process_id: 0,
            session_id: 0,
            process_name: None,
            parent_process_name: None,
            image_path: None,
            command_line: None,
            behavior_tags: Some(Vec::new()),
        }
    }
}

/// Field order of the hash payload (C# anonymous object in ComputeEventHash).
const HASH_FIELDS: [&str; 23] = [
    "sequence", "chain_id", "previous_event_hash", "timestamp_utc", "event_id", "event_type", "incident_id",
    "severity", "source", "message", "risk_score", "risk_confidence", "risk_verdict", "risk_tactics", "risk_factors",
    "process_id", "parent_process_id", "session_id", "process_name", "parent_process_name", "image_path",
    "command_line", "behavior_tags",
];

impl TelemetryEvent {
    fn token(&self, field: &str) -> String {
        let s = |v: &Option<String>| json::opt_string(v.as_deref());
        let a = |v: &Option<Vec<String>>| json::string_array(v.as_deref());
        match field {
            "sequence" => json::i64(self.sequence),
            "chain_id" => s(&self.chain_id),
            "previous_event_hash" => s(&self.previous_event_hash),
            "event_hash" => s(&self.event_hash),
            "timestamp_utc" => json::timestamp(self.timestamp_utc),
            "event_id" => s(&self.event_id),
            "event_type" => s(&self.event_type),
            "incident_id" => s(&self.incident_id),
            "severity" => s(&self.severity),
            "source" => s(&self.source),
            "message" => s(&self.message),
            "risk_score" => json::f64(self.risk_score),
            "risk_confidence" => json::f64(self.risk_confidence),
            "risk_verdict" => s(&self.risk_verdict),
            "risk_tactics" => a(&self.risk_tactics),
            "risk_factors" => a(&self.risk_factors),
            "process_id" => json::i64(self.process_id),
            "parent_process_id" => json::i64(self.parent_process_id),
            "session_id" => json::i64(self.session_id),
            "process_name" => s(&self.process_name),
            "parent_process_name" => s(&self.parent_process_name),
            "image_path" => s(&self.image_path),
            "command_line" => s(&self.command_line),
            "behavior_tags" => a(&self.behavior_tags),
            _ => "null".into(),
        }
    }

    /// The stored JSONL line (property order of the C# class).
    pub fn to_line(&self) -> String {
        let mut object = json::Object::new();
        for field in ["sequence", "chain_id", "previous_event_hash", "event_hash"].into_iter().chain(HASH_FIELDS.into_iter().skip(3)) {
            object = object.raw(field, &self.token(field));
        }
        object.finish()
    }

    pub fn hash_payload(&self) -> String {
        let mut object = json::Object::new();
        for field in HASH_FIELDS {
            object = object.raw(field, &self.token(field));
        }
        object.finish()
    }

    /// Uppercase hex SHA-256, like `Convert.ToHexString`.
    pub fn compute_hash(&self) -> String {
        sha256_upper(self.hash_payload().as_bytes())
    }
}

pub fn sha256_upper(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02X}")).collect()
}

/// Default JSON token for a field missing from a stored line (C# defaults).
fn default_token(field: &str) -> &'static str {
    match field {
        "sequence" | "risk_score" | "risk_confidence" | "process_id" | "parent_process_id" | "session_id" => "0",
        "timestamp_utc" => "\"0001-01-01T00:00:00\"",
        "event_type" => "\"LOG\"",
        "risk_tactics" | "risk_factors" | "behavior_tags" => "[]",
        _ => "null",
    }
}

/// Hash of a stored line computed from its raw tokens.
pub fn hash_of_stored_line(map: &HashMap<String, Box<RawValue>>) -> String {
    let mut object = json::Object::new();
    for field in HASH_FIELDS {
        let token = map.get(field).map(|raw| raw.get()).unwrap_or_else(|| default_token(field));
        object = object.raw(field, token);
    }
    sha256_upper(object.finish().as_bytes())
}

#[derive(Clone, Debug, Default)]
pub struct ProcessObservation {
    pub timestamp_utc: Timestamp,
    pub process_id: i64,
    pub parent_process_id: i64,
    pub session_id: i64,
    pub process_name: String,
    pub parent_process_name: String,
    pub image_path: String,
    pub command_line: String,
    pub behavior_tags: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct IntegrityReport {
    pub is_healthy: bool,
    pub files_scanned: i32,
    pub events_scanned: i32,
    pub invalid_records: i32,
    pub chain_breaks: i32,
    pub legacy_records: i32,
    pub issues: Vec<String>,
}

impl IntegrityReport {
    pub fn to_display_string(&self) -> String {
        let state = if !self.is_healthy {
            "COMPROMISED_OR_INCOMPLETE"
        } else if self.legacy_records > 0 {
            "HEALTHY_WITH_LEGACY_RECORDS"
        } else {
            "HEALTHY"
        };
        let mut lines = vec![
            format!("Telemetry integrity: {state}"),
            format!("Files scanned: {}", self.files_scanned),
            format!("Events scanned: {}", self.events_scanned),
            format!("Invalid records: {}", self.invalid_records),
            format!("Chain breaks: {}", self.chain_breaks),
            format!("Legacy records without integrity fields: {}", self.legacy_records),
        ];
        lines.extend(self.issues.iter().take(10).map(|x| format!("  - {x}")));
        lines.join(NEWLINE)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Summary {
    pub total_events: i32,
    pub since_utc: Timestamp,
    pub by_severity: Vec<(String, i32)>,
    pub by_source: Vec<(String, i32)>,
}

impl Summary {
    pub fn to_display_string(&self) -> String {
        let mut lines = vec![
            format!("Telemetry window (UTC): {}", self.since_utc.to_o()),
            format!("Total events: {}", self.total_events),
            "By severity:".to_string(),
        ];
        let sorted = |items: &[(String, i32)]| {
            let mut v = items.to_vec();
            v.sort_by(|a, b| b.1.cmp(&a.1)); // stable, like OrderByDescending
            v
        };
        lines.extend(sorted(&self.by_severity).into_iter().map(|(k, v)| format!("  {k}: {v}")));
        lines.push("By source:".into());
        lines.extend(sorted(&self.by_source).into_iter().map(|(k, v)| format!("  {k}: {v}")));
        lines.join(NEWLINE)
    }
}

struct OpenFile {
    path: PathBuf,
    file: File,
    size: u64,
}

struct Store {
    directory: PathBuf,
    enabled: bool,
    max_file_bytes: u64,
    retention_days: i64,
    durable_critical_writes: bool,
    chain_id: String,
    sequence: i64,
    previous_hash: String,
    events: Option<OpenFile>,
}

fn store() -> MutexGuard<'static, Store> {
    static STORE: OnceLock<Mutex<Store>> = OnceLock::new();
    STORE
        .get_or_init(|| {
            Mutex::new(Store {
                directory: paths::telemetry_directory(),
                // Disabled until explicitly initialized (library use stays side-effect free).
                enabled: false,
                max_file_bytes: 25 * 1024 * 1024,
                retention_days: 14,
                durable_critical_writes: true,
                chain_id: crate::ids::guid_n(),
                sequence: 0,
                previous_hash: String::new(),
                events: None,
            })
        })
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn initialize(directory: &Path, enabled: bool, max_file_size_mb: i32, retention_days: i32, durable_critical_writes: bool) {
    let mut s = store();
    s.directory = if paths::is_safe_data_path(directory) { directory.to_path_buf() } else { paths::telemetry_directory() };
    s.enabled = enabled;
    s.max_file_bytes = max_file_size_mb.clamp(1, 250) as u64 * 1024 * 1024;
    s.retention_days = retention_days.clamp(1, 365) as i64;
    s.durable_critical_writes = durable_critical_writes;
    s.chain_id = crate::ids::guid_n();
    s.sequence = 0;
    s.previous_hash = String::new();
    s.events = None;
    if s.enabled {
        if let Err(e) = create_private_dir(&s.directory) {
            if e.kind() == io::ErrorKind::PermissionDenied {
                // Non-privileged diagnostic run: fall back to the user's profile.
                s.directory = paths::user_telemetry_directory();
                let _ = create_private_dir(&s.directory);
            }
        }
        let cutoff = Timestamp::now().add_seconds(-(s.retention_days as f64) * 86_400.0);
        remove_expired_files(&s.directory, cutoff);
    }
}

pub fn directory() -> PathBuf {
    store().directory.clone()
}

pub fn publish(severity: &str, source: &str, message: &str, assessment: Option<&RiskAssessment>, incident_id: Option<&str>) {
    if !store().enabled {
        return;
    }
    let item = TelemetryEvent {
        timestamp_utc: Timestamp::now(),
        event_id: Some(crate::ids::guid_n()),
        event_type: Some("LOG".into()),
        incident_id: Some(crate::text::clean(incident_id, 64, true)),
        severity: Some(clean_keep_tab(severity, 32)),
        source: Some(clean_keep_tab(source, 96)),
        message: Some(clean_keep_tab(message, 4096)),
        risk_score: assessment.map_or(0.0, |a| a.score),
        risk_confidence: assessment.map_or(0.0, |a| a.confidence),
        risk_verdict: Some(assessment.map_or_else(|| "NORMAL".to_string(), |a| a.verdict.clone())),
        risk_tactics: Some(assessment.map_or_else(Vec::new, |a| a.tactics.iter().map(|x| clean_keep_tab(x, 64)).collect())),
        risk_factors: Some(assessment.map_or_else(Vec::new, |a| a.factors.iter().map(|x| clean_keep_tab(x, 160)).collect())),
        ..Default::default()
    };
    write_event(item);
}

pub fn publish_process_observation(observation: &ProcessObservation) {
    if !store().enabled {
        return;
    }
    let item = TelemetryEvent {
        timestamp_utc: if observation.timestamp_utc.is_default() { Timestamp::now() } else { observation.timestamp_utc },
        event_id: Some(crate::ids::guid_n()),
        event_type: Some("PROCESS_START".into()),
        severity: Some(if observation.behavior_tags.is_empty() { "AUDIT" } else { "WARNING" }.into()),
        source: Some("ProcessTelemetry".into()),
        message: Some(clean_keep_tab(
            &format!("Process start pid={} parent_pid={}", observation.process_id, observation.parent_process_id),
            4096,
        )),
        process_id: observation.process_id,
        parent_process_id: observation.parent_process_id,
        session_id: observation.session_id,
        process_name: Some(clean_keep_tab(&observation.process_name, 160)),
        parent_process_name: Some(clean_keep_tab(&observation.parent_process_name, 160)),
        image_path: Some(clean_keep_tab(&observation.image_path, 512)),
        command_line: Some(clean_keep_tab(&observation.command_line, 2048)),
        behavior_tags: Some(observation.behavior_tags.iter().map(|x| clean_keep_tab(x, 64)).collect()),
        ..Default::default()
    };
    write_event(item);
}

pub fn publish_incident(incident: &IncidentRecord) {
    let s = store();
    if !s.enabled {
        return;
    }
    let path = s.directory.join(format!("incidents-{}.jsonl", Timestamp::now().yyyymmdd()));
    let _ = create_private_dir(&s.directory);
    // Best effort: incident persistence must never stop protection.
    let _ = append_line_once(&path, &incident.to_line(), true);
}

fn write_event(mut item: TelemetryEvent) {
    let mut s = store();
    if !s.enabled {
        return;
    }
    // Telemetry must never take down the engines; errors are swallowed.
    let _ = (|| -> io::Result<()> {
        create_private_dir(&s.directory)?;
        let path = s.directory.join(format!("events-{}.jsonl", Timestamp::now().yyyymmdd()));
        rotate_if_needed(&mut s, &path)?;
        s.sequence += 1;
        item.sequence = s.sequence;
        item.chain_id = Some(s.chain_id.clone());
        item.previous_event_hash = Some(s.previous_hash.clone());
        let hash = item.compute_hash();
        item.event_hash = Some(hash.clone());
        s.previous_hash = hash;
        let durable = s.durable_critical_writes
            && item.severity.as_deref().map_or(false, |sev| ["WARNING", "THREAT", "ERROR"].iter().any(|x| x.eq_ignore_ascii_case(sev)));
        append_event_line(&mut s, &path, &item.to_line(), durable)
    })();
}

/// Keeps the events file open between writes (the C# store reopened it for
/// every line); reopens on day change, rotation or any error.
fn append_event_line(s: &mut Store, path: &Path, line: &str, durable: bool) -> io::Result<()> {
    if s.events.as_ref().map_or(true, |f| f.path != path) {
        let file = open_append(path)?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        s.events = Some(OpenFile { path: path.to_path_buf(), file, size });
    }
    let result = (|| {
        let open = s.events.as_mut().expect("opened above");
        let data = format!("{line}{NEWLINE}");
        open.file.write_all(data.as_bytes())?;
        if durable {
            open.file.sync_data()?;
        }
        open.size += data.len() as u64;
        Ok(())
    })();
    if result.is_err() {
        s.events = None;
    }
    result
}

fn rotate_if_needed(s: &mut Store, path: &Path) -> io::Result<()> {
    let size = match s.events.as_ref() {
        Some(open) if open.path == path => open.size,
        _ => match fs::metadata(path) {
            Ok(m) => m.len(),
            Err(_) => return Ok(()),
        },
    };
    if size < s.max_file_bytes {
        return Ok(());
    }
    s.events = None;
    let rotated = PathBuf::from(format!("{}.{}.old", path.display(), Timestamp::now().hhmmssfff()));
    if rotated.exists() {
        return Ok(());
    }
    fs::rename(path, rotated)
}

fn append_line_once(path: &Path, line: &str, durable: bool) -> io::Result<()> {
    let mut file = open_append(path)?;
    file.write_all(format!("{line}{NEWLINE}").as_bytes())?;
    if durable {
        file.sync_data()?;
    }
    Ok(())
}

fn open_append(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Creates a directory readable only by its owner (Linux: 0700).
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

/// Writes a file atomically (temp + rename) with owner-only permissions.
pub fn write_private_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    let temporary = PathBuf::from(format!("{}.tmp", path.display()));
    {
        let mut options = OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(contents)?;
        file.sync_all()?;
    }
    fs::rename(&temporary, path)
}

fn matching_files(directory: &Path, prefix: &str, contains_suffix: &str) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(directory) else { return Vec::new() };
    entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            name.starts_with(prefix) && name[prefix.len()..].contains(contains_suffix)
        })
        .collect()
}

fn remove_expired_files(directory: &Path, cutoff: Timestamp) {
    for file in matching_files(directory, "events-", ".jsonl") {
        let expired = fs::metadata(&file).and_then(|m| m.modified()).map(|t| Timestamp::from_system_time(t) < cutoff).unwrap_or(false);
        if expired {
            let _ = fs::remove_file(&file);
        }
    }
}

fn read_lines(path: &Path) -> Vec<String> {
    fs::read(path)
        .map(|bytes| String::from_utf8_lossy(&bytes).lines().map(|l| l.trim_end_matches('\r').to_string()).collect())
        .unwrap_or_default()
}

pub fn read_recent_incidents(window_seconds: f64) -> Vec<IncidentRecord> {
    let directory = directory();
    let since = Timestamp::now().add_seconds(-window_seconds);
    let mut incidents: Vec<IncidentRecord> = Vec::new();
    let files: Vec<PathBuf> = matching_files(&directory, "incidents-", ".jsonl")
        .into_iter()
        .filter(|p| p.extension().map_or(false, |e| e == "jsonl"))
        .collect();
    for file in files {
        for line in read_lines(&file) {
            if let Some(item) = IncidentRecord::from_line(&line) {
                if item.last_seen_utc >= since && !item.tactics.is_empty() {
                    incidents.push(item);
                }
            }
        }
    }
    let mut latest: Vec<IncidentRecord> = Vec::new();
    for item in incidents {
        match latest.iter_mut().find(|x| x.incident_id.eq_ignore_ascii_case(&item.incident_id)) {
            Some(existing) if item.last_seen_utc > existing.last_seen_utc => *existing = item,
            Some(_) => {}
            None => latest.push(item),
        }
    }
    latest.sort_by(|a, b| b.last_seen_utc.cmp(&a.last_seen_utc));
    latest
}

pub fn verify_integrity() -> IntegrityReport {
    let directory = directory();
    if !directory.is_dir() {
        return IntegrityReport {
            is_healthy: true,
            issues: vec!["Telemetry directory does not exist; no records to verify.".into()],
            ..Default::default()
        };
    }
    let mut files = matching_files(&directory, "events-", ".jsonl");
    files.sort_by(|a, b| {
        let ma = fs::metadata(a).and_then(|m| m.modified()).ok();
        let mb = fs::metadata(b).and_then(|m| m.modified()).ok();
        ma.cmp(&mb).then_with(|| a.to_string_lossy().to_lowercase().cmp(&b.to_string_lossy().to_lowercase()))
    });

    let mut report = IntegrityReport::default();
    let mut active_chain: Option<String> = None;
    let mut expected_sequence: i64 = 0;
    let mut expected_previous = String::new();

    for path in files {
        report.files_scanned += 1;
        let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        for (index, line) in read_lines(&path).iter().enumerate() {
            let line_number = index + 1;
            let parsed: Option<(HashMap<String, Box<RawValue>>, i64, Option<String>, Option<String>, Option<String>)> = (|| {
                let map: HashMap<String, Box<RawValue>> = serde_json::from_str(line).ok()?;
                let field = |name: &str| map.get(name).map(|r| r.get().to_string());
                let sequence: i64 = match field("sequence") {
                    Some(t) => serde_json::from_str(&t).ok()?,
                    None => 0,
                };
                let text = |name: &str| -> Option<Option<String>> {
                    match field(name) {
                        Some(t) => serde_json::from_str::<Option<String>>(&t).ok(),
                        None => Some(None),
                    }
                };
                let chain = text("chain_id")?;
                let previous = text("previous_event_hash")?;
                let hash = text("event_hash")?;
                Some((map, sequence, chain, previous, hash))
            })();

            let Some((map, sequence, chain, previous, hash)) = parsed else {
                report.invalid_records += 1;
                if report.issues.len() < 10 {
                    report.issues.push(format!("{name}:{line_number}: invalid JSON"));
                }
                continue;
            };

            report.events_scanned += 1;
            let hash_value = hash.unwrap_or_default();
            let chain_value = chain.unwrap_or_default();
            if hash_value.trim().is_empty() || chain_value.trim().is_empty() || sequence <= 0 {
                report.legacy_records += 1;
                active_chain = None;
                expected_sequence = 0;
                expected_previous.clear();
                continue;
            }

            let recomputed = hash_of_stored_line(&map);
            if active_chain.as_deref() != Some(chain_value.as_str()) {
                if sequence != 1 || !previous.as_deref().unwrap_or("").is_empty() {
                    report.chain_breaks += 1;
                    if report.issues.len() < 10 {
                        report.issues.push(format!("{name}:{line_number}: invalid chain start"));
                    }
                }
                active_chain = Some(chain_value);
                expected_sequence = sequence;
                expected_previous = hash_value.clone();
                if !recomputed.eq_ignore_ascii_case(&hash_value) {
                    report.chain_breaks += 1;
                    if report.issues.len() < 10 {
                        report.issues.push(format!("{name}:{line_number}: event hash mismatch"));
                    }
                }
                continue;
            }

            if sequence != expected_sequence + 1
                || !previous.as_deref().unwrap_or("").eq_ignore_ascii_case(&expected_previous)
                || !recomputed.eq_ignore_ascii_case(&hash_value)
            {
                report.chain_breaks += 1;
                if report.issues.len() < 10 {
                    report.issues.push(format!("{name}:{line_number}: sequence, predecessor, or hash mismatch"));
                }
            }
            expected_sequence = sequence;
            expected_previous = hash_value;
        }
    }

    report.is_healthy = report.invalid_records == 0 && report.chain_breaks == 0;
    report
}

pub fn summarize(window_seconds: f64) -> Summary {
    #[derive(serde::Deserialize)]
    struct Line {
        #[serde(default)]
        timestamp_utc: Option<String>,
        #[serde(default)]
        severity: Option<String>,
        #[serde(default)]
        source: Option<String>,
    }

    let directory = directory();
    let since = Timestamp::now().add_seconds(-window_seconds);
    let mut summary = Summary { since_utc: since, ..Default::default() };
    if !directory.is_dir() {
        return summary;
    }
    let increment = |items: &mut Vec<(String, i32)>, key: Option<String>| {
        let key = key.filter(|k| !k.trim().is_empty()).unwrap_or_else(|| "UNKNOWN".into());
        match items.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(&key)) {
            Some(entry) => entry.1 += 1,
            None => items.push((key, 1)),
        }
    };
    let files: Vec<PathBuf> = matching_files(&directory, "events-", ".jsonl")
        .into_iter()
        .filter(|p| p.extension().map_or(false, |e| e == "jsonl"))
        .collect();
    for file in files {
        for line in read_lines(&file) {
            let Ok(item) = serde_json::from_str::<Line>(&line) else { continue };
            let timestamp = item.timestamp_utc.as_deref().and_then(Timestamp::parse).unwrap_or_default();
            if timestamp < since {
                continue;
            }
            summary.total_events += 1;
            increment(&mut summary.by_severity, item.severity);
            increment(&mut summary.by_source, item.source);
        }
    }
    summary
}
