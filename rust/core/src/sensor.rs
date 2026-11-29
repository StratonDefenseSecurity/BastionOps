//! Port of `SensorHealthRegistry` (persisted in `state/sensor-health.json`,
//! same PascalCase JSON as the C# agent).

use crate::json;
use crate::paths;
use crate::text::clean;
use crate::time::Timestamp;
use serde::Deserialize;
use std::sync::{Mutex, MutexGuard, OnceLock};

#[derive(Clone, Debug, PartialEq)]
pub struct SensorHealthRecord {
    pub name: String,
    pub state: String,
    pub registered_utc: Timestamp,
    pub last_heartbeat_utc: Timestamp,
    pub error_count: i32,
    pub last_error: String,
}

#[derive(Clone, Debug, Default)]
pub struct SensorHealthReport {
    pub is_healthy: bool,
    pub sensors: Vec<SensorHealthRecord>,
}

impl SensorHealthReport {
    pub fn to_display_string(&self) -> String {
        let state = if self.sensors.is_empty() {
            "NO_ACTIVE_SENSORS"
        } else if self.is_healthy {
            "HEALTHY"
        } else {
            "DEGRADED"
        };
        let mut lines = vec![format!("Sensor health: {state}")];
        let mut sorted = self.sensors.clone();
        sorted.sort_by(|a, b| a.name.cmp(&b.name));
        lines.extend(sorted.iter().map(|x| {
            format!("  {}: {}; heartbeat={}; errors={}; last_error={}", x.name, x.state, x.last_heartbeat_utc.to_o(), x.error_count, x.last_error)
        }));
        lines.join(if cfg!(windows) { "\r\n" } else { "\n" })
    }
}

struct Mutable {
    name: String,
    registered: Timestamp,
    last_heartbeat: Timestamp,
    stale_after_seconds: f64,
    error_count: i32,
    last_error: String,
    stopped: bool,
}

#[derive(Default)]
struct Registry {
    records: Vec<Mutable>, // insertion order, names compared case-insensitively
    loaded: bool,
    persistence: bool,
}

fn registry() -> MutexGuard<'static, Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(Registry::default())).lock().unwrap_or_else(|p| p.into_inner())
}

impl Registry {
    fn find(&mut self, name: &str) -> Option<&mut Mutable> {
        self.records.iter_mut().find(|r| r.name.eq_ignore_ascii_case(name))
    }

    fn ensure_loaded(&mut self) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        if !self.persistence {
            return;
        }
        #[derive(Deserialize)]
        #[serde(default)]
        struct Wire {
            #[serde(rename = "Name")]
            name: Option<String>,
            #[serde(rename = "State")]
            state: Option<String>,
            #[serde(rename = "RegisteredUtc")]
            registered: Option<String>,
            #[serde(rename = "LastHeartbeatUtc")]
            last_heartbeat: Option<String>,
            #[serde(rename = "ErrorCount")]
            error_count: i32,
            #[serde(rename = "LastError")]
            last_error: Option<String>,
        }
        impl Default for Wire {
            fn default() -> Self {
                Self { name: Some(String::new()), state: Some("UNKNOWN".into()), registered: None, last_heartbeat: None, error_count: 0, last_error: Some(String::new()) }
            }
        }
        let Ok(text) = std::fs::read_to_string(paths::sensor_health_path()) else { return };
        match serde_json::from_str::<Vec<Wire>>(&text) {
            Ok(items) => {
                for item in items {
                    let name = item.name.unwrap_or_default();
                    if name.trim().is_empty() {
                        continue;
                    }
                    let parse = |v: Option<String>| v.and_then(|s| Timestamp::parse(&s)).unwrap_or_default();
                    let record = Mutable {
                        name: name.clone(),
                        registered: parse(item.registered),
                        last_heartbeat: parse(item.last_heartbeat),
                        stale_after_seconds: 90.0,
                        error_count: item.error_count.clamp(0, 100_000),
                        last_error: clean(item.last_error.as_deref(), 240, false),
                        stopped: item.state.as_deref().map_or(false, |s| s.eq_ignore_ascii_case("STOPPED")),
                    };
                    match self.records.iter_mut().find(|r| r.name.eq_ignore_ascii_case(&name)) {
                        Some(existing) => *existing = record,
                        None => self.records.push(record),
                    }
                }
            }
            Err(_) => self.records.clear(),
        }
    }

    fn snapshot(&self, now: Timestamp) -> Vec<SensorHealthRecord> {
        self.records.iter().map(|r| to_record(r, now)).collect()
    }

    fn persist(&self) {
        if !self.persistence {
            return;
        }
        let path = paths::sensor_health_path();
        if let Some(dir) = path.parent() {
            let _ = crate::telemetry::create_private_dir(dir);
        }
        let items: Vec<String> = self
            .snapshot(Timestamp::now())
            .iter()
            .map(|r| {
                json::Object::new()
                    .raw("Name", &json::string(&r.name))
                    .raw("State", &json::string(&r.state))
                    .raw("RegisteredUtc", &json::timestamp(r.registered_utc))
                    .raw("LastHeartbeatUtc", &json::timestamp(r.last_heartbeat_utc))
                    .raw("ErrorCount", &json::i64(r.error_count as i64))
                    .raw("LastError", &json::string(&r.last_error))
                    .finish()
            })
            .collect();
        // Advisory: protection continues if this fails.
        let _ = crate::telemetry::write_private_file(&path, format!("[{}]", items.join(",")).as_bytes());
    }
}

fn to_record(r: &Mutable, now: Timestamp) -> SensorHealthRecord {
    let state = if r.stopped {
        "STOPPED"
    } else if now.seconds_since(r.last_heartbeat) > r.stale_after_seconds {
        "STALE"
    } else if r.error_count > 0 {
        "DEGRADED"
    } else {
        "RUNNING"
    };
    SensorHealthRecord {
        name: r.name.clone(),
        state: state.into(),
        registered_utc: r.registered,
        last_heartbeat_utc: r.last_heartbeat,
        error_count: r.error_count,
        last_error: r.last_error.clone(),
    }
}

pub fn enable_persistence() {
    let mut r = registry();
    r.persistence = true;
    if r.records.is_empty() {
        r.loaded = false;
    }
}

pub fn register(name: &str, stale_after_seconds: Option<f64>) {
    if name.trim().is_empty() {
        return;
    }
    let mut r = registry();
    r.ensure_loaded();
    let now = Timestamp::now();
    match r.find(name) {
        Some(record) => {
            record.stopped = false;
            record.last_heartbeat = now;
            if let Some(s) = stale_after_seconds {
                record.stale_after_seconds = s;
            }
            record.error_count = 0;
            record.last_error.clear();
        }
        None => r.records.push(Mutable {
            name: name.into(),
            registered: now,
            last_heartbeat: now,
            stale_after_seconds: stale_after_seconds.unwrap_or(90.0),
            error_count: 0,
            last_error: String::new(),
            stopped: false,
        }),
    }
    r.persist();
}

pub fn heartbeat(name: &str) {
    let mut r = registry();
    r.ensure_loaded();
    if let Some(record) = r.find(name) {
        record.last_heartbeat = Timestamp::now();
        record.stopped = false;
        r.persist();
    }
}

pub fn mark_failure(name: &str, error: &str) {
    if name.trim().is_empty() {
        return;
    }
    let mut r = registry();
    r.ensure_loaded();
    if r.find(name).is_none() {
        let now = Timestamp::now();
        r.records.push(Mutable {
            name: name.into(),
            registered: now,
            last_heartbeat: now,
            stale_after_seconds: 90.0,
            error_count: 0,
            last_error: String::new(),
            stopped: false,
        });
    }
    if let Some(record) = r.find(name) {
        record.error_count += 1;
        record.last_error = clean(Some(error), 240, false);
    }
    r.persist();
}

pub fn mark_stopped(name: &str) {
    let mut r = registry();
    r.ensure_loaded();
    if let Some(record) = r.find(name) {
        record.stopped = true;
        r.persist();
    }
}

pub fn snapshot() -> SensorHealthReport {
    let mut r = registry();
    r.ensure_loaded();
    let sensors = r.snapshot(Timestamp::now());
    SensorHealthReport { is_healthy: !sensors.is_empty() && sensors.iter().all(|s| s.state == "RUNNING"), sensors }
}
