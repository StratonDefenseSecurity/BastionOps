//! Port of `CdsLogger`: audit log line + console + risk engine + incidents +
//! telemetry, in that order, for every message.

use crate::incident::IncidentManager;
use crate::paths;
use crate::risk::{BehavioralDetectionConfig, BehavioralRiskEngine, SecurityObservation};
use crate::text::{is_control, truncate_utf16, utf16_len};
use crate::time::Timestamp;
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, OnceLock};

struct Logger {
    path: PathBuf,
    enabled: bool,
    console: bool,
    engine: BehavioralRiskEngine,
    incidents: IncidentManager,
    file: Option<(PathBuf, File)>,
}

fn logger() -> MutexGuard<'static, Logger> {
    static LOGGER: OnceLock<Mutex<Logger>> = OnceLock::new();
    LOGGER
        .get_or_init(|| {
            Mutex::new(Logger {
                path: paths::log_directory().join("audit.log"),
                enabled: true,
                console: true,
                engine: BehavioralRiskEngine::default(),
                incidents: IncidentManager::default(),
                file: None,
            })
        })
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

pub fn initialize(log_path: Option<&str>, enabled: bool) {
    let mut l = logger();
    l.path = paths::safe_log_path(log_path);
    l.enabled = enabled;
    l.file = None;
    if let Some(dir) = l.path.parent() {
        if let Err(e) = crate::telemetry::create_private_dir(dir) {
            eprintln!("[ERROR] Failed to create log directory: {e}");
        }
    }
}

/// Mirrors stdout output (journald) — disabled for interactive commands that
/// print their own result.
pub fn set_console(enabled: bool) {
    logger().console = enabled;
}

pub fn configure_behavioral_detection(config: &BehavioralDetectionConfig) {
    let mut l = logger();
    l.engine.configure(config);
    let path = paths::adaptive_memory_path();
    l.engine.adaptive_memory().try_load(&path);
    l.incidents = IncidentManager::default();
}

fn sanitize(value: &str, max: usize) -> String {
    if value.trim().is_empty() {
        return String::new();
    }
    let clean: String = value.chars().filter(|c| !is_control(*c) || *c == '\t').collect();
    if utf16_len(&clean) <= max {
        clean
    } else {
        truncate_utf16(&clean, max)
    }
}

pub fn log(level: &str, message: &str, source: &str) {
    let stamp = Timestamp::now().local_log_stamp();
    let level = sanitize(level, 32);
    let source = sanitize(source, 96);
    let message = sanitize(message, 4096);
    let entry = format!("[{stamp}] [{level}] [{source}] {message}");

    let mut l = logger();
    if l.enabled {
        let path = l.path.clone();
        let reopen = l.file.as_ref().map_or(true, |(p, _)| *p != path);
        if reopen {
            l.file = open_log(&path).map(|f| (path.clone(), f));
        }
        let failed = match l.file.as_mut() {
            Some((_, file)) => writeln!(file, "{entry}").is_err(),
            None => true,
        };
        if failed {
            l.file = None;
            eprintln!("[{stamp}] [ERROR] [Logger] Failed to write log");
        }
    }
    if l.console {
        println!("{entry}");
    }

    let observation = SecurityObservation::new(Timestamp::now(), &level, &source, &message);
    let assessment = l.engine.observe(&observation);
    let incident = l.incidents.observe(&SecurityObservation::new(Timestamp::now(), &level, &source, &message), &assessment);
    drop(l);
    crate::telemetry::publish(&level, &source, &message, Some(&assessment), incident.as_ref().map(|i| i.incident_id.as_str()));
}

fn open_log(path: &std::path::Path) -> Option<File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).ok()
}

pub fn info(message: &str, source: &str) {
    log("INFO", message, source);
}

pub fn warning(message: &str, source: &str) {
    log("WARNING", message, source);
}

pub fn error(message: &str, source: &str) {
    log("ERROR", message, source);
}

pub fn audit(message: &str, source: &str) {
    log("AUDIT", message, source);
}

pub fn threat(message: &str, source: &str) {
    log("THREAT", message, source);
}
