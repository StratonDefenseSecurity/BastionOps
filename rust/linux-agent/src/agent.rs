//! The systemd service (bastionops.service): every monitor on its own cadence.

use crate::config::LinuxConfig;
use crate::monitors::{AuthMonitor, KernelModuleMonitor, NetworkMonitor, PersistenceMonitor};
use crate::process_monitor::ProcessMonitor;
use bastionops_core::{logger, sensor, telemetry};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

pub const INSTALLED_BINARY: &str = "/opt/bastionops/bastionops";
pub const INSTALLED_HASH_FILE: &str = "/opt/bastionops/bastionops.sha256";

struct Sensor {
    name: &'static str,
    interval: Duration,
    next: Instant,
    scan: Box<dyn FnMut()>,
}

pub fn run(config: &LinuxConfig) -> i32 {
    logger::audit(&format!("BastionOps Linux agent {} starting (pid {}).", env!("CARGO_PKG_VERSION"), std::process::id()), "Agent");
    if config.telemetry.as_ref().and_then(|t| t.remote.as_ref()).map_or(false, |r| r.enabled) {
        logger::warning("Remote telemetry is not available in the Linux agent yet; events stay local.", "Agent");
    }
    verify_self_integrity();
    crate::isolation::enforce_lease("agent-start");

    let fast = Duration::from_secs(config.scan_interval_seconds.max(2) as u64);
    let now = Instant::now();
    let mut sensors: Vec<Sensor> = Vec::new();
    let mut add = |name: &'static str, interval: Duration, scan: Box<dyn FnMut()>| sensors.push(Sensor { name, interval, next: now, scan });
    if config.process_monitor {
        let mut m = ProcessMonitor::default();
        add("linux-process", fast, Box::new(move || m.scan()));
    }
    if config.network_monitor {
        let mut m = NetworkMonitor::new(&config.suspicious_ports());
        add("linux-network", fast * 2, Box::new(move || m.scan()));
    }
    if config.auth_monitor {
        let mut m = AuthMonitor::new(config.ssh_bruteforce_threshold);
        add("linux-auth", fast * 2, Box::new(move || m.scan()));
    }
    if config.persistence_monitor {
        let mut m = PersistenceMonitor::default();
        add("linux-persistence", Duration::from_secs(60), Box::new(move || m.scan()));
    }
    if config.kernel_module_monitor {
        let mut m = KernelModuleMonitor::default();
        add("linux-kernel", Duration::from_secs(30), Box::new(move || m.scan()));
    }
    // The agent enforces the isolation lease every minute; the systemd timer
    // is the independent second line.
    add("isolation-lease", Duration::from_secs(60), Box::new(|| {
        crate::isolation::enforce_lease("agent");
    }));

    sensor::enable_persistence();
    for s in &sensors {
        sensor::register(s.name, Some((s.interval * 4 + Duration::from_secs(30)).as_secs_f64()));
    }

    while !crate::unix::stop_requested() {
        let now = Instant::now();
        for s in sensors.iter_mut() {
            if now < s.next {
                continue;
            }
            s.next = now + s.interval;
            // One failing sensor never stops the others.
            match catch_unwind(AssertUnwindSafe(|| (s.scan)())) {
                Ok(()) => sensor::heartbeat(s.name),
                Err(panic) => {
                    let detail = panic
                        .downcast_ref::<String>()
                        .cloned()
                        .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                        .unwrap_or_else(|| "panic".into());
                    sensor::mark_failure(s.name, &detail);
                    logger::error(&format!("Sensor {} failed: {detail} (sensor degradation)", s.name), "Agent");
                }
            }
        }
        for _ in 0..5 {
            if crate::unix::stop_requested() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    for s in &sensors {
        sensor::mark_stopped(s.name);
    }
    logger::audit("BastionOps Linux agent stopped.", "Agent");
    0
}

/// Compares the running binary with the SHA-256 recorded at install time.
fn verify_self_integrity() {
    let Ok(running) = std::env::current_exe() else { return };
    if running != std::path::Path::new(INSTALLED_BINARY) {
        return;
    }
    let Ok(recorded) = std::fs::read_to_string(INSTALLED_HASH_FILE) else { return };
    let expected = recorded.split_whitespace().next().unwrap_or("").to_string();
    match std::fs::read(&running) {
        Ok(bytes) => {
            let actual = telemetry::sha256_upper(&bytes);
            if actual.eq_ignore_ascii_case(&expected) {
                logger::audit(&format!("Agent integrity verified sha256={actual}"), "Agent");
            } else {
                logger::threat(&format!("Agent binary does not match the installed SHA-256 (expected {expected}, actual {actual}) (tamper, defense evasion)"), "Agent");
            }
        }
        Err(e) => logger::warning(&format!("Agent integrity check failed: {e}"), "Agent"),
    }
}
