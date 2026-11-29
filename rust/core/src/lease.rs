//! Time-limited host isolation lease, identical on Windows and Linux
//! (`state/panic-lease.json`). Every isolation writes it BEFORE blocking
//! traffic; agent and failsafe remove the block once it is missing,
//! unreadable or expired.

use crate::json;
use crate::time::Timestamp;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_DURATION: Duration = Duration::from_secs(2 * 3600);
pub const MAXIMUM_DURATION: Duration = Duration::from_secs(24 * 3600);
pub const MINIMUM_DURATION: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseState {
    Missing,
    Active,
    Expired,
    Invalid,
}

impl LeaseState {
    pub fn as_str(&self) -> &'static str {
        match self {
            LeaseState::Missing => "Missing",
            LeaseState::Active => "Active",
            LeaseState::Expired => "Expired",
            LeaseState::Invalid => "Invalid",
        }
    }
}

impl std::fmt::Display for LeaseState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

pub fn clamp(requested: Duration) -> Duration {
    requested.clamp(MINIMUM_DURATION, MAXIMUM_DURATION)
}

/// Pure evaluation (unit-tested; same rules as the C# `IsolationLease.Evaluate`).
pub fn evaluate(text: &str, now: Timestamp) -> (LeaseState, Option<Timestamp>) {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else { return (LeaseState::Invalid, None) };
    let Some(expires) = value.get("expires_utc").and_then(|v| v.as_str()).and_then(Timestamp::parse) else {
        return (LeaseState::Invalid, None);
    };
    let ahead = expires.seconds_since(now);
    if ahead > (MAXIMUM_DURATION + Duration::from_secs(300)).as_secs_f64() {
        return (LeaseState::Invalid, Some(expires));
    }
    (if ahead > 0.0 { LeaseState::Active } else { LeaseState::Expired }, Some(expires))
}

/// A lease file location (the default is `<root>/state/panic-lease.json`).
#[derive(Clone, Debug)]
pub struct Lease {
    path: PathBuf,
}

impl Default for Lease {
    fn default() -> Self {
        Self::at(&crate::paths::state_directory())
    }
}

impl Lease {
    pub fn at(state_directory: &Path) -> Self {
        Self { path: state_directory.join("panic-lease.json") }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn read(&self) -> (LeaseState, Option<Timestamp>) {
        match std::fs::read_to_string(&self.path) {
            Ok(text) => evaluate(&text, Timestamp::now()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (LeaseState::Missing, None),
            Err(_) => (LeaseState::Invalid, None),
        }
    }

    pub fn write(&self, expires: Timestamp, activated_by: &str) -> Result<(), String> {
        if let Some(dir) = self.path.parent() {
            crate::telemetry::create_private_dir(dir).map_err(|e| e.to_string())?;
        }
        let body = json::Object::new()
            .raw("activated_utc", &json::string(&Timestamp::now().to_o()))
            .raw("expires_utc", &json::string(&expires.to_o()))
            .raw("activated_by", &json::string(activated_by))
            .finish();
        crate::telemetry::write_private_file(&self.path, body.as_bytes()).map_err(|e| e.to_string())
    }

    pub fn delete(&self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> Timestamp {
        Timestamp::parse("2026-11-13T12:00:00Z").unwrap()
    }

    fn lease(seconds: f64) -> String {
        format!("{{\"expires_utc\":\"{}\"}}", now().add_seconds(seconds).to_o())
    }

    #[test]
    fn states() {
        assert_eq!(evaluate(&lease(7200.0), now()).0, LeaseState::Active);
        assert_eq!(evaluate(&lease(-60.0), now()).0, LeaseState::Expired);
        assert_eq!(evaluate(&lease(7.0 * 86400.0), now()).0, LeaseState::Invalid);
        for bad in ["", "not json", "{}", "{\"expires_utc\":\"tomorrow\"}", "[]"] {
            assert_eq!(evaluate(bad, now()).0, LeaseState::Invalid, "{bad}");
        }
    }

    #[test]
    fn clamps() {
        assert_eq!(clamp(Duration::from_secs(7 * 86400)), MAXIMUM_DURATION);
        assert_eq!(clamp(Duration::ZERO), MINIMUM_DURATION);
    }

    #[test]
    fn write_read_delete() {
        let dir = std::env::temp_dir().join(format!("bastionops-lease-{}", crate::ids::guid_n()));
        let lease = Lease::at(&dir);
        assert_eq!(lease.read().0, LeaseState::Missing);
        lease.write(Timestamp::now().add_seconds(3600.0), "test").unwrap();
        assert_eq!(lease.read().0, LeaseState::Active);
        lease.delete();
        assert_eq!(lease.read().0, LeaseState::Missing);
        let _ = std::fs::remove_dir_all(dir);
    }
}
