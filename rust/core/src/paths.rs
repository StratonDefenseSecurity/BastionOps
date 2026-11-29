//! Same locations as the C# `ConfigurationPaths`.

use std::path::{Path, PathBuf};

/// Windows: `C:\ProgramData\BastionOps`; Linux: `/var/lib/bastionops`.
pub fn root_directory() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join("BastionOps")
    } else {
        PathBuf::from("/var/lib/bastionops")
    }
}

/// Windows: `<root>\logs`; Linux: `/var/log/bastionops`.
pub fn log_directory() -> PathBuf {
    if cfg!(windows) {
        root_directory().join("logs")
    } else {
        PathBuf::from("/var/log/bastionops")
    }
}

pub fn state_directory() -> PathBuf {
    root_directory().join("state")
}

pub fn telemetry_directory() -> PathBuf {
    root_directory().join("telemetry")
}

/// Fallback for a non-privileged diagnostic run (LocalApplicationData).
pub fn user_telemetry_directory() -> PathBuf {
    let base = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir)
    } else {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share")).unwrap_or_else(std::env::temp_dir)
    };
    base.join("BastionOps").join("telemetry")
}

pub fn adaptive_memory_path() -> PathBuf {
    state_directory().join("adaptive-memory.dpapi")
}

pub fn sensor_health_path() -> PathBuf {
    state_directory().join("sensor-health.json")
}

/// The audit log cannot be redirected anywhere except the protected default
/// or the temp directory (tests), exactly like `SafeLogPath`.
pub fn safe_log_path(requested: Option<&str>) -> PathBuf {
    if let Some(requested) = requested.filter(|r| !r.trim().is_empty()) {
        let candidate = absolute(Path::new(requested));
        if starts_with_ci(&candidate, &absolute(&std::env::temp_dir())) {
            return candidate;
        }
    }
    log_directory().join("audit.log")
}

/// Path is inside the protected root or the temp directory.
pub fn is_safe_data_path(path: &Path) -> bool {
    let candidate = absolute(path);
    starts_with_ci(&candidate, &absolute(&root_directory())) || starts_with_ci(&candidate, &absolute(&std::env::temp_dir()))
}

fn absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map(|d| d.join(path)).unwrap_or_else(|_| path.to_path_buf())
    }
}

fn starts_with_ci(path: &Path, root: &Path) -> bool {
    let p = path.to_string_lossy().trim_end_matches(['/', '\\']).to_lowercase();
    let r = root.to_string_lossy().trim_end_matches(['/', '\\']).to_lowercase();
    !r.is_empty() && p.starts_with(&r)
}
