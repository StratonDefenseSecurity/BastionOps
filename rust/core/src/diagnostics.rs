//! Port of `StartupDiagnostics`: records fatal errors where an operator will
//! look. On Linux nothing goes to /tmp (a root process appending to a
//! predictable world-writable path is a symlink-attack target).

use crate::time::Timestamp;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

static SYNC: Mutex<()> = Mutex::new(());

fn targets() -> Vec<PathBuf> {
    if cfg!(windows) {
        vec![
            std::env::temp_dir().join("BastionOps-service-startup.log"),
            crate::paths::root_directory().join("logs").join("service-startup.log"),
        ]
    } else {
        vec![crate::paths::log_directory().join("service-startup.log")]
    }
}

pub fn record(phase: &str, error: &str) {
    let entry = format!("[{}] {}: {}\n", Timestamp::now().to_o(), phase, error);
    let _guard = SYNC.lock().unwrap_or_else(|p| p.into_inner());
    for path in targets() {
        if let Some(dir) = path.parent() {
            let _ = crate::telemetry::create_private_dir(dir);
        }
        let mut options = std::fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        if let Ok(mut file) = options.open(&path) {
            let _ = file.write_all(entry.as_bytes());
        }
    }
}

/// Equivalent of the C# global unhandled-exception handlers.
pub fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        record("Unhandled panic", &info.to_string());
        previous(info);
    }));
}
