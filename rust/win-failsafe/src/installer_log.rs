//! Appends to the same log as the C# installer
//! (`C:\ProgramData\BastionOps\logs\installer.log`, same line format).

use bastionops_core::time::Timestamp;
use std::io::Write;
use std::path::PathBuf;

const MAX_BYTES: u64 = 5 * 1024 * 1024;

pub fn path() -> PathBuf {
    let directory = bastionops_core::paths::root_directory().join("logs");
    if std::fs::create_dir_all(&directory).is_ok() {
        directory.join("installer.log")
    } else {
        std::env::temp_dir().join("BastionOps-installer.log")
    }
}

pub fn write(message: &str) {
    let path = path();
    if std::fs::metadata(&path).map(|m| m.len() > MAX_BYTES).unwrap_or(false) {
        let _ = std::fs::rename(&path, PathBuf::from(format!("{}.1", path.display())));
    }
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = write!(file, "{} [{}] {}\r\n", Timestamp::now().to_o(), std::process::id(), message);
    }
}
