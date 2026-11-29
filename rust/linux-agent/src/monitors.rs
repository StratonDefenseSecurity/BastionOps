//! Persistence (file integrity), network, authentication and kernel monitors.

use crate::process_monitor::read_text;
use crate::{authparse, netparse};
use bastionops_core::time::Timestamp;
use bastionops_core::{json, logger, process, telemetry};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

// ---------------------------------------------------------------------------
// Persistence: places attackers use to persist or escalate. The baseline
// survives reboots, so changes made while the agent was stopped are reported
// at the next start. Same format as the C# agent (no false alarms on upgrade).
// ---------------------------------------------------------------------------

const MAX_FILES: usize = 5000;
const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;

const FIXED_PATHS: [&str; 37] = [
    "/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
    "/var/spool/cron", "/etc/anacrontab",
    "/etc/systemd/system", "/etc/init.d", "/etc/rc.local",
    "/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
    "/etc/profile", "/etc/profile.d", "/etc/bash.bashrc", "/etc/environment",
    "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow",
    "/etc/sudoers", "/etc/sudoers.d",
    "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d", "/etc/pam.d",
    "/etc/udev/rules.d", "/etc/modules", "/etc/modules-load.d", "/etc/modprobe.d",
    "/etc/xdg/autostart", "/etc/hosts", "/etc/resolv.conf",
    "/root/.ssh", "/root/.bashrc", "/root/.profile",
];

const HOME_RELATIVE: [&str; 8] = [
    ".ssh/authorized_keys", ".ssh/authorized_keys2", ".bashrc", ".profile", ".bash_profile", ".zshrc", ".config/autostart", ".config/systemd/user",
];

fn baseline_path() -> PathBuf {
    bastionops_core::paths::state_directory().join("persistence-baseline.json")
}

#[derive(Default)]
pub struct PersistenceMonitor {
    baseline: Option<HashMap<String, String>>,
}

impl PersistenceMonitor {
    pub fn scan(&mut self) {
        let current = snapshot();
        if self.baseline.is_none() {
            match load_baseline() {
                Some(saved) => self.baseline = Some(saved),
                None => {
                    save_baseline(&current);
                    logger::audit(&format!("Persistence baseline created with {} files.", current.len()), "PersistenceMonitor");
                    self.baseline = Some(current);
                    return;
                }
            }
        }
        let baseline = self.baseline.as_ref().expect("set above");
        let mut changed = false;
        let mut paths: Vec<&String> = current.keys().collect();
        paths.sort();
        for path in paths {
            match baseline.get(path) {
                None => {
                    report(path, "created");
                    changed = true;
                }
                Some(before) if before != &current[path] => {
                    report(path, "modified");
                    changed = true;
                }
                _ => {}
            }
        }
        let mut removed: Vec<&String> = baseline.keys().filter(|p| !current.contains_key(*p)).collect();
        removed.sort();
        for path in removed {
            report(path, "deleted");
            changed = true;
        }
        if changed {
            save_baseline(&current);
            self.baseline = Some(current);
        }
    }
}

fn report(path: &str, change: &str) {
    let message = format!("Persistence location {change}: {path}");
    if path == "/etc/ld.so.preload" || path.starts_with("/etc/ld.so.conf") {
        logger::threat(&format!("{message} (library preload persistence / rootkit technique, defense evasion)"), "PersistenceMonitor");
    } else if path.contains("/.ssh/") || path.ends_with("authorized_keys") {
        logger::threat(&format!("{message} (SSH key persistence)"), "PersistenceMonitor");
    } else if path.starts_with("/etc/sudoers") || matches!(path, "/etc/passwd" | "/etc/shadow" | "/etc/group") {
        logger::threat(&format!("{message} (account or privilege change, privilege escalation)"), "PersistenceMonitor");
    } else {
        logger::warning(&format!("{message} (persistence)"), "PersistenceMonitor");
    }
}

fn snapshot() -> HashMap<String, String> {
    let mut result = HashMap::new();
    let mut roots: Vec<PathBuf> = FIXED_PATHS.iter().map(PathBuf::from).collect();
    if let Ok(homes) = fs::read_dir("/home") {
        for home in homes.filter_map(|e| e.ok()).filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false)) {
            roots.extend(HOME_RELATIVE.iter().map(|r| home.path().join(r)));
        }
    }
    for root in roots {
        if result.len() >= MAX_FILES {
            break;
        }
        match fs::symlink_metadata(&root) {
            Ok(meta) if meta.is_dir() => walk(&root, 0, &mut result),
            Ok(_) => add_file(&mut result, &root),
            Err(_) => {}
        }
    }
    result
}

/// Up to three levels below each root (like `MaxRecursionDepth = 3`).
/// Symlinked directories are not followed (no loops).
fn walk(directory: &Path, depth: u32, result: &mut HashMap<String, String>) {
    let Ok(entries) = fs::read_dir(directory) else { return };
    for entry in entries.filter_map(|e| e.ok()) {
        if result.len() >= MAX_FILES {
            return;
        }
        let path = entry.path();
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_dir() {
            if depth < 3 {
                walk(&path, depth + 1, result);
            }
        } else if kind.is_symlink() {
            if !fs::metadata(&path).map(|m| m.is_dir()).unwrap_or(false) {
                add_file(result, &path);
            }
        } else {
            add_file(result, &path);
        }
    }
}

fn add_file(result: &mut HashMap<String, String>, path: &Path) {
    let key = path.to_string_lossy().into_owned();
    let Ok(meta) = fs::symlink_metadata(path) else { return };
    if meta.file_type().is_symlink() {
        if let Ok(target) = fs::read_link(path) {
            result.insert(key, format!("link:{}", target.to_string_lossy()));
        }
        return;
    }
    if !meta.is_file() {
        // FIFOs, sockets and devices are never opened (opening a FIFO blocks).
        result.insert(key, "special".into());
        return;
    }
    if meta.len() > MAX_FILE_BYTES {
        let ticks = meta.modified().map(|t| Timestamp::from_system_time(t).ticks).unwrap_or(0);
        result.insert(key, format!("size:{}:{}", meta.len(), ticks));
        return;
    }
    let Ok(mut file) = fs::File::open(path) else { return };
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buffer[..n]),
            Err(_) => return,
        }
    }
    result.insert(key, hasher.finalize().iter().map(|b| format!("{b:02X}")).collect());
}

fn load_baseline() -> Option<HashMap<String, String>> {
    let text = fs::read_to_string(baseline_path()).ok()?;
    match serde_json::from_str(&text) {
        Ok(map) => Some(map),
        Err(_) => {
            logger::warning("Persistence baseline unreadable; a new one is created.", "PersistenceMonitor");
            None
        }
    }
}

fn save_baseline(baseline: &HashMap<String, String>) {
    let mut keys: Vec<&String> = baseline.keys().collect();
    keys.sort();
    let mut object = json::Object::new();
    for key in keys {
        object = object.raw(key, &json::string(&baseline[key]));
    }
    let directory = bastionops_core::paths::state_directory();
    let _ = telemetry::create_private_dir(&directory);
    if let Err(e) = telemetry::write_private_file(&baseline_path(), object.finish().as_bytes()) {
        logger::warning(&format!("Could not save the persistence baseline: {e}"), "PersistenceMonitor");
    }
}

// ---------------------------------------------------------------------------
// Network: new listening sockets and connections to typical C2 ports.
// ---------------------------------------------------------------------------

pub struct NetworkMonitor {
    suspicious_ports: HashSet<i32>,
    listeners: Option<HashSet<String>>,
    reported: HashSet<String>,
}

impl NetworkMonitor {
    pub fn new(ports: &[i32]) -> Self {
        Self { suspicious_ports: ports.iter().copied().collect(), listeners: None, reported: HashSet::new() }
    }

    pub fn scan(&mut self) {
        let mut listeners = HashSet::new();
        for (file, protocol) in [("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6"), ("/proc/net/udp", "udp"), ("/proc/net/udp6", "udp6")] {
            let Some(text) = read_text(file) else { continue };
            for line in text.lines().skip(1) {
                let Some(((local, local_port), (remote, remote_port), state)) = netparse::parse_line(line) else { continue };
                let listening = if protocol.starts_with("tcp") { state == "0A" } else { remote_port == 0 };
                if listening {
                    listeners.insert(format!("{protocol}/{local}:{local_port}"));
                } else if state == "01" && self.suspicious_ports.contains(&(remote_port as i32)) {
                    let key = format!("{protocol}/{remote}:{remote_port}");
                    if self.reported.insert(key) {
                        logger::threat(
                            &format!("Connection to typical reverse-shell/C2 port: {local}:{local_port} -> {remote}:{remote_port} ({protocol}) (command and control)"),
                            "NetworkMonitor",
                        );
                    }
                }
            }
        }
        if let Some(previous) = &self.listeners {
            let mut added: Vec<&String> = listeners.difference(previous).collect();
            added.sort();
            for item in added {
                logger::warning(&format!("New listening socket: {item} (possible backdoor or unauthorized service)"), "NetworkMonitor");
            }
        }
        self.listeners = Some(listeners);
        if self.reported.len() > 10_000 {
            self.reported.clear();
        }
    }
}

// ---------------------------------------------------------------------------
// Authentication: SSH brute force, direct root logins, account changes.
// /var/log/auth.log (Debian/Ubuntu), /var/log/secure (RHEL/Fedora) or journal.
// ---------------------------------------------------------------------------

pub struct AuthMonitor {
    threshold: usize,
    failures: HashMap<String, VecDeque<Timestamp>>,
    alerted: HashSet<String>,
    file: Option<PathBuf>,
    offset: Option<u64>,
    journal_since: i64,
}

impl AuthMonitor {
    pub fn new(threshold: i32) -> Self {
        let file = ["/var/log/auth.log", "/var/log/secure"].iter().map(PathBuf::from).find(|p| p.exists());
        Self {
            threshold: threshold.max(1) as usize,
            failures: HashMap::new(),
            alerted: HashSet::new(),
            file,
            offset: None,
            journal_since: Timestamp::now().unix_seconds(),
        }
    }

    pub fn scan(&mut self) {
        for line in self.read_new_lines() {
            self.process(&line);
        }
        let now = Timestamp::now();
        self.failures.retain(|ip, queue| {
            while queue.front().map_or(false, |t| now.seconds_since(*t) > 600.0) {
                queue.pop_front();
            }
            queue.len() > 0 || {
                self.alerted.remove(ip);
                false
            }
        });
    }

    fn process(&mut self, line: &str) {
        if let Some(ip) = authparse::failed_login_ip(line) {
            let queue = self.failures.entry(ip.clone()).or_default();
            queue.push_back(Timestamp::now());
            if queue.len() >= self.threshold && self.alerted.insert(ip.clone()) {
                logger::threat(&format!("SSH brute force: {} failed logins from {ip} in 10 minutes (credential access)", queue.len()), "AuthMonitor");
            }
            return;
        }
        if let Some(ip) = authparse::accepted_root_ip(line) {
            logger::warning(&format!("Direct root login over SSH from {ip}"), "AuthMonitor");
            return;
        }
        if authparse::is_account_change(line) {
            let trimmed = bastionops_core::text::truncate_utf16(line, 300);
            logger::warning(&format!("Account or group change: {trimmed} (persistence / privilege escalation)"), "AuthMonitor");
        }
    }

    fn read_new_lines(&mut self) -> Vec<String> {
        if self.file.is_some() {
            self.read_file_lines()
        } else {
            self.read_journal_lines()
        }
    }

    fn read_file_lines(&mut self) -> Vec<String> {
        let Some(path) = self.file.clone() else { return Vec::new() };
        let result = (|| -> std::io::Result<Vec<String>> {
            let mut file = fs::File::open(&path)?;
            let length = file.metadata()?.len();
            let offset = match self.offset {
                None => length,                     // first run: start at the end
                Some(o) if length < o => 0,         // rotated: start over
                Some(o) => o,
            };
            file.seek(SeekFrom::Start(offset))?;
            let mut buffer = Vec::new();
            file.take(16 * 1024 * 1024).read_to_end(&mut buffer)?;
            // Keep a partial last line for the next pass.
            let complete = buffer.iter().rposition(|b| *b == b'\n').map_or(0, |p| p + 1);
            self.offset = Some(offset + complete as u64);
            Ok(String::from_utf8_lossy(&buffer[..complete]).lines().take(20_000).map(String::from).collect())
        })();
        match result {
            Ok(lines) => lines,
            Err(e) => {
                logger::warning(&format!("Cannot read {}: {e}", path.display()), "AuthMonitor");
                self.file = None;
                Vec::new()
            }
        }
    }

    fn read_journal_lines(&mut self) -> Vec<String> {
        let Some(journalctl) = ["/usr/bin/journalctl", "/bin/journalctl"].into_iter().find(|p| Path::new(p).exists()) else { return Vec::new() };
        let now = Timestamp::now().unix_seconds();
        let since = format!("@{}", self.journal_since);
        let until = format!("@{now}");
        let result = process::run(
            journalctl,
            &["-q", "--no-pager", "-o", "cat", "--since", &since, "--until", &until,
              "SYSLOG_IDENTIFIER=sshd", "+", "SYSLOG_IDENTIFIER=sudo", "+", "SYSLOG_IDENTIFIER=useradd", "+", "SYSLOG_IDENTIFIER=usermod"],
            Duration::from_secs(20),
        );
        self.journal_since = now;
        match result {
            Ok(r) if !r.timed_out => r.stdout.lines().map(String::from).collect(),
            _ => Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Kernel: modules loaded after start and taint changes (rootkit indicators).
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct KernelModuleMonitor {
    modules: Option<HashSet<String>>,
    taint: Option<String>,
}

impl KernelModuleMonitor {
    pub fn scan(&mut self) {
        let modules: HashSet<String> = read_text("/proc/modules")
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.split(' ').next())
            .filter(|n| !n.is_empty())
            .map(String::from)
            .collect();
        let taint = read_text("/proc/sys/kernel/tainted").map(|t| t.trim().to_string());

        if let Some(previous) = &self.modules {
            let mut added: Vec<&String> = modules.difference(previous).collect();
            added.sort();
            for name in added {
                logger::warning(&format!("Kernel module loaded: {name} (verify it is expected; rootkits load as modules)"), "KernelMonitor");
            }
            let mut removed: Vec<&String> = previous.difference(&modules).collect();
            removed.sort();
            for name in removed {
                logger::info(&format!("Kernel module unloaded: {name}"), "KernelMonitor");
            }
            if let (Some(now), Some(before)) = (&taint, &self.taint) {
                if now != before {
                    logger::warning(&format!("Kernel taint changed {before} -> {now} (unsigned or out-of-tree module, defense evasion)"), "KernelMonitor");
                }
            }
        }
        self.modules = Some(modules);
        self.taint = taint;
    }
}
