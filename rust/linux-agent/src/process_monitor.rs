//! New-process telemetry from /proc (no kernel module or eBPF required).
//! Detects execution from writable or deleted paths, memfd, reverse shells,
//! download-and-execute, miners, web-server shells and LD_PRELOAD injection.
//! It only observes: it never kills a process.

use bastionops_core::telemetry::{self, ProcessObservation};
use bastionops_core::time::Timestamp;
use bastionops_core::{logger, redact};
use std::collections::HashSet;
use std::fs;

const WRITABLE_PREFIXES: [&str; 5] = ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/run/shm/"];
const WEB_SERVERS: [&str; 10] = ["nginx", "apache2", "httpd", "php-fpm", "php-fpm8", "lighttpd", "tomcat", "java", "node", "caddy"];
const SHELLS: [&str; 7] = ["sh", "bash", "dash", "zsh", "ash", "ksh", "busybox"];

const COMMAND_RULES: [(&str, &str, &[&str]); 5] = [
    ("REVERSE_SHELL", "command and control", &["/dev/tcp/", "/dev/udp/", "bash -i", "sh -i", "nc -e", "ncat -e", "nc.traditional -e", "socat exec:", "socat tcp", "pty.spawn(", "import socket", "fsockopen(", "mkfifo /tmp"]),
    ("DOWNLOAD_EXECUTE", "execution", &["| sh", "|sh", "| bash", "|bash", "wget -o- ", "curl -s http", "base64 -d |", "base64 --decode |"]),
    ("CRYPTO_MINER", "impact", &["xmrig", "minerd", "cpuminer", "stratum+tcp", "stratum+ssl", "nicehash"]),
    ("CREDENTIAL_ACCESS", "credential access", &["/etc/shadow", "id_rsa", ".aws/credentials", "mimipenguin", "laZagne"]),
    ("DEFENSE_EVASION", "defense evasion", &["history -c", "unset histfile", "rm -rf /var/log", "shred ", "setenforce 0", "systemctl stop bastionops", "chattr -i", "iptables -f", "nft flush ruleset", "ufw disable"]),
];

const SEVERE: [&str; 6] = ["REVERSE_SHELL", "DELETED_EXECUTABLE", "MEMFD_EXECUTION", "WEB_SERVER_SHELL", "CRYPTO_MINER", "LD_PRELOAD"];

#[derive(Default)]
pub struct ProcessMonitor {
    seen: HashSet<String>,
    baselined: bool,
}

impl ProcessMonitor {
    pub fn scan(&mut self) {
        let mut current = HashSet::new();
        for pid in list_pids() {
            let Some(start) = read_start_time(pid) else { continue };
            let key = format!("{pid}:{start}"); // safe against pid reuse
            current.insert(key.clone());
            if !self.seen.contains(&key) {
                inspect(pid, self.baselined);
            }
        }
        self.seen = current;
        self.baselined = true;
    }
}

fn inspect(pid: i64, report_informational: bool) {
    let Some(exe) = read_link(&format!("/proc/{pid}/exe")) else { return }; // kernel thread or gone
    let cmdline = read_cmdline(pid);
    let comm = read_text(&format!("/proc/{pid}/comm")).map(|s| s.trim().to_string()).unwrap_or_default();
    let ppid = read_status_int(pid, "PPid:");
    let uid = read_status_int(pid, "Uid:");
    let parent_comm = if ppid > 0 { read_text(&format!("/proc/{ppid}/comm")).map(|s| s.trim().to_string()).unwrap_or_default() } else { String::new() };

    let mut tags: Vec<&str> = Vec::new();
    let mut reasons: Vec<String> = Vec::new();
    let haystack = format!("{exe} {cmdline}").to_lowercase();

    if exe.ends_with(" (deleted)") {
        tags.push("DELETED_EXECUTABLE");
        reasons.push("running from a deleted executable (fileless / defense evasion)".into());
    }
    if exe.starts_with("/memfd:") {
        tags.push("MEMFD_EXECUTION");
        reasons.push("running from an anonymous memfd (fileless execution, defense evasion)".into());
    }
    if WRITABLE_PREFIXES.iter().any(|p| exe.starts_with(p)) {
        tags.push("USER_WRITABLE_PATH");
        reasons.push("executed from a world-writable path (user_writable_path)".into());
    }
    for (tag, tactic, tokens) in COMMAND_RULES {
        if let Some(hit) = tokens.iter().find(|t| haystack.contains(&t.to_lowercase())) {
            tags.push(tag);
            reasons.push(format!("{tactic}: '{hit}'"));
        }
    }
    if WEB_SERVERS.contains(&parent_comm.as_str()) && SHELLS.contains(&comm.as_str()) {
        tags.push("WEB_SERVER_SHELL");
        reasons.push(format!("shell spawned by web server '{parent_comm}' (possible webshell, initial access)"));
    }
    if let Some(preload) = read_environment_value(pid, "LD_PRELOAD").filter(|v| !v.is_empty()) {
        tags.push("LD_PRELOAD");
        reasons.push(format!("LD_PRELOAD={preload} (library injection, defense evasion)"));
    }

    if tags.is_empty() {
        return;
    }

    let redacted = bastionops_core::text::truncate_utf16(&redact::redact(&cmdline), 512);
    telemetry::publish_process_observation(&ProcessObservation {
        timestamp_utc: Timestamp::now(),
        process_id: pid,
        parent_process_id: ppid,
        session_id: uid,
        process_name: comm.clone(),
        parent_process_name: parent_comm.clone(),
        image_path: exe.clone(),
        command_line: redacted.clone(),
        behavior_tags: tags.iter().map(|t| t.to_string()).collect(),
    });

    let message = format!(
        "Suspicious process pid={pid} uid={uid} exe={exe} parent={parent_comm}({ppid}) tags={} :: {} :: cmd={redacted}",
        tags.join(","),
        reasons.join("; ")
    );
    if tags.iter().any(|t| SEVERE.contains(t)) {
        logger::threat(&message, "ProcessMonitor");
    } else {
        let prefix = if report_informational { "" } else { "[already running at agent start] " };
        logger::warning(&format!("{prefix}{message}"), "ProcessMonitor");
    }
}

// ---------- /proc helpers (any failure means "process gone") ----------

fn list_pids() -> Vec<i64> {
    fs::read_dir("/proc")
        .map(|entries| entries.filter_map(|e| e.ok()).filter_map(|e| e.file_name().to_str().and_then(|n| n.parse().ok())).collect())
        .unwrap_or_default()
}

pub fn read_text(path: &str) -> Option<String> {
    fs::read(path).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn read_link(path: &str) -> Option<String> {
    fs::read_link(path).ok().map(|p| p.to_string_lossy().into_owned())
}

fn read_start_time(pid: i64) -> Option<String> {
    let stat = read_text(&format!("/proc/{pid}/stat"))?;
    let close = stat.rfind(')')?;
    let fields: Vec<&str> = stat.get(close + 2..)?.split(' ').collect();
    // fields[0] is field 3 (state); starttime is field 22 -> index 19
    fields.get(19).map(|s| s.to_string())
}

fn read_cmdline(pid: i64) -> String {
    fs::read(format!("/proc/{pid}/cmdline"))
        .map(|raw| String::from_utf8_lossy(&raw).replace('\0', " ").trim().to_string())
        .unwrap_or_default()
}

fn read_status_int(pid: i64, key: &str) -> i64 {
    let Some(status) = read_text(&format!("/proc/{pid}/status")) else { return -1 };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(-1);
        }
    }
    -1
}

fn read_environment_value(pid: i64, variable: &str) -> Option<String> {
    let raw = fs::read(format!("/proc/{pid}/environ")).ok()?;
    let prefix = format!("{variable}=");
    String::from_utf8_lossy(&raw).split('\0').find_map(|entry| entry.strip_prefix(&prefix).map(String::from))
}
