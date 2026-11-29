//! `/etc/bastionops/config.json` (root:root 0600). Missing keys keep the safe
//! defaults; comments and trailing commas are accepted like in C#.

use bastionops_core::risk::BehavioralDetectionConfig;
use serde::Deserialize;

pub const DEFAULT_PATH: &str = "/etc/bastionops/config.json";

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct TelemetryConfig {
    pub enabled: bool,
    pub max_file_size_mb: i32,
    pub retention_days: i32,
    pub durable_critical_writes: bool,
    pub remote: Option<RemoteTelemetryConfig>,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self { enabled: true, max_file_size_mb: 25, retention_days: 14, durable_critical_writes: true, remote: None }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct RemoteTelemetryConfig {
    pub enabled: bool,
    pub endpoint: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default)]
pub struct LinuxConfig {
    pub scan_interval_seconds: i32,
    pub process_monitor: bool,
    pub persistence_monitor: bool,
    pub network_monitor: bool,
    pub auth_monitor: bool,
    pub kernel_module_monitor: bool,
    /// Failed SSH logins from one address within 10 minutes that raise an alert.
    pub ssh_bruteforce_threshold: i32,
    /// Remote ports commonly used by reverse shells and C2 frameworks.
    pub suspicious_remote_ports: Option<Vec<i32>>,
    /// Addresses that stay reachable while the host is isolated (SOC jump host).
    pub isolation_allow_addresses: Option<Vec<String>>,
    /// Kept for compatibility: BastionOps never kills processes automatically.
    pub auto_terminate_threats: bool,
    pub telemetry: Option<TelemetryConfig>,
    pub behavioral_detection: Option<BehavioralDetectionConfig>,
}

impl Default for LinuxConfig {
    fn default() -> Self {
        Self {
            scan_interval_seconds: 5,
            process_monitor: true,
            persistence_monitor: true,
            network_monitor: true,
            auth_monitor: true,
            kernel_module_monitor: true,
            ssh_bruteforce_threshold: 10,
            suspicious_remote_ports: Some(vec![4444, 4445, 1337, 31337, 6666, 6667, 9001, 5555]),
            isolation_allow_addresses: Some(Vec::new()),
            auto_terminate_threats: false,
            telemetry: Some(TelemetryConfig::default()),
            behavioral_detection: Some(BehavioralDetectionConfig::default()),
        }
    }
}

impl LinuxConfig {
    /// Parses a configuration document (pure; used by `load` and the tests).
    pub fn parse(text: &str) -> Result<Self, String> {
        serde_json::from_str::<LinuxConfig>(&bastionops_core::jsonc::relax(text)).map(Self::normalized).map_err(|e| e.to_string())
    }

    #[cfg(target_os = "linux")]
    pub fn load(path: &str) -> Self {
        match std::fs::read_to_string(path) {
            Ok(text) => match Self::parse(&text) {
                Ok(config) => config,
                Err(e) => {
                    bastionops_core::logger::warning(&format!("Configuration {path} is invalid ({e}); safe defaults are used."), "Config");
                    Self::default().normalized()
                }
            },
            Err(_) => Self::default().normalized(),
        }
    }

    fn normalized(mut self) -> Self {
        self.scan_interval_seconds = self.scan_interval_seconds.clamp(2, 300);
        self.ssh_bruteforce_threshold = self.ssh_bruteforce_threshold.clamp(3, 1000);
        self.telemetry.get_or_insert_with(TelemetryConfig::default);
        self.behavioral_detection.get_or_insert_with(BehavioralDetectionConfig::default);
        self.suspicious_remote_ports.get_or_insert_with(Vec::new);
        self.isolation_allow_addresses.get_or_insert_with(Vec::new);
        self
    }

    pub fn telemetry(&self) -> TelemetryConfig {
        self.telemetry.clone().unwrap_or_default()
    }

    pub fn behavioral(&self) -> BehavioralDetectionConfig {
        self.behavioral_detection.clone().unwrap_or_default()
    }

    pub fn suspicious_ports(&self) -> Vec<i32> {
        self.suspicious_remote_ports.clone().unwrap_or_default()
    }

    pub fn allow_addresses(&self) -> Vec<String> {
        self.isolation_allow_addresses.clone().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_config_parses() {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/linux/config.json")).unwrap();
        let config = LinuxConfig::parse(&text).unwrap();
        assert_eq!(config.scan_interval_seconds, 5);
        assert_eq!(config.ssh_bruteforce_threshold, 10);
        assert!(!config.auto_terminate_threats);
        assert!(config.suspicious_ports().contains(&4444));
        assert_eq!(config.behavioral().window_seconds, 300);
    }

    #[test]
    fn clamps_and_nulls() {
        let config = LinuxConfig::parse("{ \"scan_interval_seconds\": 0, \"telemetry\": null, // comment\n \"ssh_bruteforce_threshold\": 99999, }").unwrap();
        assert_eq!(config.scan_interval_seconds, 2);
        assert_eq!(config.ssh_bruteforce_threshold, 1000);
        assert!(config.telemetry().enabled);
    }
}
