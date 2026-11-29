using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using CapabilityDenialSystem;

namespace BastionOps.Linux
{
    /// <summary>/etc/bastionops/config.json (root:root 0600). Missing keys keep safe defaults.</summary>
    public sealed class LinuxConfig
    {
        public const string DefaultPath = "/etc/bastionops/config.json";

        public int scan_interval_seconds { get; set; } = 5;
        public bool process_monitor { get; set; } = true;
        public bool persistence_monitor { get; set; } = true;
        public bool network_monitor { get; set; } = true;
        public bool auth_monitor { get; set; } = true;
        public bool kernel_module_monitor { get; set; } = true;

        /// <summary>Failed SSH logins from one address within 10 minutes that raise an alert.</summary>
        public int ssh_bruteforce_threshold { get; set; } = 10;

        /// <summary>Remote ports commonly used by reverse shells and C2 frameworks.</summary>
        public List<int> suspicious_remote_ports { get; set; } = new() { 4444, 4445, 1337, 31337, 6666, 6667, 9001, 5555 };

        /// <summary>
        /// Addresses that stay reachable while the host is isolated (e.g. the
        /// SOC jump host), so a remote server can still be administered.
        /// </summary>
        public List<string> isolation_allow_addresses { get; set; } = new();

        /// <summary>
        /// Never kill processes automatically. BastionOps observes and alerts;
        /// containment is an explicit, time-limited operator action.
        /// </summary>
        public bool auto_terminate_threats { get; set; } = false;

        public TelemetryConfig telemetry { get; set; } = new();
        public BehavioralDetectionConfig behavioral_detection { get; set; } = new();

        public static LinuxConfig Load(string path = DefaultPath)
        {
            try
            {
                if (File.Exists(path))
                {
                    LinuxConfig config = JsonSerializer.Deserialize<LinuxConfig>(
                        File.ReadAllText(path),
                        new JsonSerializerOptions { ReadCommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
                    if (config is not null)
                        return config.Normalize();
                }
            }
            catch (Exception ex)
            {
                CdsLogger.Warning($"Configuration {path} is invalid ({ex.Message}); safe defaults are used.", "Config");
            }
            return new LinuxConfig().Normalize();
        }

        private LinuxConfig Normalize()
        {
            scan_interval_seconds = Math.Clamp(scan_interval_seconds, 2, 300);
            ssh_bruteforce_threshold = Math.Clamp(ssh_bruteforce_threshold, 3, 1000);
            telemetry ??= new TelemetryConfig();
            behavioral_detection ??= new BehavioralDetectionConfig();
            suspicious_remote_ports ??= new List<int>();
            isolation_allow_addresses ??= new List<string>();
            return this;
        }
    }
}
