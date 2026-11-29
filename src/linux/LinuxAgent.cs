using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using CapabilityDenialSystem;

namespace BastionOps.Linux
{
    /// <summary>The systemd service (bastionops.service): runs every monitor on its own cadence.</summary>
    public sealed class LinuxAgent
    {
        public const string InstalledBinary = "/opt/bastionops/bastionops";
        public const string InstalledHashFile = "/opt/bastionops/bastionops.sha256";

        private readonly LinuxConfig _config;
        private readonly List<(string Name, TimeSpan Interval, Action Scan)> _sensors = new();

        public LinuxAgent(LinuxConfig config)
        {
            _config = config;
            TimeSpan fast = TimeSpan.FromSeconds(config.scan_interval_seconds);
            if (config.process_monitor)
                _sensors.Add(("linux-process", fast, new ProcessMonitor().Scan));
            if (config.network_monitor)
                _sensors.Add(("linux-network", fast * 2, new NetworkMonitor(config.suspicious_remote_ports).Scan));
            if (config.auth_monitor)
                _sensors.Add(("linux-auth", fast * 2, new AuthMonitor(config.ssh_bruteforce_threshold).Scan));
            if (config.persistence_monitor)
                _sensors.Add(("linux-persistence", TimeSpan.FromSeconds(60), new PersistenceMonitor().Scan));
            if (config.kernel_module_monitor)
                _sensors.Add(("linux-kernel", TimeSpan.FromSeconds(30), new KernelModuleMonitor().Scan));
            // The agent itself enforces the isolation lease every minute; the
            // systemd timer is the independent second line.
            _sensors.Add(("isolation-lease", TimeSpan.FromSeconds(60), () => LinuxIsolation.EnforceLease("agent")));
        }

        public int Run(CancellationToken stop)
        {
            CdsLogger.Audit($"BastionOps Linux agent {typeof(LinuxAgent).Assembly.GetName().Version} starting (pid {Environment.ProcessId}).", "Agent");
            VerifySelfIntegrity();
            LinuxIsolation.EnforceLease("agent-start");

            SensorHealthRegistry.EnablePersistence();
            var nextRun = new DateTime[_sensors.Count];
            foreach ((string name, TimeSpan interval, _) in _sensors)
                SensorHealthRegistry.Register(name, interval * 4 + TimeSpan.FromSeconds(30));

            while (!stop.IsCancellationRequested)
            {
                DateTime now = DateTime.UtcNow;
                for (int i = 0; i < _sensors.Count; i++)
                {
                    if (now < nextRun[i])
                        continue;
                    (string name, TimeSpan interval, Action scan) = _sensors[i];
                    nextRun[i] = now + interval;
                    try
                    {
                        scan();
                        SensorHealthRegistry.Heartbeat(name);
                    }
                    catch (Exception ex)
                    {
                        // One failing sensor never stops the others.
                        SensorHealthRegistry.MarkFailure(name, ex);
                        CdsLogger.Error($"Sensor {name} failed: {ex.Message} (sensor degradation)", "Agent");
                    }
                }
                stop.WaitHandle.WaitOne(TimeSpan.FromSeconds(1));
            }

            foreach ((string name, _, _) in _sensors)
                SensorHealthRegistry.MarkStopped(name);
            CdsLogger.Audit("BastionOps Linux agent stopped.", "Agent");
            return 0;
        }

        /// <summary>Compares the running binary with the SHA-256 recorded by the installer.</summary>
        private static void VerifySelfIntegrity()
        {
            try
            {
                string running = Environment.ProcessPath;
                if (running != InstalledBinary || !File.Exists(InstalledHashFile))
                    return;
                string expected = File.ReadAllText(InstalledHashFile).Split(' ', '\n')[0].Trim();
                using FileStream stream = File.OpenRead(running);
                string actual = Convert.ToHexString(SHA256.HashData(stream));
                if (!string.Equals(expected, actual, StringComparison.OrdinalIgnoreCase))
                    CdsLogger.Threat($"Agent binary does not match the installed SHA-256 (expected {expected}, actual {actual}) (tamper, defense evasion)", "Agent");
                else
                    CdsLogger.Audit($"Agent integrity verified sha256={actual}", "Agent");
            }
            catch (Exception ex)
            {
                CdsLogger.Warning($"Agent integrity check failed: {ex.Message}", "Agent");
            }
        }
    }
}
