using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Threading;
using ThreadingTimer = System.Threading.Timer;

namespace CapabilityDenialSystem
{
    public sealed class EnterpriseSecurityConfig
    {
        public bool enabled { get; set; } = true;
        public bool tamper_resistance { get; set; } = true;
        public bool verify_telemetry_integrity { get; set; } = true;
        public bool verify_service_health { get; set; } = true;
        public bool alert_on_sensor_degradation { get; set; } = true;
        public int health_interval_seconds { get; set; } = 30;
        public int integrity_window_minutes { get; set; } = 15;
        public int alert_cooldown_seconds { get; set; } = 300;
        public string service_name { get; set; } = "CDSDaemon";
        public string event_log_service_name { get; set; } = "EventLog";
    }

    public sealed class DefenseImpairmentInput
    {
        public bool binary_hash_mismatch { get; init; }
        public bool protected_policy_missing { get; init; }
        public bool protected_policy_changed { get; init; }
        public bool telemetry_integrity_failed { get; init; }
        public bool sensor_health_degraded { get; init; }
        public bool service_not_running { get; init; }
        public bool event_log_not_running { get; init; }
    }

    public sealed class DefenseImpairmentAssessment
    {
        public bool IsImpaired { get; init; }
        public string Severity { get; init; } = "INFO";
        public IReadOnlyList<string> Signals { get; init; } = Array.Empty<string>();

        public string ToDisplayString()
        {
            string signals = Signals.Count == 0 ? "none" : string.Join(", ", Signals);
            return $"Defense posture: {Severity}; impaired={IsImpaired}; signals={signals}";
        }
    }

    public static class DefenseImpairmentEvaluator
    {
        public static DefenseImpairmentAssessment Evaluate(DefenseImpairmentInput input)
        {
            if (input == null)
                throw new ArgumentNullException(nameof(input));

            var signals = new List<string>();
            if (input.binary_hash_mismatch)
                signals.Add("agent-binary-hash-mismatch");
            if (input.protected_policy_missing)
                signals.Add("protected-policy-missing");
            if (input.protected_policy_changed)
                signals.Add("protected-policy-changed");
            if (input.telemetry_integrity_failed)
                signals.Add("telemetry-integrity-failed");
            if (input.sensor_health_degraded)
                signals.Add("sensor-health-degraded");
            if (input.service_not_running)
                signals.Add("agent-service-not-running");
            if (input.event_log_not_running)
                signals.Add("windows-event-log-not-running");

            bool critical = input.binary_hash_mismatch ||
                input.protected_policy_missing ||
                input.protected_policy_changed ||
                input.telemetry_integrity_failed;
            bool high = critical || input.service_not_running || input.sensor_health_degraded || input.event_log_not_running;
            return new DefenseImpairmentAssessment
            {
                IsImpaired = signals.Count > 0,
                Severity = critical ? "CRITICAL" : high ? "HIGH" : "INFO",
                Signals = signals.ToArray()
            };
        }
    }

    public sealed class EnterpriseAgentBaseline
    {
        public int version { get; init; } = 1;
        public DateTime created_utc { get; init; }
        public string executable_path { get; init; } = string.Empty;
        public string executable_sha256 { get; init; } = string.Empty;
        public string protected_policy_path { get; init; } = string.Empty;
        public string protected_policy_sha256 { get; init; } = string.Empty;
    }

    public sealed class EnterpriseSecurityMonitor : IDisposable
    {
        private const int MaxBaselineBytes = 256 * 1024;
        private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = false };
        private readonly EnterpriseSecurityConfig _config;
        private readonly object _sync = new();
        private ThreadingTimer _timer;
        private SensorHealthHeartbeat _heartbeat;
        private int _started;
        private string _lastAlertFingerprint = string.Empty;
        private DateTime _lastAlertUtc;

        public EnterpriseSecurityMonitor(EnterpriseSecurityConfig config)
        {
            _config = config ?? new EnterpriseSecurityConfig();
        }

        public static string BaselinePath => Path.Combine(
            ConfigurationPaths.RootDirectory, "state", "enterprise-baseline.dpapi");

        public void Start()
        {
            if (!_config.enabled || Interlocked.Exchange(ref _started, 1) == 1)
                return;

            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(BaselinePath));
                SensorHealthRegistry.Register("enterprise-security-posture", TimeSpan.FromTicks(HealthInterval().Ticks * 3));
                _heartbeat = new SensorHealthHeartbeat("enterprise-security-posture", HealthInterval());
                _timer = new ThreadingTimer(_ => RunHealthCheck(), null, TimeSpan.FromSeconds(3), HealthInterval());
                CdsLogger.Info("Enterprise security posture monitor started", "EnterpriseSecurity");
            }
            catch (Exception ex)
            {
                Interlocked.Exchange(ref _started, 0);
                SensorHealthRegistry.MarkFailure("enterprise-security-posture", ex);
                CdsLogger.Error($"Enterprise posture monitor failed to start: {ex.Message}", "EnterpriseSecurity");
            }
        }

        public void Stop()
        {
            if (Interlocked.Exchange(ref _started, 0) == 0)
                return;
            lock (_sync)
            {
                _timer?.Dispose();
                _timer = null;
                _heartbeat?.Dispose();
                _heartbeat = null;
            }
            CdsLogger.Info("Enterprise security posture monitor stopped", "EnterpriseSecurity");
        }

        public void Dispose() => Stop();

        public static int RefreshBaseline()
        {
            try
            {
                string executablePath = Environment.ProcessPath;
                if (string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
                    throw new FileNotFoundException("No se encontró el ejecutable actual para crear el baseline.");

                string policyPath = ConfigurationPaths.ProtectedConfigPath + ".enc";
                if (!File.Exists(policyPath))
                    throw new FileNotFoundException("La política protegida aún no existe.", policyPath);

                EnterpriseAgentBaseline baseline = new()
                {
                    created_utc = DateTime.UtcNow,
                    executable_path = NormalizePath(executablePath),
                    executable_sha256 = ComputeSha256(executablePath),
                    protected_policy_path = NormalizePath(policyPath),
                    protected_policy_sha256 = ComputeSha256(policyPath)
                };
                WriteProtectedBaseline(baseline);
                Console.WriteLine("Enterprise baseline refreshed successfully.");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Enterprise baseline refresh failed: {ex.Message}");
                return 1;
            }
        }

        private void RunHealthCheck()
        {
            if (Volatile.Read(ref _started) == 0)
                return;

            try
            {
                EnterpriseAgentBaseline baseline = ReadProtectedBaseline();
                string executablePath = Environment.ProcessPath ?? string.Empty;
                string policyPath = ConfigurationPaths.ProtectedConfigPath + ".enc";
                bool binaryMismatch = baseline == null ||
                    !string.Equals(NormalizePath(executablePath), baseline.executable_path, StringComparison.OrdinalIgnoreCase) ||
                    !File.Exists(executablePath) ||
                    !FixedEquals(ComputeSha256(executablePath), baseline.executable_sha256);
                bool policyMissing = !File.Exists(policyPath);
                bool policyChanged = baseline != null && !policyMissing &&
                    !FixedEquals(ComputeSha256(policyPath), baseline.protected_policy_sha256);

                TelemetryIntegrityReport integrity = _config.verify_telemetry_integrity
                    ? TelemetryStore.VerifyIntegrity(TimeSpan.FromMinutes(Math.Clamp(_config.integrity_window_minutes, 5, 1440)))
                    : new TelemetryIntegrityReport { IsHealthy = true };
                SensorHealthReport sensors = SensorHealthRegistry.Snapshot();
                bool serviceNotRunning = _config.verify_service_health && !IsServiceRunning(_config.service_name);
                bool eventLogNotRunning = _config.verify_service_health && !IsServiceRunning(_config.event_log_service_name);

                DefenseImpairmentAssessment assessment = DefenseImpairmentEvaluator.Evaluate(new DefenseImpairmentInput
                {
                    binary_hash_mismatch = binaryMismatch,
                    protected_policy_missing = policyMissing,
                    protected_policy_changed = policyChanged,
                    telemetry_integrity_failed = !integrity.IsHealthy,
                    sensor_health_degraded = !sensors.IsHealthy,
                    service_not_running = serviceNotRunning,
                    event_log_not_running = eventLogNotRunning
                });

                if (assessment.IsImpaired && (_config.tamper_resistance || _config.alert_on_sensor_degradation))
                    PublishImpairmentAlert(assessment, integrity, sensors);
            }
            catch (Exception ex)
            {
                SensorHealthRegistry.MarkFailure("enterprise-security-posture", ex);
                CdsLogger.Error($"Enterprise posture health check failed: {ex.Message}", "EnterpriseSecurity");
            }
        }

        private void PublishImpairmentAlert(
            DefenseImpairmentAssessment assessment,
            TelemetryIntegrityReport integrity,
            SensorHealthReport sensors)
        {
            string fingerprint = string.Join("|", assessment.Signals.OrderBy(x => x, StringComparer.Ordinal));
            DateTime now = DateTime.UtcNow;
            lock (_sync)
            {
                if (string.Equals(fingerprint, _lastAlertFingerprint, StringComparison.Ordinal) &&
                    now - _lastAlertUtc < TimeSpan.FromSeconds(Math.Clamp(_config.alert_cooldown_seconds, 30, 86400)))
                    return;
                _lastAlertFingerprint = fingerprint;
                _lastAlertUtc = now;
            }

            CdsLogger.Threat(
                $"Enterprise defense impairment detected: {assessment.ToDisplayString()}; " +
                $"telemetry_healthy={integrity.IsHealthy}; sensors_healthy={sensors.IsHealthy}",
                "EnterpriseSecurity");
        }

        private TimeSpan HealthInterval() => TimeSpan.FromSeconds(Math.Clamp(_config.health_interval_seconds, 10, 3600));

        private static bool IsServiceRunning(string serviceName)
        {
            if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(serviceName))
                return true;
            try
            {
                using ServiceController service = new(serviceName);
                return service.Status == ServiceControllerStatus.Running;
            }
            catch (InvalidOperationException)
            {
                return false;
            }
            catch (System.ComponentModel.Win32Exception)
            {
                return false;
            }
        }

        private static EnterpriseAgentBaseline ReadProtectedBaseline()
        {
            try
            {
                if (!File.Exists(BaselinePath))
                    return null;
                byte[] protectedBytes = File.ReadAllBytes(BaselinePath);
                if (protectedBytes.Length == 0 || protectedBytes.Length > MaxBaselineBytes)
                    return null;
                byte[] clearBytes = ProtectedData.Unprotect(protectedBytes, null, DataProtectionScope.LocalMachine);
                if (clearBytes.Length == 0 || clearBytes.Length > MaxBaselineBytes)
                    return null;
                EnterpriseAgentBaseline baseline = JsonSerializer.Deserialize<EnterpriseAgentBaseline>(clearBytes, JsonOptions);
                if (baseline == null || baseline.version != 1 ||
                    string.IsNullOrWhiteSpace(baseline.executable_path) ||
                    !IsValidHash(baseline.executable_sha256) ||
                    string.IsNullOrWhiteSpace(baseline.protected_policy_path) ||
                    !IsValidHash(baseline.protected_policy_sha256))
                    return null;
                return baseline;
            }
            catch
            {
                return null;
            }
        }

        private static void WriteProtectedBaseline(EnterpriseAgentBaseline baseline)
        {
            byte[] clearBytes = JsonSerializer.SerializeToUtf8Bytes(baseline, JsonOptions);
            byte[] protectedBytes = ProtectedData.Protect(clearBytes, null, DataProtectionScope.LocalMachine);
            string directory = Path.GetDirectoryName(BaselinePath);
            Directory.CreateDirectory(directory);
            string temporaryPath = BaselinePath + ".tmp." + Guid.NewGuid().ToString("N");
            try
            {
                using (FileStream stream = new(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024, FileOptions.WriteThrough))
                {
                    stream.Write(protectedBytes, 0, protectedBytes.Length);
                    stream.Flush(true);
                }
                if (File.Exists(BaselinePath))
                    File.Replace(temporaryPath, BaselinePath, null, true);
                else
                    File.Move(temporaryPath, BaselinePath);
            }
            finally
            {
                if (File.Exists(temporaryPath))
                    File.Delete(temporaryPath);
            }
        }

        private static string ComputeSha256(string path)
        {
            using SHA256 sha256 = SHA256.Create();
            using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return Convert.ToHexString(sha256.ComputeHash(stream)).ToLowerInvariant();
        }

        private static bool IsValidHash(string value) =>
            value?.Length == 64 && value.All(Uri.IsHexDigit);

        private static bool FixedEquals(string left, string right) =>
            !string.IsNullOrWhiteSpace(left) && !string.IsNullOrWhiteSpace(right) &&
            CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(left), Encoding.UTF8.GetBytes(right));

        private static string NormalizePath(string path) =>
            Path.GetFullPath(path ?? string.Empty).TrimEnd(Path.DirectorySeparatorChar);
    }
}
