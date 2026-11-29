using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Management;
using System.Threading;

namespace CapabilityDenialSystem
{
    public sealed class ProcessTelemetryConfig
    {
        public bool enabled { get; set; } = true;
        public bool capture_all_process_events { get; set; } = false;
        public int max_command_line_length { get; set; } = 512;
    }

    public static class ProcessBehaviorClassifier
    {
        private static readonly (string Tag, string[] Tokens)[] Rules =
        {
            ("SCRIPT_INTERPRETER", new[] { "powershell", "pwsh", "wscript", "cscript", "mshta", "cmd.exe" }),
            ("LOLBIN", new[] { "rundll32", "regsvr32", "certutil", "bitsadmin", "msiexec", "wmic" }),
            ("ENCODED_OR_HIDDEN", new[] { "-enc", "encodedcommand", "frombase64string", "-w hidden", "-windowstyle hidden", "-nop" }),
            ("USER_WRITABLE_PATH", new[] { "\\appdata\\", "\\temp\\", "\\downloads\\", "\\users\\public\\" }),
            ("REMOTE_SCRIPT_OR_DOWNLOAD", new[] { "downloadstring", "downloadfile", "invoke-webrequest", "iwr ", "curl ", "bitsadmin" })
        };

        public static IReadOnlyList<string> Classify(string processName, string parentProcessName, string imagePath, string commandLine)
        {
            string haystack = $"{processName} {parentProcessName} {imagePath} {commandLine}".ToLowerInvariant();
            var tags = new List<string>();

            foreach ((string tag, string[] tokens) in Rules)
            {
                if (tokens.Any(haystack.Contains))
                    tags.Add(tag);
            }

            if (IsSuspiciousParent(parentProcessName) && IsScriptOrLivingOffTheLandBinary(processName))
                tags.Add("SCRIPTED_CHILD_PROCESS");

            if (IsOfficeProcess(parentProcessName) && IsScriptOrLivingOffTheLandBinary(processName))
                tags.Add("OFFICE_CHILD");

            return tags.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        }

        private static bool IsSuspiciousParent(string value) =>
            value.Contains("powershell", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("wscript", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("mshta", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("rundll32", StringComparison.OrdinalIgnoreCase);

        private static bool IsScriptInterpreter(string value) =>
            value.Contains("powershell", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("pwsh", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("wscript", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("cscript", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("mshta", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("cmd", StringComparison.OrdinalIgnoreCase);

        private static bool IsScriptOrLivingOffTheLandBinary(string value) =>
            IsScriptInterpreter(value) ||
            value.Contains("rundll32", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("regsvr32", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("mshta", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("certutil", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("bitsadmin", StringComparison.OrdinalIgnoreCase);

        private static bool IsOfficeProcess(string value) =>
            value.Contains("winword", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("excel", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("powerpnt", StringComparison.OrdinalIgnoreCase) ||
            value.Contains("outlook", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Windows process-start telemetry based on the native WMI process trace.
    /// Process lineage and command behavior are the primary context; hashes and
    /// signatures are intentionally not used as trust decisions.
    /// </summary>
    public sealed class WindowsProcessTelemetryCollector : IDisposable
    {
        private readonly ProcessTelemetryConfig _config;
        private ManagementEventWatcher _processStartWatcher;
        private SensorHealthHeartbeat _healthHeartbeat;
        private int _started;

        public WindowsProcessTelemetryCollector(ProcessTelemetryConfig config)
        {
            _config = config ?? new ProcessTelemetryConfig();
        }

        public void Start()
        {
            if (!_config.enabled || Interlocked.Exchange(ref _started, 1) == 1)
                return;

            if (!OperatingSystem.IsWindows())
            {
                SensorHealthRegistry.Register("process-start-telemetry");
                SensorHealthRegistry.MarkFailure("process-start-telemetry", new PlatformNotSupportedException("Windows process telemetry requires Windows"));
                CdsLogger.Warning("Windows process telemetry is unavailable on this operating system", "ProcessTelemetry");
                return;
            }

            try
            {
                _processStartWatcher = new ManagementEventWatcher(new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace"));
                _processStartWatcher.EventArrived += ProcessStartWatcher_EventArrived;
                _processStartWatcher.Start();
                  _healthHeartbeat = new SensorHealthHeartbeat("process-start-telemetry");
                CdsLogger.Info("Windows process-start telemetry started", "ProcessTelemetry");
            }
            catch (Exception ex)
            {
                Interlocked.Exchange(ref _started, 0);
                  SensorHealthRegistry.MarkFailure("process-start-telemetry", ex);
                CdsLogger.Warning($"Windows process telemetry unavailable: {ex.Message}", "ProcessTelemetry");
            }
        }

        public void Stop()
        {
            if (Interlocked.Exchange(ref _started, 0) == 0)
                return;

            try
            {
                  _healthHeartbeat?.Dispose();
                  _healthHeartbeat = null;
                if (_processStartWatcher != null)
                {
                    _processStartWatcher.EventArrived -= ProcessStartWatcher_EventArrived;
                    _processStartWatcher.Stop();
                    _processStartWatcher.Dispose();
                    _processStartWatcher = null;
                }
            }
            catch (Exception ex)
            {
                  SensorHealthRegistry.MarkFailure("process-start-telemetry", ex);
                CdsLogger.Warning($"Failed to stop Windows process telemetry: {ex.Message}", "ProcessTelemetry");
            }
        }

        public void Dispose() => Stop();

        private void ProcessStartWatcher_EventArrived(object sender, EventArrivedEventArgs e)
        {
            try
            {
                ProcessObservation observation = BuildObservation(e.NewEvent);
                bool suspicious = observation.behavior_tags.Length > 0;

                if (_config.capture_all_process_events || suspicious)
                    TelemetryStore.PublishProcessObservation(observation);

                if (suspicious)
                {
                    string tags = string.Join(",", observation.behavior_tags);
                    CdsLogger.Warning(
                        $"Process start behavior={tags}; pid={observation.process_id}; parent_pid={observation.parent_process_id}; parent={observation.parent_process_name}; image={observation.image_path}; command={observation.command_line}",
                        "ProcessTelemetry");
                }
            }
            catch (Exception ex)
            {
                  SensorHealthRegistry.MarkFailure("process-start-telemetry", ex);
                CdsLogger.Warning($"Process telemetry event processing failed: {ex.Message}", "ProcessTelemetry");
            }
        }

        private ProcessObservation BuildObservation(ManagementBaseObject processEvent)
        {
            int processId = ReadInt(processEvent, "ProcessID");
            int parentProcessId = ReadInt(processEvent, "ParentProcessID");
            int sessionId = ReadInt(processEvent, "SessionID");
            string processName = ReadString(processEvent, "ProcessName");
            string parentName = ResolveProcessName(parentProcessId);
            string imagePath = string.Empty;
            string commandLine = string.Empty;

            try
            {
                using var searcher = new ManagementObjectSearcher(
                    $"SELECT ExecutablePath, CommandLine FROM Win32_Process WHERE ProcessId = {processId}");
                using ManagementObjectCollection results = searcher.Get();
                foreach (ManagementObject item in results)
                {
                    imagePath = ReadString(item, "ExecutablePath");
                    commandLine = ProcessCommandLineRedactor.Redact(ReadString(item, "CommandLine"));
                    break;
                }
            }
            catch
            {
                // Access to another process can legitimately be denied.
            }

            string[] tags = ProcessBehaviorClassifier
                .Classify(processName, parentName, imagePath, commandLine)
                .ToArray();

            return new ProcessObservation
            {
                timestamp_utc = DateTime.UtcNow,
                process_id = processId,
                parent_process_id = parentProcessId,
                session_id = sessionId,
                process_name = Clean(processName, 160),
                parent_process_name = Clean(parentName, 160),
                image_path = Clean(imagePath, 512),
                command_line = Clean(commandLine, Math.Clamp(_config.max_command_line_length, 64, 2048)),
                behavior_tags = tags
            };
        }

        private static string ResolveProcessName(int processId)
        {
            if (processId <= 0)
                return string.Empty;

            try
            {
                using Process process = Process.GetProcessById(processId);
                return process.ProcessName;
            }
            catch
            {
                return string.Empty;
            }
        }

        private static int ReadInt(ManagementBaseObject item, string property)
        {
            try { return Convert.ToInt32(item[property] ?? 0); }
            catch { return 0; }
        }

        private static string ReadString(ManagementBaseObject item, string property)
        {
            try { return item[property]?.ToString() ?? string.Empty; }
            catch { return string.Empty; }
        }

        private static string Clean(string value, int maxLength)
        {
            if (string.IsNullOrWhiteSpace(value))
                return string.Empty;

            string clean = new string(value.Where(c => !char.IsControl(c) || c is '\t').ToArray());
            return clean.Length <= maxLength ? clean : clean[..maxLength];
        }
    }
}
