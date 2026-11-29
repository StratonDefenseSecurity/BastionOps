using System;
using System.Diagnostics.Eventing.Reader;
using System.Linq;
using System.Threading;
using System.Xml.Linq;

namespace CapabilityDenialSystem
{
    public sealed class WindowsEventTelemetryConfig
    {
        public bool enabled { get; set; } = true;
        public bool observe_powershell_operational { get; set; } = true;
        public bool observe_security_process_creation { get; set; } = true;
    }

    /// <summary>
    /// Observes native Windows Event Log channels without storing full script
    /// bodies. Event IDs are behavior context, not a signature or trust model.
    /// </summary>
    public sealed class WindowsEventTelemetryCollector : IDisposable
    {
        private readonly WindowsEventTelemetryConfig _config;
        private EventLogWatcher _powershellWatcher;
        private EventLogWatcher _securityWatcher;
        private SensorHealthHeartbeat _healthHeartbeat;
        private int _started;

        public WindowsEventTelemetryCollector(WindowsEventTelemetryConfig config)
        {
            _config = config ?? new WindowsEventTelemetryConfig();
        }

        public void Start()
        {
            if (!_config.enabled || Interlocked.Exchange(ref _started, 1) == 1)
                return;

            if (!OperatingSystem.IsWindows())
            {
                Interlocked.Exchange(ref _started, 0);
                SensorHealthRegistry.Register("windows-event-telemetry");
                SensorHealthRegistry.MarkFailure("windows-event-telemetry", new PlatformNotSupportedException("Windows event telemetry requires Windows"));
                return;
            }

            if (_config.observe_powershell_operational)
                StartPowerShellWatcher();
            if (_config.observe_security_process_creation)
                StartSecurityProcessWatcher();
            if (_powershellWatcher != null || _securityWatcher != null)
                _healthHeartbeat = new SensorHealthHeartbeat("windows-event-telemetry");
        }

        public void Stop()
        {
            if (Interlocked.Exchange(ref _started, 0) == 0)
                return;

            try
            {
                _healthHeartbeat?.Dispose();
                _healthHeartbeat = null;
                if (_powershellWatcher != null)
                {
                    _powershellWatcher.EventRecordWritten -= PowershellWatcher_EventRecordWritten;
                    _powershellWatcher.Enabled = false;
                    _powershellWatcher.Dispose();
                    _powershellWatcher = null;
                }

                if (_securityWatcher != null)
                {
                    _securityWatcher.EventRecordWritten -= SecurityWatcher_EventRecordWritten;
                    _securityWatcher.Enabled = false;
                    _securityWatcher.Dispose();
                    _securityWatcher = null;
                }
            }
            catch (Exception ex)
            {
                SensorHealthRegistry.MarkFailure("windows-event-telemetry", ex);
                CdsLogger.Warning($"Failed to stop Windows event telemetry: {ex.Message}", "WindowsEventTelemetry");
            }
        }

        public void Dispose() => Stop();

        private void StartPowerShellWatcher()
        {
            try
            {
                var query = new EventLogQuery(
                    "Microsoft-Windows-PowerShell/Operational",
                    PathType.LogName,
                    "*[System[(EventID=4103 or EventID=4104)]]");
                _powershellWatcher = new EventLogWatcher(query);
                _powershellWatcher.EventRecordWritten += PowershellWatcher_EventRecordWritten;
                _powershellWatcher.Enabled = true;
                CdsLogger.Info("Windows PowerShell event telemetry started", "WindowsEventTelemetry");
            }
            catch (Exception ex)
            {
                SensorHealthRegistry.MarkFailure("windows-event-telemetry", ex);
                CdsLogger.Warning($"PowerShell operational event telemetry unavailable: {ex.Message}", "WindowsEventTelemetry");
            }
        }

        private void StartSecurityProcessWatcher()
        {
            try
            {
                var query = new EventLogQuery(
                    "Security",
                    PathType.LogName,
                    "*[System[(EventID=4688)]]");
                _securityWatcher = new EventLogWatcher(query);
                _securityWatcher.EventRecordWritten += SecurityWatcher_EventRecordWritten;
                _securityWatcher.Enabled = true;
                CdsLogger.Info("Windows Security process-creation telemetry started", "WindowsEventTelemetry");
            }
            catch (Exception ex)
            {
                SensorHealthRegistry.MarkFailure("windows-event-telemetry", ex);
                CdsLogger.Warning($"Security process-creation telemetry unavailable: {ex.Message}", "WindowsEventTelemetry");
            }
        }

        private static void PowershellWatcher_EventRecordWritten(object sender, EventRecordWrittenEventArgs e)
        {
            try
            {
                if (e.EventRecord == null)
                    return;

                int eventId = e.EventRecord.Id;
                string provider = Clean(e.EventRecord.ProviderName, 128);
                string level = Clean(e.EventRecord.LevelDisplayName, 32);
                string message = $"PowerShell operational event id={eventId}; provider={provider}; level={level}";

                // Event 4104 is script-block logging and 4103 is module logging.
                // Do not persist the script body or arbitrary event XML.
                CdsLogger.Warning(message, "WindowsEventTelemetry");
            }
            catch (Exception ex)
            {
                SensorHealthRegistry.MarkFailure("windows-event-telemetry", ex);
                CdsLogger.Warning($"Windows event processing failed: {ex.Message}", "WindowsEventTelemetry");
            }
        }

        private static void SecurityWatcher_EventRecordWritten(object sender, EventRecordWrittenEventArgs e)
        {
            try
            {
                if (e.EventRecord == null)
                    return;

                string processName = ReadEventData(e.EventRecord, "NewProcessName");
                string parentName = ReadEventData(e.EventRecord, "CreatorProcessName");
                string commandLine = ProcessCommandLineRedactor.Redact(ReadEventData(e.EventRecord, "ProcessCommandLine"));
                string imagePath = processName;
                string[] tags = ProcessBehaviorClassifier
                    .Classify(processName, parentName, imagePath, commandLine)
                    .ToArray();

                if (tags.Length == 0)
                    return;

                int processId = ParseProcessId(ReadEventData(e.EventRecord, "NewProcessId"));
                int parentProcessId = ParseProcessId(ReadEventData(e.EventRecord, "CreatorProcessId"));
                var observation = new ProcessObservation
                {
                    timestamp_utc = e.EventRecord.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow,
                    process_id = processId,
                    parent_process_id = parentProcessId,
                    process_name = Clean(processName, 160),
                    parent_process_name = Clean(parentName, 160),
                    image_path = Clean(imagePath, 512),
                    command_line = Clean(commandLine, 2048),
                    behavior_tags = tags
                };

                TelemetryStore.PublishProcessObservation(observation);
                CdsLogger.Warning(
                    $"Security 4688 process behavior={string.Join(",", tags)}; pid={processId}; parent_pid={parentProcessId}; parent={parentName}; image={processName}; command={commandLine}",
                    "WindowsEventTelemetry");
            }
            catch (Exception ex)
            {
                SensorHealthRegistry.MarkFailure("windows-event-telemetry", ex);
                CdsLogger.Warning($"Security process event processing failed: {ex.Message}", "WindowsEventTelemetry");
            }
        }

        private static string ReadEventData(EventRecord record, string name)
        {
            try
            {
                XDocument document = XDocument.Parse(record.ToXml(), LoadOptions.None);
                XElement item = document.Descendants()
                    .FirstOrDefault(x => x.Name.LocalName == "Data" &&
                                         string.Equals((string)x.Attribute("Name"), name, StringComparison.OrdinalIgnoreCase));
                return item?.Value ?? string.Empty;
            }
            catch
            {
                return string.Empty;
            }
        }

        private static int ParseProcessId(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
                return 0;

            string normalized = value.Trim();
            if (normalized.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                normalized = normalized[2..];

            return int.TryParse(normalized, System.Globalization.NumberStyles.HexNumber,
                System.Globalization.CultureInfo.InvariantCulture, out int result) ? result : 0;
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
