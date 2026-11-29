using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace CapabilityDenialSystem
{
    public sealed class TelemetryConfig
    {
        public bool enabled { get; set; } = true;
        public int max_file_size_mb { get; set; } = 25;
        public int retention_days { get; set; } = 14;
        public bool durable_critical_writes { get; set; } = true;
        public RemoteTelemetryConfig remote { get; set; } = new();
    }

    public sealed class RemoteTelemetryConfig
    {
        public bool enabled { get; set; } = false;
        public string endpoint { get; set; } = string.Empty;
        public string bearer_token { get; set; } = string.Empty;
        public string device_id { get; set; } = string.Empty;
        public int timeout_seconds { get; set; } = 5;
        public bool allow_loopback_http { get; set; } = false;
    }

    public sealed class TelemetryEvent
    {
        public long sequence { get; set; }
        public string chain_id { get; set; }
        public string previous_event_hash { get; set; }
        public string event_hash { get; set; }
        public DateTime timestamp_utc { get; set; }
        public string event_id { get; set; }
        public string event_type { get; set; } = "LOG";
        public string incident_id { get; set; }
        public string severity { get; set; }
        public string source { get; set; }
        public string message { get; set; }
        public double risk_score { get; set; }
        public double risk_confidence { get; set; }
        public string risk_verdict { get; set; }
        public string[] risk_tactics { get; set; } = Array.Empty<string>();
        public string[] risk_factors { get; set; } = Array.Empty<string>();
        public int process_id { get; set; }
        public int parent_process_id { get; set; }
        public int session_id { get; set; }
        public string process_name { get; set; }
        public string parent_process_name { get; set; }
        public string image_path { get; set; }
        public string command_line { get; set; }
        public string[] behavior_tags { get; set; } = Array.Empty<string>();
    }

    public sealed class TelemetryIntegrityReport
    {
        public bool IsHealthy { get; init; }
        public int FilesScanned { get; init; }
        public int EventsScanned { get; init; }
        public int InvalidRecords { get; init; }
        public int ChainBreaks { get; init; }
        public int LegacyRecords { get; init; }
        public IReadOnlyList<string> Issues { get; init; } = Array.Empty<string>();

        public string ToDisplayString()
        {
            string state = !IsHealthy ? "COMPROMISED_OR_INCOMPLETE" :
                LegacyRecords > 0 ? "HEALTHY_WITH_LEGACY_RECORDS" : "HEALTHY";
            var lines = new List<string>
            {
                $"Telemetry integrity: {state}",
                $"Files scanned: {FilesScanned}",
                $"Events scanned: {EventsScanned}",
                $"Invalid records: {InvalidRecords}",
                $"Chain breaks: {ChainBreaks}",
                $"Legacy records without integrity fields: {LegacyRecords}"
            };
            lines.AddRange(Issues.Take(10).Select(x => $"  - {x}"));
            return string.Join(Environment.NewLine, lines);
        }
    }

    public sealed class TelemetrySummary
    {
        public int total_events { get; init; }
        public DateTime since_utc { get; init; }
        public Dictionary<string, int> by_severity { get; init; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, int> by_source { get; init; } = new(StringComparer.OrdinalIgnoreCase);

        public string ToDisplayString()
        {
            var lines = new List<string>
            {
                $"Telemetry window (UTC): {since_utc:O}",
                $"Total events: {total_events}",
                "By severity:"
            };
            lines.AddRange(by_severity.OrderByDescending(x => x.Value)
                .Select(x => $"  {x.Key}: {x.Value}"));
            lines.Add("By source:");
            lines.AddRange(by_source.OrderByDescending(x => x.Value)
                .Select(x => $"  {x.Key}: {x.Value}"));
            return string.Join(Environment.NewLine, lines);
        }
    }

    public static class ConfigurationPaths
    {
        // Windows: C:\ProgramData\BastionOps (ACL: SYSTEM + Administrators).
        // Linux:   /var/lib/bastionops and /var/log/bastionops (root, 0700),
        //          created by the .deb / universal installer.
        public static string RootDirectory => OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BastionOps")
            : "/var/lib/bastionops";

        public static string LogDirectory => OperatingSystem.IsWindows()
            ? Path.Combine(RootDirectory, "logs")
            : "/var/log/bastionops";
        public static string TelemetryDirectory => Path.Combine(RootDirectory, "telemetry");
        public static string UserTelemetryDirectory => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "BastionOps", "telemetry");
        public static string AdaptiveMemoryPath => Path.Combine(RootDirectory, "state", "adaptive-memory.dpapi");
        public static string SensorHealthPath => Path.Combine(RootDirectory, "state", "sensor-health.json");
        public static string ProtectedConfigPath => Path.Combine(RootDirectory, "whitelist.json");

        public static string SafeLogPath(string ignoredConfiguredPath)
        {
            // Configuration may be edited by an administrator, but it must not
            // redirect audit output to an arbitrary or attacker-controlled path.
            if (!string.IsNullOrWhiteSpace(ignoredConfiguredPath))
            {
                try
                {
                    string requested = Path.GetFullPath(ignoredConfiguredPath);
                    string tempRoot = Path.GetFullPath(Path.GetTempPath());
                    if (requested.StartsWith(tempRoot, StringComparison.OrdinalIgnoreCase))
                        return requested;
                }
                catch
                {
                    // Fall through to the protected production path.
                }
            }

            return Path.Combine(LogDirectory, "audit.log");
        }
    }

    public static class TelemetryStore
    {
        private static readonly object Sync = new();
        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNamingPolicy = null,
            WriteIndented = false
        };
        private static string _directory = ConfigurationPaths.TelemetryDirectory;
        // Disabled until the daemon explicitly initializes telemetry. This
        // keeps library/unit-test use side-effect free and avoids writing to
        // machine-wide storage from a partially initialized process.
        private static bool _enabled = false;
        private static long _maxFileBytes = 25L * 1024L * 1024L;
        private static int _retentionDays = 14;
        private static bool _durableCriticalWrites = true;
        private static string _chainId = Guid.NewGuid().ToString("N");
        private static long _sequence;
        private static string _previousEventHash = string.Empty;

        public static void Initialize(
            string directory,
            bool enabled,
            int maxFileSizeMb,
            int retentionDays,
            bool durableCriticalWrites = true)
        {
            lock (Sync)
            {
                _directory = IsSafeTelemetryDirectory(directory) ? directory : ConfigurationPaths.TelemetryDirectory;
                _enabled = enabled;
                _maxFileBytes = Math.Clamp(maxFileSizeMb, 1, 250) * 1024L * 1024L;
                _retentionDays = Math.Clamp(retentionDays, 1, 365);
                  _durableCriticalWrites = durableCriticalWrites;
                  _chainId = Guid.NewGuid().ToString("N");
                  _sequence = 0;
                  _previousEventHash = string.Empty;

                if (_enabled)
                {
                    try
                    {
                        Directory.CreateDirectory(_directory);
                    }
                    catch (UnauthorizedAccessException)
                    {
                        // A non-elevated diagnostic run still gets telemetry,
                        // but it must fall back to the user's protected profile.
                        _directory = ConfigurationPaths.UserTelemetryDirectory;
                        Directory.CreateDirectory(_directory);
                    }
                    RemoveExpiredFiles(DateTime.UtcNow.AddDays(-_retentionDays));
                }
            }
        }

        public static void Publish(string severity, string source, string message, RiskAssessment assessment = null, string incidentId = null)
        {
            if (!_enabled)
                return;

            var item = new TelemetryEvent
            {
                timestamp_utc = DateTime.UtcNow,
                event_id = Guid.NewGuid().ToString("N"),
                event_type = "LOG",
                incident_id = Clean(incidentId, 64),
                severity = Clean(severity, 32),
                source = Clean(source, 96),
                message = Clean(message, 4096),
                risk_score = assessment?.Score ?? 0,
                risk_confidence = assessment?.Confidence ?? 0,
                risk_verdict = assessment?.Verdict ?? "NORMAL",
                risk_tactics = assessment?.Tactics?.Select(x => Clean(x, 64)).ToArray() ?? Array.Empty<string>(),
                risk_factors = assessment?.Factors?.Select(x => Clean(x, 160)).ToArray() ?? Array.Empty<string>()
            };

            Write(item);
        }

        public static void PublishProcessObservation(ProcessObservation observation)
        {
            if (!_enabled || observation == null)
                return;

            var item = new TelemetryEvent
            {
                timestamp_utc = observation.timestamp_utc == default ? DateTime.UtcNow : observation.timestamp_utc,
                event_id = Guid.NewGuid().ToString("N"),
                event_type = "PROCESS_START",
                severity = observation.behavior_tags.Length == 0 ? "AUDIT" : "WARNING",
                source = "ProcessTelemetry",
                message = Clean($"Process start pid={observation.process_id} parent_pid={observation.parent_process_id}", 4096),
                process_id = observation.process_id,
                parent_process_id = observation.parent_process_id,
                session_id = observation.session_id,
                process_name = Clean(observation.process_name, 160),
                parent_process_name = Clean(observation.parent_process_name, 160),
                image_path = Clean(observation.image_path, 512),
                command_line = Clean(observation.command_line, 2048),
                behavior_tags = observation.behavior_tags.Select(x => Clean(x, 64)).ToArray()
            };

            Write(item);
        }

        public static void PublishIncident(IncidentRecord incident)
        {
            if (!_enabled || incident == null)
                return;

            try
            {
                lock (Sync)
                {
                    Directory.CreateDirectory(_directory);
                    string path = Path.Combine(_directory, $"incidents-{DateTime.UtcNow:yyyyMMdd}.jsonl");
                      AppendLine(path, JsonSerializer.Serialize(incident, JsonOptions), durable: true);
                }
            }
            catch
            {
                // Incident persistence is best effort and must never stop protection.
            }
        }

        public static IReadOnlyList<IncidentRecord> ReadRecentIncidents(TimeSpan window)
        {
            DateTime since = DateTime.UtcNow.Subtract(window);
            var incidents = new List<IncidentRecord>();

            lock (Sync)
            {
                if (!Directory.Exists(_directory))
                    return incidents;

                foreach (string file in Directory.EnumerateFiles(_directory, "incidents-*.jsonl"))
                {
                    foreach (string line in File.ReadLines(file))
                    {
                        try
                        {
                            IncidentRecord item = JsonSerializer.Deserialize<IncidentRecord>(line, JsonOptions);
                            if (item != null && item.last_seen_utc >= since && item.tactics?.Length > 0)
                                incidents.Add(item);
                        }
                        catch (JsonException)
                        {
                            // Ignore partial or invalid lines.
                        }
                    }
                }
            }

            return incidents
                .GroupBy(x => x.incident_id, StringComparer.OrdinalIgnoreCase)
                .Select(x => x.OrderByDescending(item => item.last_seen_utc).First())
                .OrderByDescending(x => x.last_seen_utc)
                .ToArray();
        }

        private static void Write(TelemetryEvent item)
        {
            if (!_enabled)
                return;

            try
            {
                lock (Sync)
                {
                    Directory.CreateDirectory(_directory);
                    string path = Path.Combine(_directory, $"events-{DateTime.UtcNow:yyyyMMdd}.jsonl");
                    RotateIfNeeded(path);
                      item.sequence = ++_sequence;
                      item.chain_id = _chainId;
                      item.previous_event_hash = _previousEventHash;
                      item.event_hash = ComputeEventHash(item);
                      _previousEventHash = item.event_hash;
                      AppendLine(path, JsonSerializer.Serialize(item, JsonOptions), ShouldDurablyPersist(item));
                      RemoteTelemetryForwarder.Publish(item);
                }
            }
            catch
            {
                // Telemetry must never take down protection engines or become a
                // recursive logging failure. The audit logger remains the source
                // of operator-visible write errors.
            }
        }

        public static TelemetryIntegrityReport VerifyIntegrity(TimeSpan window)
          {
              DateTime since = DateTime.UtcNow.Subtract(window);
              var issues = new List<string>();
              int files = 0;
              int events = 0;
              int invalid = 0;
              int breaks = 0;
              int legacy = 0;
              string activeChain = null;
              long expectedSequence = 0;
              string expectedPreviousHash = string.Empty;

              lock (Sync)
              {
                  if (!Directory.Exists(_directory))
                  {
                      return new TelemetryIntegrityReport
                      {
                          IsHealthy = true,
                          Issues = new[] { "Telemetry directory does not exist; no records to verify." }
                      };
                  }

                  string[] paths = Directory.EnumerateFiles(_directory, "events-*.jsonl*")
                      .OrderBy(File.GetLastWriteTimeUtc)
                      .ThenBy(x => x, StringComparer.OrdinalIgnoreCase)
                      .ToArray();

                  foreach (string path in paths)
                  {
                      files++;
                      int lineNumber = 0;
                      foreach (string line in File.ReadLines(path))
                      {
                          lineNumber++;
                          TelemetryEvent item;
                          try
                          {
                              item = JsonSerializer.Deserialize<TelemetryEvent>(line, JsonOptions);
                          }
                          catch (JsonException)
                          {
                              invalid++;
                              if (issues.Count < 10)
                                  issues.Add($"{Path.GetFileName(path)}:{lineNumber}: invalid JSON");
                              continue;
                          }

                          if (item == null)
                          {
                              invalid++;
                              continue;
                          }

                          events++;
                          if (item.timestamp_utc < since)
                          {
                              // Old records are still verified so a deletion in the
                              // chain cannot be hidden by the analysis window.
                          }

                          if (string.IsNullOrWhiteSpace(item.event_hash) ||
                              string.IsNullOrWhiteSpace(item.chain_id) || item.sequence <= 0)
                          {
                              legacy++;
                              activeChain = null;
                              expectedSequence = 0;
                              expectedPreviousHash = string.Empty;
                              continue;
                          }

                          if (!string.Equals(activeChain, item.chain_id, StringComparison.Ordinal))
                          {
                              if (item.sequence != 1 || !string.IsNullOrEmpty(item.previous_event_hash))
                              {
                                  breaks++;
                                  if (issues.Count < 10)
                                      issues.Add($"{Path.GetFileName(path)}:{lineNumber}: invalid chain start");
                              }
                              activeChain = item.chain_id;
                              expectedSequence = item.sequence;
                              expectedPreviousHash = item.event_hash;
                              if (!string.Equals(ComputeEventHash(item), item.event_hash, StringComparison.OrdinalIgnoreCase))
                              {
                                  breaks++;
                                  if (issues.Count < 10)
                                      issues.Add($"{Path.GetFileName(path)}:{lineNumber}: event hash mismatch");
                              }
                              continue;
                          }

                          if (item.sequence != expectedSequence + 1 ||
                              !string.Equals(item.previous_event_hash, expectedPreviousHash, StringComparison.OrdinalIgnoreCase) ||
                              !string.Equals(ComputeEventHash(item), item.event_hash, StringComparison.OrdinalIgnoreCase))
                          {
                              breaks++;
                              if (issues.Count < 10)
                                  issues.Add($"{Path.GetFileName(path)}:{lineNumber}: sequence, predecessor, or hash mismatch");
                          }

                          expectedSequence = item.sequence;
                          expectedPreviousHash = item.event_hash;
                      }
                  }
              }

              return new TelemetryIntegrityReport
              {
                  IsHealthy = invalid == 0 && breaks == 0,
                  FilesScanned = files,
                  EventsScanned = events,
                  InvalidRecords = invalid,
                  ChainBreaks = breaks,
                  LegacyRecords = legacy,
                  Issues = issues
              };
        }

        public static TelemetrySummary Summarize(TimeSpan window)
        {
            DateTime since = DateTime.UtcNow.Subtract(window);
            var bySeverity = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            var bySource = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            int total = 0;

            lock (Sync)
            {
                if (!Directory.Exists(_directory))
                    return new TelemetrySummary { total_events = 0, since_utc = since };

                foreach (string file in Directory.EnumerateFiles(_directory, "events-*.jsonl"))
                {
                    foreach (string line in File.ReadLines(file))
                    {
                        try
                        {
                            TelemetryEvent item = JsonSerializer.Deserialize<TelemetryEvent>(line, JsonOptions);
                            if (item == null || item.timestamp_utc < since)
                                continue;

                            total++;
                            Increment(bySeverity, item.severity);
                            Increment(bySource, item.source);
                        }
                        catch (JsonException)
                        {
                            // A partially written line is ignored; later events
                            // remain analyzable.
                        }
                    }
                }
            }

            return new TelemetrySummary
            {
                total_events = total,
                since_utc = since,
                by_severity = bySeverity,
                by_source = bySource
            };
        }

        private static void Increment(Dictionary<string, int> values, string key)
        {
            key = string.IsNullOrWhiteSpace(key) ? "UNKNOWN" : key;
            values[key] = values.TryGetValue(key, out int count) ? count + 1 : 1;
        }

          private static string ComputeEventHash(TelemetryEvent item)
          {
              string payload = JsonSerializer.Serialize(new
              {
                  item.sequence,
                  item.chain_id,
                  item.previous_event_hash,
                  item.timestamp_utc,
                  item.event_id,
                  item.event_type,
                  item.incident_id,
                  item.severity,
                  item.source,
                  item.message,
                  item.risk_score,
                  item.risk_confidence,
                  item.risk_verdict,
                  item.risk_tactics,
                  item.risk_factors,
                  item.process_id,
                  item.parent_process_id,
                  item.session_id,
                  item.process_name,
                  item.parent_process_name,
                  item.image_path,
                  item.command_line,
                  item.behavior_tags
              }, JsonOptions);
              return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(payload)));
          }

          private static bool ShouldDurablyPersist(TelemetryEvent item)
          {
              if (!_durableCriticalWrites || item == null)
                  return false;
              return string.Equals(item.severity, "WARNING", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(item.severity, "THREAT", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(item.severity, "ERROR", StringComparison.OrdinalIgnoreCase);
          }

          private static void AppendLine(string path, string line, bool durable)
          {
              if (!durable)
              {
                  File.AppendAllText(path, line + Environment.NewLine);
                  return;
              }

              using var stream = new FileStream(
                  path,
                  FileMode.Append,
                  FileAccess.Write,
                  FileShare.ReadWrite,
                  64 * 1024,
                  FileOptions.WriteThrough);
              using var writer = new StreamWriter(stream, new UTF8Encoding(false), 64 * 1024, leaveOpen: true)
              {
                  AutoFlush = true
              };
              writer.WriteLine(line);
              writer.Flush();
              stream.Flush(true);
          }

        private static void RotateIfNeeded(string path)
        {
            if (!File.Exists(path) || new FileInfo(path).Length < _maxFileBytes)
                return;

            string rotated = $"{path}.{DateTime.UtcNow:HHmmssfff}.old";
            File.Move(path, rotated, overwrite: false);
        }

        private static void RemoveExpiredFiles(DateTime cutoff)
        {
            foreach (string file in Directory.EnumerateFiles(_directory, "events-*.jsonl*"))
            {
                try
                {
                    if (File.GetLastWriteTimeUtc(file) < cutoff)
                        File.Delete(file);
                }
                catch
                {
                    // Retention is best effort and must not block startup.
                }
            }
        }

        private static bool IsSafeTelemetryDirectory(string directory)
        {
            if (string.IsNullOrWhiteSpace(directory))
                return false;

            try
            {
                string requested = Path.GetFullPath(directory).TrimEnd(Path.DirectorySeparatorChar);
                string safeRoot = Path.GetFullPath(ConfigurationPaths.RootDirectory).TrimEnd(Path.DirectorySeparatorChar);
                string tempRoot = Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar);
                return requested.StartsWith(safeRoot, StringComparison.OrdinalIgnoreCase) ||
                       requested.StartsWith(tempRoot, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        private static string Clean(string value, int maxLength)
        {
            if (string.IsNullOrWhiteSpace(value))
                return string.Empty;

            string cleaned = new string(value.Where(c => !char.IsControl(c) || c is '\t').ToArray());
            return cleaned.Length <= maxLength ? cleaned : cleaned[..maxLength];
        }
    }
}
