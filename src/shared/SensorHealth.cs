using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;

namespace CapabilityDenialSystem
{
    public sealed class SensorHealthRecord
    {
        public string Name { get; init; } = string.Empty;
        public string State { get; init; } = "UNKNOWN";
        public DateTime RegisteredUtc { get; init; }
        public DateTime LastHeartbeatUtc { get; init; }
        public int ErrorCount { get; init; }
        public string LastError { get; init; } = string.Empty;
    }

    public sealed class SensorHealthReport
    {
        public bool IsHealthy { get; init; }
        public IReadOnlyList<SensorHealthRecord> Sensors { get; init; } = Array.Empty<SensorHealthRecord>();

        public string ToDisplayString()
        {
            string state = Sensors.Count == 0 ? "NO_ACTIVE_SENSORS" : IsHealthy ? "HEALTHY" : "DEGRADED";
            var lines = new List<string> { $"Sensor health: {state}" };
            lines.AddRange(Sensors.OrderBy(x => x.Name)
                .Select(x => $"  {x.Name}: {x.State}; heartbeat={x.LastHeartbeatUtc:O}; errors={x.ErrorCount}; last_error={x.LastError}"));
            return string.Join(Environment.NewLine, lines);
        }
    }

    public static class SensorHealthRegistry
    {
        private sealed class MutableRecord
        {
            public string Name;
            public DateTime RegisteredUtc;
            public DateTime LastHeartbeatUtc;
            public TimeSpan StaleAfter;
            public int ErrorCount;
            public string LastError = string.Empty;
            public bool Stopped;
        }

        private static readonly object Sync = new();
        private static readonly Dictionary<string, MutableRecord> Records = new(StringComparer.OrdinalIgnoreCase);
        private static bool _loaded;
        private static bool _persistenceEnabled;

        public static void EnablePersistence()
        {
            lock (Sync)
            {
                _persistenceEnabled = true;
                if (Records.Count == 0)
                    _loaded = false;
            }
        }

        public static void DisablePersistence()
        {
            lock (Sync)
            {
                _persistenceEnabled = false;
                _loaded = true;
                Records.Clear();
            }
        }

        public static void Register(string name, TimeSpan? staleAfter = null)
        {
            if (string.IsNullOrWhiteSpace(name))
                return;
            lock (Sync)
            {
                EnsureLoadedUnsafe();
                DateTime now = DateTime.UtcNow;
                if (!Records.TryGetValue(name, out MutableRecord record))
                {
                    Records[name] = new MutableRecord
                    {
                        Name = name,
                        RegisteredUtc = now,
                        LastHeartbeatUtc = now,
                        StaleAfter = staleAfter ?? TimeSpan.FromSeconds(90)
                    };
                    PersistUnsafe();
                    return;
                }
                record.Stopped = false;
                record.LastHeartbeatUtc = now;
                record.StaleAfter = staleAfter ?? record.StaleAfter;
                record.ErrorCount = 0;
                record.LastError = string.Empty;
                PersistUnsafe();
            }
        }

        public static void Heartbeat(string name)
        {
            lock (Sync)
            {
                EnsureLoadedUnsafe();
                if (Records.TryGetValue(name ?? string.Empty, out MutableRecord record))
                {
                    record.LastHeartbeatUtc = DateTime.UtcNow;
                    record.Stopped = false;
                    PersistUnsafe();
                }
            }
        }

        public static void MarkFailure(string name, Exception exception)
        {
            if (string.IsNullOrWhiteSpace(name))
                return;
            lock (Sync)
            {
                EnsureLoadedUnsafe();
                RegisterUnsafe(name);
                MutableRecord record = Records[name];
                record.ErrorCount++;
                record.LastError = Clean(exception?.Message, 240);
                PersistUnsafe();
            }
        }

        public static void MarkStopped(string name)
        {
            lock (Sync)
            {
                EnsureLoadedUnsafe();
                if (Records.TryGetValue(name ?? string.Empty, out MutableRecord record))
                {
                    record.Stopped = true;
                    PersistUnsafe();
                }
            }
        }

        public static SensorHealthReport Snapshot()
        {
            lock (Sync)
            {
                EnsureLoadedUnsafe();
                DateTime now = DateTime.UtcNow;
                var sensors = Records.Values.Select(record => ToRecord(record, now)).ToArray();
                return new SensorHealthReport
                {
                    IsHealthy = sensors.Length > 0 && sensors.All(x => x.State == "RUNNING"),
                    Sensors = sensors
                };
            }
        }

        public static void Reset()
        {
            lock (Sync)
            {
                Records.Clear();
                _loaded = true;
                PersistUnsafe();
            }
        }

        private static void RegisterUnsafe(string name)
        {
            if (!Records.ContainsKey(name))
            {
                DateTime now = DateTime.UtcNow;
                Records[name] = new MutableRecord
                {
                    Name = name,
                    RegisteredUtc = now,
                    LastHeartbeatUtc = now,
                    StaleAfter = TimeSpan.FromSeconds(90)
                };
            }
        }

        private static void EnsureLoadedUnsafe()
        {
            if (_loaded)
                return;
            _loaded = true;
            if (!_persistenceEnabled)
                return;
            try
            {
                if (!File.Exists(ConfigurationPaths.SensorHealthPath))
                    return;
                SensorHealthRecord[] records = JsonSerializer.Deserialize<SensorHealthRecord[]>(
                    File.ReadAllText(ConfigurationPaths.SensorHealthPath)) ?? Array.Empty<SensorHealthRecord>();
                foreach (SensorHealthRecord record in records)
                {
                    if (string.IsNullOrWhiteSpace(record.Name))
                        continue;
                    Records[record.Name] = new MutableRecord
                    {
                        Name = record.Name,
                        RegisteredUtc = record.RegisteredUtc,
                        LastHeartbeatUtc = record.LastHeartbeatUtc,
                        StaleAfter = TimeSpan.FromSeconds(90),
                        ErrorCount = Math.Clamp(record.ErrorCount, 0, 100000),
                        LastError = Clean(record.LastError, 240),
                        Stopped = string.Equals(record.State, "STOPPED", StringComparison.OrdinalIgnoreCase)
                    };
                }
            }
            catch
            {
                Records.Clear();
            }
        }

        private static void PersistUnsafe()
        {
            if (!_persistenceEnabled)
                return;
            try
            {
                string directory = Path.GetDirectoryName(ConfigurationPaths.SensorHealthPath);
                if (!string.IsNullOrEmpty(directory))
                    Directory.CreateDirectory(directory);
                DateTime now = DateTime.UtcNow;
                var snapshot = Records.Values.Select(record => ToRecord(record, now)).ToArray();
                File.WriteAllText(ConfigurationPaths.SensorHealthPath, JsonSerializer.Serialize(snapshot));
            }
            catch
            {
                // Health persistence is advisory; protection must continue if it fails.
            }
        }

        private static SensorHealthRecord ToRecord(MutableRecord record, DateTime now)
        {
            string state = record.Stopped ? "STOPPED" :
                now - record.LastHeartbeatUtc > record.StaleAfter ? "STALE" :
                record.ErrorCount > 0 ? "DEGRADED" : "RUNNING";
            return new SensorHealthRecord
            {
                Name = record.Name,
                State = state,
                RegisteredUtc = record.RegisteredUtc,
                LastHeartbeatUtc = record.LastHeartbeatUtc,
                ErrorCount = record.ErrorCount,
                LastError = record.LastError
            };
        }

        private static string Clean(string value, int maxLength)
        {
            if (string.IsNullOrWhiteSpace(value))
                return string.Empty;
            string clean = new string(value.Where(c => !char.IsControl(c)).ToArray());
            return clean.Length <= maxLength ? clean : clean[..maxLength];
        }
    }

    public sealed class SensorHealthHeartbeat : IDisposable
    {
        private readonly string _name;
        private readonly Timer _timer;
        private int _disposed;

        public SensorHealthHeartbeat(string name, TimeSpan? interval = null)
        {
            _name = name ?? throw new ArgumentNullException(nameof(name));
            TimeSpan heartbeatInterval = interval ?? TimeSpan.FromSeconds(30);
            SensorHealthRegistry.Register(_name, TimeSpan.FromTicks(heartbeatInterval.Ticks * 3));
            _timer = new Timer(HeartbeatSafely, null, heartbeatInterval, heartbeatInterval);
        }

        private void HeartbeatSafely(object state)
        {
            try
            {
                SensorHealthRegistry.Heartbeat(_name);
            }
            catch (Exception ex)
            {
                StartupDiagnostics.Record($"Sensor heartbeat failed: {_name}", ex);
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 1)
                return;
            _timer.Dispose();
            SensorHealthRegistry.MarkStopped(_name);
        }
    }
}
