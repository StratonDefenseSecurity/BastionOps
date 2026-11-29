using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;

namespace CapabilityDenialSystem
{
    public enum IsolationLeaseState
    {
        Missing,
        Active,
        Expired,
        Invalid
    }

    /// <summary>
    /// Time-limited host isolation, identical on Windows and Linux.
    /// Every isolation writes this lease BEFORE blocking traffic; the agent and
    /// the independent failsafe (Windows scheduled task / systemd timer) remove
    /// the block when the lease is missing, unreadable or expired. An
    /// isolation can therefore never outlive its lease by more than one
    /// failsafe interval (15 minutes).
    /// </summary>
    public static class IsolationLease
    {
        public static readonly TimeSpan DefaultDuration = TimeSpan.FromHours(2);
        public static readonly TimeSpan MaximumDuration = TimeSpan.FromHours(24);
        public static readonly TimeSpan MinimumDuration = TimeSpan.FromMinutes(5);

        private static readonly object Sync = new();

        public static string StateDirectory => Path.Combine(ConfigurationPaths.RootDirectory, "state");
        public static string LeasePath => Path.Combine(StateDirectory, "panic-lease.json");

        public static TimeSpan Clamp(TimeSpan requested)
        {
            if (requested < MinimumDuration)
                return MinimumDuration;
            if (requested > MaximumDuration)
                return MaximumDuration;
            return requested;
        }

        /// <summary>Pure evaluation (unit-tested).</summary>
        public static IsolationLeaseState Evaluate(string json, DateTime nowUtc, out DateTime expiresUtc)
        {
            expiresUtc = DateTime.MinValue;
            try
            {
                using JsonDocument document = JsonDocument.Parse(json);
                if (!document.RootElement.TryGetProperty("expires_utc", out JsonElement element) ||
                    !element.TryGetDateTime(out DateTime parsed))
                {
                    return IsolationLeaseState.Invalid;
                }

                expiresUtc = parsed.ToUniversalTime();
                // A lease further away than the maximum was not written by this
                // code (or the clock jumped); it is not honored.
                if (expiresUtc - nowUtc > MaximumDuration + TimeSpan.FromMinutes(5))
                    return IsolationLeaseState.Invalid;
                return expiresUtc > nowUtc ? IsolationLeaseState.Active : IsolationLeaseState.Expired;
            }
            catch (JsonException)
            {
                return IsolationLeaseState.Invalid;
            }
        }

        public static IsolationLeaseState Read(out DateTime expiresUtc)
        {
            expiresUtc = DateTime.MinValue;
            lock (Sync)
            {
                if (!File.Exists(LeasePath))
                    return IsolationLeaseState.Missing;
                try
                {
                    return Evaluate(File.ReadAllText(LeasePath), DateTime.UtcNow, out expiresUtc);
                }
                catch
                {
                    return IsolationLeaseState.Invalid;
                }
            }
        }

        public static bool TryWrite(DateTime expiresUtc, out string error)
        {
            error = null;
            lock (Sync)
            {
                try
                {
                    Directory.CreateDirectory(StateDirectory);
                    string temporary = LeasePath + ".tmp";
                    string json = JsonSerializer.Serialize(new Dictionary<string, string>
                    {
                        ["activated_utc"] = DateTime.UtcNow.ToString("O"),
                        ["expires_utc"] = expiresUtc.ToString("O"),
                        ["activated_by"] = Environment.UserName ?? "unknown"
                    });
                    File.WriteAllText(temporary, json);
                    if (!OperatingSystem.IsWindows())
                        File.SetUnixFileMode(temporary, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                    File.Move(temporary, LeasePath, overwrite: true);
                    return true;
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                    return false;
                }
            }
        }

        public static void Delete()
        {
            lock (Sync)
            {
                try
                {
                    if (File.Exists(LeasePath))
                        File.Delete(LeasePath);
                }
                catch
                {
                    // An unreadable or stale lease is treated as invalid anyway.
                }
            }
        }
    }
}
