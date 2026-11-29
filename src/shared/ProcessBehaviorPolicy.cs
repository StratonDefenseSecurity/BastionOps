using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;

namespace CapabilityDenialSystem
{
    /// <summary>
    /// Capability exceptions are scoped by capability and executable identity.
    /// A configured path must match exactly; a configured SHA-256 is an
    /// additional identity constraint. Process names alone never grant an
    /// exception because a malicious binary can be renamed trivially.
    ///
    /// A matching entry suppresses only the requested capability; it does not
    /// make the process trusted by the behavioral correlation engine.
    /// </summary>
    public static class ProcessBehaviorPolicy
    {
        private sealed record CachedHash(long Length, long LastWriteUtcTicks, string Sha256);

        private static readonly ConcurrentDictionary<string, CachedHash> HashCache = new(StringComparer.OrdinalIgnoreCase);

        public static bool Allows(Process process, IEnumerable<WhitelistEntry> entries, Func<WhitelistEntry, bool> capability)
        {
            if (process == null || entries == null || capability == null)
                return false;

            try
            {
                string processPath = string.Empty;
                try { processPath = process.MainModule?.FileName ?? string.Empty; } catch { }

                foreach (WhitelistEntry entry in entries)
                {
                    if (entry == null || !capability(entry))
                        continue;

                    if (Matches(entry, processPath))
                        return true;
                }
            }
            catch
            {
                // Access to a process can disappear or be denied between snapshots.
            }

            return false;
        }

        public static bool IsConfiguredExecutablePath(string executablePath, IEnumerable<WhitelistEntry> entries)
        {
            if (string.IsNullOrWhiteSpace(executablePath) || entries == null)
                return false;

            foreach (WhitelistEntry entry in entries)
            {
                if (entry != null && Matches(entry, executablePath))
                    return true;
            }

            return false;
        }

        private static bool Matches(WhitelistEntry entry, string processPath)
        {
            if (entry == null ||
                string.IsNullOrWhiteSpace(entry.path) ||
                string.IsNullOrWhiteSpace(processPath) ||
                !PathsEqual(entry.path, processPath))
            {
                return false;
            }

            // An empty hash is permitted for OS-managed paths whose identity
            // is controlled by the administrator. When a hash is supplied it
            // is mandatory and malformed hashes fail closed.
            if (string.IsNullOrWhiteSpace(entry.sha256))
                return true;
            if (!IsValidSha256(entry.sha256))
                return false;

            return HashMatches(processPath, entry.sha256);
        }

        public static bool IsValidSha256(string value)
        {
            if (value?.Length != 64)
                return false;

            foreach (char character in value)
            {
                if (!Uri.IsHexDigit(character))
                    return false;
            }

            return true;
        }

        private static bool HashMatches(string path, string expectedHash)
        {
            try
            {
                FileInfo file = new(path);
                if (!file.Exists)
                    return false;

                string cacheKey = Path.GetFullPath(path);
                if (HashCache.TryGetValue(cacheKey, out CachedHash cached) &&
                    cached.Length == file.Length &&
                    cached.LastWriteUtcTicks == file.LastWriteTimeUtc.Ticks)
                {
                    return string.Equals(cached.Sha256, expectedHash, StringComparison.OrdinalIgnoreCase);
                }

                using FileStream stream = new(
                    file.FullName,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.Read,
                    64 * 1024,
                    FileOptions.SequentialScan);
                string actualHash = Convert.ToHexString(SHA256.HashData(stream));
                HashCache[cacheKey] = new CachedHash(file.Length, file.LastWriteTimeUtc.Ticks, actualHash);
                return string.Equals(actualHash, expectedHash, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                // If the binary cannot be inspected, do not grant the
                // capability exception.
                return false;
            }
        }

        private static bool PathsEqual(string left, string right)
        {
            if (string.IsNullOrWhiteSpace(left) || string.IsNullOrWhiteSpace(right))
                return false;

            try
            {
                return string.Equals(
                    Path.GetFullPath(left).TrimEnd(Path.DirectorySeparatorChar),
                    Path.GetFullPath(right).TrimEnd(Path.DirectorySeparatorChar),
                    StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }
    }
}
