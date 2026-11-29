using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using CapabilityDenialSystem;

namespace BastionOps.Linux
{
    /// <summary>
    /// File-integrity monitoring of the places attackers use to persist or
    /// escalate on Linux. The baseline survives reboots
    /// (/var/lib/bastionops/state/persistence-baseline.json), so changes made
    /// while the agent was stopped are reported at the next start.
    /// </summary>
    public sealed class PersistenceMonitor
    {
        private const int MaxFiles = 5000;
        private const long MaxFileBytes = 5 * 1024 * 1024;

        private static readonly string[] FixedPaths =
        {
            "/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
            "/var/spool/cron", "/etc/anacrontab",
            "/etc/systemd/system", "/etc/init.d", "/etc/rc.local",
            "/etc/ld.so.preload", "/etc/ld.so.conf", "/etc/ld.so.conf.d",
            "/etc/profile", "/etc/profile.d", "/etc/bash.bashrc", "/etc/environment",
            "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow",
            "/etc/sudoers", "/etc/sudoers.d",
            "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d", "/etc/pam.d",
            "/etc/udev/rules.d", "/etc/modules", "/etc/modules-load.d", "/etc/modprobe.d",
            "/etc/xdg/autostart", "/etc/hosts", "/etc/resolv.conf",
            "/root/.ssh", "/root/.bashrc", "/root/.profile"
        };

        private static readonly string[] HomeRelative =
        {
            ".ssh/authorized_keys", ".ssh/authorized_keys2", ".bashrc", ".profile", ".bash_profile", ".zshrc", ".config/autostart", ".config/systemd/user"
        };

        private static string BaselinePath => Path.Combine(IsolationLease.StateDirectory, "persistence-baseline.json");

        private Dictionary<string, string> _baseline;

        public void Scan()
        {
            Dictionary<string, string> current = Snapshot();
            if (_baseline is null)
            {
                _baseline = LoadBaseline();
                if (_baseline is null)
                {
                    _baseline = current;
                    SaveBaseline(current);
                    CdsLogger.Audit($"Persistence baseline created with {current.Count} files.", "PersistenceMonitor");
                    return;
                }
            }

            bool changed = false;
            foreach ((string path, string hash) in current)
            {
                if (!_baseline.TryGetValue(path, out string before))
                {
                    Report(path, "created");
                    changed = true;
                }
                else if (!string.Equals(before, hash, StringComparison.Ordinal))
                {
                    Report(path, "modified");
                    changed = true;
                }
            }
            foreach (string path in _baseline.Keys.Where(path => !current.ContainsKey(path)).ToList())
            {
                Report(path, "deleted");
                changed = true;
            }

            if (changed)
            {
                _baseline = current;
                SaveBaseline(current);
            }
        }

        private static void Report(string path, string change)
        {
            string message = $"Persistence location {change}: {path}";
            if (path == "/etc/ld.so.preload" || path.StartsWith("/etc/ld.so.conf", StringComparison.Ordinal))
                CdsLogger.Threat($"{message} (library preload persistence / rootkit technique, defense evasion)", "PersistenceMonitor");
            else if (path.Contains("/.ssh/", StringComparison.Ordinal) || path.EndsWith("authorized_keys", StringComparison.Ordinal))
                CdsLogger.Threat($"{message} (SSH key persistence)", "PersistenceMonitor");
            else if (path.StartsWith("/etc/sudoers", StringComparison.Ordinal) || path is "/etc/passwd" or "/etc/shadow" or "/etc/group")
                CdsLogger.Threat($"{message} (account or privilege change, privilege escalation)", "PersistenceMonitor");
            else
                CdsLogger.Warning($"{message} (persistence)", "PersistenceMonitor");
        }

        private static Dictionary<string, string> Snapshot()
        {
            var result = new Dictionary<string, string>(StringComparer.Ordinal);
            var roots = new List<string>(FixedPaths);
            foreach (string home in ProcessMonitor.SafeEnumerate("/home"))
                roots.AddRange(HomeRelative.Select(relative => Path.Combine(home, relative)));

            foreach (string root in roots)
            {
                if (result.Count >= MaxFiles)
                    break;
                if (File.Exists(root))
                    AddFile(result, root);
                else if (Directory.Exists(root))
                {
                    IEnumerable<string> files;
                    try
                    {
                        files = Directory.EnumerateFiles(root, "*", new EnumerationOptions
                        {
                            RecurseSubdirectories = true,
                            MaxRecursionDepth = 3,
                            IgnoreInaccessible = true,
                            AttributesToSkip = 0
                        });
                    }
                    catch
                    {
                        continue;
                    }
                    foreach (string file in files)
                    {
                        if (result.Count >= MaxFiles)
                            break;
                        AddFile(result, file);
                    }
                }
            }
            return result;
        }

        private static void AddFile(Dictionary<string, string> result, string path)
        {
            try
            {
                var info = new FileInfo(path);
                if (info.LinkTarget is not null)
                {
                    // Symlinks (e.g. systemd "wants" links) are tracked by target, not content.
                    result[path] = "link:" + info.LinkTarget;
                    return;
                }
                if (info.Length > MaxFileBytes)
                {
                    result[path] = $"size:{info.Length}:{info.LastWriteTimeUtc.Ticks}";
                    return;
                }
                using FileStream stream = info.OpenRead();
                result[path] = Convert.ToHexString(SHA256.HashData(stream));
            }
            catch
            {
                // Unreadable or vanished between enumeration and read.
            }
        }

        private static Dictionary<string, string> LoadBaseline()
        {
            try
            {
                return File.Exists(BaselinePath)
                    ? JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(BaselinePath))
                    : null;
            }
            catch
            {
                CdsLogger.Warning("Persistence baseline unreadable; a new one is created.", "PersistenceMonitor");
                return null;
            }
        }

        private static void SaveBaseline(Dictionary<string, string> baseline)
        {
            try
            {
                Directory.CreateDirectory(IsolationLease.StateDirectory);
                string temporary = BaselinePath + ".tmp";
                File.WriteAllText(temporary, JsonSerializer.Serialize(baseline));
                File.SetUnixFileMode(temporary, UnixFileMode.UserRead | UnixFileMode.UserWrite);
                File.Move(temporary, BaselinePath, overwrite: true);
            }
            catch (Exception ex)
            {
                CdsLogger.Warning($"Could not save the persistence baseline: {ex.Message}", "PersistenceMonitor");
            }
        }
    }

    /// <summary>New listening sockets and connections to typical C2 ports, from /proc/net.</summary>
    public sealed class NetworkMonitor
    {
        private readonly HashSet<int> _suspiciousPorts;
        private HashSet<string> _listeners;
        private readonly HashSet<string> _reportedConnections = new();

        public NetworkMonitor(IEnumerable<int> suspiciousRemotePorts)
        {
            _suspiciousPorts = new HashSet<int>(suspiciousRemotePorts ?? Enumerable.Empty<int>());
        }

        public void Scan()
        {
            var listeners = new HashSet<string>();
            foreach ((string file, string protocol) in new[] { ("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6"), ("/proc/net/udp", "udp"), ("/proc/net/udp6", "udp6") })
            {
                foreach ((IPAddress local, int localPort, IPAddress remote, int remotePort, string state) in Parse(file))
                {
                    bool listening = protocol.StartsWith("tcp", StringComparison.Ordinal) ? state == "0A" : remotePort == 0;
                    if (listening)
                    {
                        listeners.Add($"{protocol}/{local}:{localPort}");
                    }
                    else if (state == "01" && _suspiciousPorts.Contains(remotePort))
                    {
                        string key = $"{protocol}/{remote}:{remotePort}";
                        if (_reportedConnections.Add(key))
                            CdsLogger.Threat($"Connection to typical reverse-shell/C2 port: {local}:{localPort} -> {remote}:{remotePort} ({protocol}) (command and control)", "NetworkMonitor");
                    }
                }
            }

            if (_listeners is not null)
            {
                foreach (string added in listeners.Except(_listeners))
                    CdsLogger.Warning($"New listening socket: {added} (possible backdoor or unauthorized service)", "NetworkMonitor");
            }
            _listeners = listeners;
            if (_reportedConnections.Count > 10_000)
                _reportedConnections.Clear();
        }

        private static IEnumerable<(IPAddress, int, IPAddress, int, string)> Parse(string file)
        {
            string[] lines;
            try { lines = File.ReadAllLines(file); }
            catch { yield break; }

            foreach (string line in lines.Skip(1))
            {
                string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 4)
                    continue;
                if (!TryParseEndpoint(parts[1], out IPAddress local, out int localPort) ||
                    !TryParseEndpoint(parts[2], out IPAddress remote, out int remotePort))
                    continue;
                yield return (local, localPort, remote, remotePort, parts[3]);
            }
        }

        /// <summary>Parses the little-endian hex "ADDR:PORT" format of /proc/net.</summary>
        internal static bool TryParseEndpoint(string value, out IPAddress address, out int port)
        {
            address = IPAddress.None;
            port = 0;
            int colon = value.IndexOf(':');
            if (colon < 0 || !int.TryParse(value[(colon + 1)..], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out port))
                return false;
            string hex = value[..colon];
            try
            {
                byte[] bytes = Convert.FromHexString(hex);
                // Each 32-bit group is stored in host (little-endian) order.
                for (int i = 0; i + 4 <= bytes.Length; i += 4)
                    Array.Reverse(bytes, i, 4);
                address = new IPAddress(bytes);
                return true;
            }
            catch
            {
                return false;
            }
        }
    }

    /// <summary>
    /// SSH brute force, root logins, sudo and account creation, read from
    /// /var/log/auth.log (Debian/Ubuntu) or /var/log/secure (RHEL/Fedora),
    /// or from the systemd journal when neither file exists.
    /// </summary>
    public sealed class AuthMonitor
    {
        private static readonly Regex FailedLogin = new(@"(Failed password|Invalid user|authentication failure).*?(?:from|rhost=)\s*(?<ip>[0-9a-fA-F:.]+)", RegexOptions.Compiled);
        private static readonly Regex AcceptedRoot = new(@"Accepted \S+ for root from (?<ip>[0-9a-fA-F:.]+)", RegexOptions.Compiled);
        private static readonly Regex NewAccount = new(@"(useradd|adduser|usermod).*(new user|add '|to group 'sudo'|to group 'wheel')", RegexOptions.Compiled);

        private readonly int _threshold;
        private readonly Dictionary<string, Queue<DateTime>> _failures = new();
        private readonly HashSet<string> _alerted = new();
        private string _file;
        private long _offset = -1;
        private long _journalSince;

        public AuthMonitor(int threshold)
        {
            _threshold = threshold;
            _file = new[] { "/var/log/auth.log", "/var/log/secure" }.FirstOrDefault(File.Exists);
            _journalSince = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        }

        public void Scan()
        {
            foreach (string line in ReadNewLines())
                Process(line);

            DateTime cutoff = DateTime.UtcNow.AddMinutes(-10);
            foreach (string ip in _failures.Keys.ToList())
            {
                Queue<DateTime> queue = _failures[ip];
                while (queue.Count > 0 && queue.Peek() < cutoff)
                    queue.Dequeue();
                if (queue.Count == 0)
                {
                    _failures.Remove(ip);
                    _alerted.Remove(ip);
                }
            }
        }

        private void Process(string line)
        {
            Match failed = FailedLogin.Match(line);
            if (failed.Success)
            {
                string ip = failed.Groups["ip"].Value;
                if (!_failures.TryGetValue(ip, out Queue<DateTime> queue))
                    _failures[ip] = queue = new Queue<DateTime>();
                queue.Enqueue(DateTime.UtcNow);
                if (queue.Count >= _threshold && _alerted.Add(ip))
                    CdsLogger.Threat($"SSH brute force: {queue.Count} failed logins from {ip} in 10 minutes (credential access)", "AuthMonitor");
                return;
            }

            Match root = AcceptedRoot.Match(line);
            if (root.Success)
            {
                CdsLogger.Warning($"Direct root login over SSH from {root.Groups["ip"].Value}", "AuthMonitor");
                return;
            }

            if (NewAccount.IsMatch(line))
                CdsLogger.Warning($"Account or group change: {Trim(line)} (persistence / privilege escalation)", "AuthMonitor");
        }

        private IEnumerable<string> ReadNewLines()
        {
            if (_file is not null)
                return ReadFileLines();
            return ReadJournalLines();
        }

        private List<string> ReadFileLines()
        {
            var lines = new List<string>();
            try
            {
                using var stream = new FileStream(_file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                if (_offset < 0 || stream.Length < _offset)
                    _offset = _offset < 0 ? stream.Length : 0; // first run: start at end; rotated: start over
                stream.Seek(_offset, SeekOrigin.Begin);
                using var reader = new StreamReader(stream);
                string line;
                int count = 0;
                while ((line = reader.ReadLine()) is not null && count++ < 20_000)
                    lines.Add(line);
                _offset = stream.Position;
            }
            catch (Exception ex)
            {
                CdsLogger.Warning($"Cannot read {_file}: {ex.Message}", "AuthMonitor");
                _file = null;
            }
            return lines;
        }

        private List<string> ReadJournalLines()
        {
            string journalctl = new[] { "/usr/bin/journalctl", "/bin/journalctl" }.FirstOrDefault(File.Exists);
            if (journalctl is null)
                return new List<string>();
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            ProcessExecutionResult result = SafeProcessRunner.Run(
                journalctl,
                new[] { "-q", "--no-pager", "-o", "cat", "--since", $"@{_journalSince}", "--until", $"@{now}",
                        "SYSLOG_IDENTIFIER=sshd", "+", "SYSLOG_IDENTIFIER=sudo", "+", "SYSLOG_IDENTIFIER=useradd", "+", "SYSLOG_IDENTIFIER=usermod" },
                TimeSpan.FromSeconds(20));
            _journalSince = now;
            return result.TimedOut ? new List<string>() : (result.StandardOutput ?? string.Empty).Split('\n').ToList();
        }

        private static string Trim(string value) => value.Length > 300 ? value[..300] : value;
    }

    /// <summary>Kernel modules loaded after start and kernel taint changes (rootkit indicators).</summary>
    public sealed class KernelModuleMonitor
    {
        private HashSet<string> _modules;
        private string _taint;

        public void Scan()
        {
            var modules = new HashSet<string>(
                (ProcessMonitor.ReadText("/proc/modules") ?? string.Empty)
                    .Split('\n', StringSplitOptions.RemoveEmptyEntries)
                    .Select(line => line.Split(' ')[0]));
            string taint = ProcessMonitor.ReadText("/proc/sys/kernel/tainted")?.Trim();

            if (_modules is not null)
            {
                foreach (string added in modules.Except(_modules))
                    CdsLogger.Warning($"Kernel module loaded: {added} (verify it is expected; rootkits load as modules)", "KernelMonitor");
                foreach (string removed in _modules.Except(modules))
                    CdsLogger.Info($"Kernel module unloaded: {removed}", "KernelMonitor");
                if (taint is not null && _taint is not null && taint != _taint)
                    CdsLogger.Warning($"Kernel taint changed {_taint} -> {taint} (unsigned or out-of-tree module, defense evasion)", "KernelMonitor");
            }
            _modules = modules;
            _taint = taint;
        }
    }
}
