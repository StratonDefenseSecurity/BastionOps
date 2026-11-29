using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using CapabilityDenialSystem;

namespace BastionOps.Linux
{
    /// <summary>
    /// New-process telemetry from /proc (no kernel module, no eBPF needed).
    /// Detects execution from writable or deleted paths, reverse shells,
    /// download-and-execute, miners, web-server shells and LD_PRELOAD
    /// injection. It only observes: it never kills a process.
    /// </summary>
    public sealed class ProcessMonitor
    {
        private readonly HashSet<string> _seen = new();
        private bool _baselined;

        private static readonly string[] WritablePrefixes = { "/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/run/shm/" };
        private static readonly string[] WebServers = { "nginx", "apache2", "httpd", "php-fpm", "php-fpm8", "lighttpd", "tomcat", "java", "node", "caddy" };
        private static readonly string[] Shells = { "sh", "bash", "dash", "zsh", "ash", "ksh", "busybox" };

        private static readonly (string Tag, string Tactic, string[] Tokens)[] CommandRules =
        {
            ("REVERSE_SHELL", "command and control", new[] { "/dev/tcp/", "/dev/udp/", "bash -i", "sh -i", "nc -e", "ncat -e", "nc.traditional -e", "socat exec:", "socat tcp", "pty.spawn(", "import socket", "fsockopen(", "mkfifo /tmp" }),
            ("DOWNLOAD_EXECUTE", "execution", new[] { "| sh", "|sh", "| bash", "|bash", "wget -o- ", "curl -s http", "base64 -d |", "base64 --decode |" }),
            ("CRYPTO_MINER", "impact", new[] { "xmrig", "minerd", "cpuminer", "stratum+tcp", "stratum+ssl", "nicehash" }),
            ("CREDENTIAL_ACCESS", "credential access", new[] { "/etc/shadow", "id_rsa", ".aws/credentials", "mimipenguin", "laZagne" }),
            ("DEFENSE_EVASION", "defense evasion", new[] { "history -c", "unset histfile", "rm -rf /var/log", "shred ", "setenforce 0", "systemctl stop bastionops", "chattr -i", "iptables -f", "nft flush ruleset", "ufw disable" })
        };

        public void Scan()
        {
            var current = new HashSet<string>();
            foreach (string dir in SafeEnumerate("/proc"))
            {
                string name = Path.GetFileName(dir);
                if (!int.TryParse(name, out int pid))
                    continue;

                string startTime = ReadStartTime(pid);
                if (startTime is null)
                    continue;
                string key = $"{pid}:{startTime}"; // pid reuse safe
                current.Add(key);
                if (_seen.Contains(key))
                    continue;

                Inspect(pid, reportInformational: _baselined);
            }

            _seen.Clear();
            _seen.UnionWith(current);
            _baselined = true;
        }

        private void Inspect(int pid, bool reportInformational)
        {
            string exe = ReadLink($"/proc/{pid}/exe");
            if (exe is null)
                return; // kernel thread or already gone
            string cmdline = ReadCmdline(pid);
            string comm = ReadText($"/proc/{pid}/comm")?.Trim() ?? string.Empty;
            int ppid = ReadStatusInt(pid, "PPid:");
            int uid = ReadStatusInt(pid, "Uid:");
            string parentComm = ppid > 0 ? ReadText($"/proc/{ppid}/comm")?.Trim() ?? string.Empty : string.Empty;

            var tags = new List<string>();
            var reasons = new List<string>();
            string haystack = $"{exe} {cmdline}".ToLowerInvariant();

            if (exe.EndsWith(" (deleted)", StringComparison.Ordinal))
            {
                tags.Add("DELETED_EXECUTABLE");
                reasons.Add("running from a deleted executable (fileless / defense evasion)");
            }
            if (exe.StartsWith("/memfd:", StringComparison.Ordinal))
            {
                tags.Add("MEMFD_EXECUTION");
                reasons.Add("running from an anonymous memfd (fileless execution, defense evasion)");
            }
            if (WritablePrefixes.Any(prefix => exe.StartsWith(prefix, StringComparison.Ordinal)))
            {
                tags.Add("USER_WRITABLE_PATH");
                reasons.Add("executed from a world-writable path (user_writable_path)");
            }
            foreach ((string tag, string tactic, string[] tokens) in CommandRules)
            {
                string hit = tokens.FirstOrDefault(token => haystack.Contains(token.ToLowerInvariant(), StringComparison.Ordinal));
                if (hit is not null)
                {
                    tags.Add(tag);
                    reasons.Add($"{tactic}: '{hit}'");
                }
            }
            if (WebServers.Contains(parentComm) && Shells.Contains(comm))
            {
                tags.Add("WEB_SERVER_SHELL");
                reasons.Add($"shell spawned by web server '{parentComm}' (possible webshell, initial access)");
            }
            string preload = ReadEnvironmentValue(pid, "LD_PRELOAD");
            if (!string.IsNullOrEmpty(preload))
            {
                tags.Add("LD_PRELOAD");
                reasons.Add($"LD_PRELOAD={preload} (library injection, defense evasion)");
            }

            if (tags.Count == 0)
                return;

            string redacted = ProcessCommandLineRedactor.Redact(cmdline);
            if (redacted.Length > 512)
                redacted = redacted[..512];

            TelemetryStore.PublishProcessObservation(new ProcessObservation
            {
                timestamp_utc = DateTime.UtcNow,
                process_id = pid,
                parent_process_id = ppid,
                session_id = uid,
                process_name = comm,
                parent_process_name = parentComm,
                image_path = exe,
                command_line = redacted,
                behavior_tags = tags.ToArray()
            });

            bool severe = tags.Any(tag => tag is "REVERSE_SHELL" or "DELETED_EXECUTABLE" or "MEMFD_EXECUTION" or "WEB_SERVER_SHELL" or "CRYPTO_MINER" or "LD_PRELOAD");
            string message = $"Suspicious process pid={pid} uid={uid} exe={exe} parent={parentComm}({ppid}) tags={string.Join(",", tags)} :: {string.Join("; ", reasons)} :: cmd={redacted}";
            if (severe)
                CdsLogger.Threat(message, "ProcessMonitor");
            else
                CdsLogger.Warning((reportInformational ? string.Empty : "[already running at agent start] ") + message, "ProcessMonitor");
        }

        // ---------- /proc helpers (all failures mean "process gone") ----------

        internal static IEnumerable<string> SafeEnumerate(string path)
        {
            try { return Directory.GetDirectories(path); }
            catch { return Array.Empty<string>(); }
        }

        internal static string ReadText(string path)
        {
            try { return File.ReadAllText(path); }
            catch { return null; }
        }

        internal static string ReadLink(string path)
        {
            try { return new FileInfo(path).LinkTarget; }
            catch { return null; }
        }

        private static string ReadStartTime(int pid)
        {
            string stat = ReadText($"/proc/{pid}/stat");
            if (stat is null)
                return null;
            int close = stat.LastIndexOf(')');
            if (close < 0)
                return null;
            string[] fields = stat[(close + 2)..].Split(' ');
            // fields[0] is field 3 (state); starttime is field 22 -> index 19
            return fields.Length > 19 ? fields[19] : null;
        }

        private static string ReadCmdline(int pid)
        {
            try
            {
                byte[] raw = File.ReadAllBytes($"/proc/{pid}/cmdline");
                return Encoding.UTF8.GetString(raw).Replace('\0', ' ').Trim();
            }
            catch
            {
                return string.Empty;
            }
        }

        private static int ReadStatusInt(int pid, string key)
        {
            string status = ReadText($"/proc/{pid}/status");
            if (status is null)
                return -1;
            foreach (string line in status.Split('\n'))
            {
                if (!line.StartsWith(key, StringComparison.Ordinal))
                    continue;
                string first = line[key.Length..].Trim().Split('\t', ' ').FirstOrDefault();
                return int.TryParse(first, out int value) ? value : -1;
            }
            return -1;
        }

        private static string ReadEnvironmentValue(int pid, string variable)
        {
            try
            {
                byte[] raw = File.ReadAllBytes($"/proc/{pid}/environ");
                string prefix = variable + "=";
                foreach (string entry in Encoding.UTF8.GetString(raw).Split('\0'))
                {
                    if (entry.StartsWith(prefix, StringComparison.Ordinal))
                        return entry[prefix.Length..];
                }
            }
            catch
            {
                // Not readable: process exited.
            }
            return null;
        }
    }
}
