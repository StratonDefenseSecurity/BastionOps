using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using CapabilityDenialSystem;

namespace BastionOps.Linux
{
    /// <summary>
    /// Host isolation with nftables. Safety properties:
    /// - It lives in its own table (inet bastionops_isolation); no other
    ///   table, chain or rule on the host is touched.
    /// - The lease is written BEFORE traffic is blocked; the agent and the
    ///   bastionops-failsafe.timer remove the table once the lease expires,
    ///   is missing or is unreadable.
    /// - The table is never saved to /etc/nftables.conf, so a reboot always
    ///   ends an isolation.
    /// - Loopback and the configured management addresses stay reachable.
    /// </summary>
    public static class LinuxIsolation
    {
        public const string TableFamily = "inet";
        public const string TableName = "bastionops_isolation";

        public static string NftPath =>
            new[] { "/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft" }.FirstOrDefault(File.Exists);

        public static bool IsActive()
        {
            string nft = NftPath;
            if (nft is null)
                return false;
            ProcessExecutionResult result = SafeProcessRunner.Run(nft, new[] { "list", "table", TableFamily, TableName }, TimeSpan.FromSeconds(10));
            return result.TimedOut || result.ExitCode == 0; // unknown is never reported as clean
        }

        public static bool Isolate(TimeSpan requested, IEnumerable<string> allowAddresses, out string message)
        {
            string nft = NftPath;
            if (nft is null)
            {
                message = "nftables (nft) no está instalado; no se puede aislar el equipo. Instale el paquete 'nftables'.";
                return false;
            }

            TimeSpan duration = IsolationLease.Clamp(requested);
            DateTime expiresUtc = DateTime.UtcNow.Add(duration);
            if (!IsolationLease.TryWrite(expiresUtc, out string leaseError))
            {
                message = $"No se pudo escribir el plazo del aislamiento ({leaseError}); no se bloqueó nada.";
                return false;
            }

            string ruleset = BuildRuleset(allowAddresses, out List<string> rejected);
            // Replace atomically: delete a previous isolation table (if any) and
            // create the new one in a single nft transaction.
            string script = (IsActive() ? $"delete table {TableFamily} {TableName}\n" : string.Empty) + ruleset;
            string scriptPath = Path.Combine(IsolationLease.StateDirectory, "isolation.nft");
            File.WriteAllText(scriptPath, script, new UTF8Encoding(false));
            File.SetUnixFileMode(scriptPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);

            ProcessExecutionResult result = SafeProcessRunner.Run(nft, new[] { "-f", scriptPath }, TimeSpan.FromSeconds(15));
            if (result.TimedOut || result.ExitCode != 0)
            {
                IsolationLease.Delete();
                message = $"nft rechazó la regla de aislamiento: {result.StandardError?.Trim()}";
                CdsLogger.Error($"ISOLATION_FAILED {message}", "Isolation");
                return false;
            }

            string allowed = rejected.Count > 0 ? $" Direcciones ignoradas por inválidas: {string.Join(", ", rejected)}." : string.Empty;
            message = $"Equipo aislado hasta {expiresUtc.ToLocalTime():yyyy-MM-dd HH:mm} (vence solo).{allowed}";
            CdsLogger.Audit($"ISOLATION_ACTIVATED expires_utc={expiresUtc:O} by={Environment.UserName}", "Isolation");
            return true;
        }

        /// <summary>Removes the isolation table and the lease. Verifies the end state.</summary>
        public static bool Restore(string reason)
        {
            string nft = NftPath;
            IsolationLease.Delete();
            if (nft is null)
                return true; // without nft there can be no BastionOps table

            if (IsActive())
                SafeProcessRunner.Run(nft, new[] { "delete", "table", TableFamily, TableName }, TimeSpan.FromSeconds(10));

            bool clean = !IsActive();
            CdsLogger.Audit($"ISOLATION_REMOVED reason={reason} clean={clean}", "Isolation");
            return clean;
        }

        /// <summary>
        /// Run by the systemd timer (boot + every 15 min) and by the agent:
        /// removes the isolation unless a valid, unexpired lease exists.
        /// </summary>
        public static bool EnforceLease(string caller)
        {
            IsolationLeaseState state = IsolationLease.Read(out DateTime expiresUtc);
            if (state == IsolationLeaseState.Active)
                return true;
            if (!IsActive())
            {
                if (state is IsolationLeaseState.Expired or IsolationLeaseState.Invalid)
                    IsolationLease.Delete();
                return true;
            }

            CdsLogger.Audit($"ISOLATION_EXPIRED caller={caller} lease={state} expires_utc={expiresUtc:O}", "Isolation");
            return Restore($"{caller}-lease-{state}".ToLowerInvariant());
        }

        /// <summary>Pure ruleset builder (no shell, addresses validated).</summary>
        public static string BuildRuleset(IEnumerable<string> allowAddresses, out List<string> rejected)
        {
            rejected = new List<string>();
            var v4 = new List<string>();
            var v6 = new List<string>();
            foreach (string raw in allowAddresses ?? Enumerable.Empty<string>())
            {
                string candidate = raw?.Trim() ?? string.Empty;
                if (IPAddress.TryParse(candidate, out IPAddress address))
                {
                    (address.AddressFamily == AddressFamily.InterNetworkV6 ? v6 : v4).Add(address.ToString());
                }
                else if (candidate.Length > 0)
                {
                    rejected.Add(candidate.Length > 64 ? candidate[..64] : candidate);
                }
            }

            var sb = new StringBuilder();
            sb.Append("table ").Append(TableFamily).Append(' ').Append(TableName).Append(" {\n");
            foreach ((string chain, string hook, string iface, string direction) in new[]
            {
                ("input", "input", "iif", "saddr"),
                ("output", "output", "oif", "daddr")
            })
            {
                sb.Append("  chain ").Append(chain).Append(" {\n");
                sb.Append("    type filter hook ").Append(hook).Append(" priority -200; policy drop;\n");
                sb.Append("    ").Append(iface).Append(" \"lo\" accept\n");
                if (v4.Count > 0)
                    sb.Append("    ip ").Append(direction).Append(" { ").Append(string.Join(", ", v4)).Append(" } accept\n");
                if (v6.Count > 0)
                    sb.Append("    ip6 ").Append(direction).Append(" { ").Append(string.Join(", ", v6)).Append(" } accept\n");
                sb.Append("  }\n");
            }
            sb.Append("}\n");
            return sb.ToString();
        }
    }
}
