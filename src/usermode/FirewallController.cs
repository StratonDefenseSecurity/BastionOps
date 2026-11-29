using System;
using System.IO;
using System.Linq;

namespace CapabilityDenialSystem
{
    /// <summary>
    /// Windows Firewall side of host isolation. Owns only BastionOps rules and
    /// never changes rules created by Windows, an administrator or another
    /// security product. The time limit itself is the shared
    /// <see cref="IsolationLease"/> (same file and rules as on Linux).
    /// </summary>
    public static class FirewallController
    {
        public const string PanicInboundRuleName = "BastionOps_Panic_Block_Inbound";
        public const string PanicOutboundRuleName = "BastionOps_Panic_Block_Outbound";
        public const string GlobalOutboundBlockRuleName = "CDS_Default_Block_Outbound";

        /// <summary>
        /// When "1", no firewall rule is ever added. The test assembly sets it
        /// so a test run (even elevated) can never isolate the workstation.
        /// </summary>
        public const string NoSystemChangesVariable = "BASTIONOPS_NO_SYSTEM_CHANGES";

        public static TimeSpan DefaultPanicDuration => IsolationLease.DefaultDuration;

        /// <summary>
        /// Present only while an operator policy explicitly enables the global
        /// outbound block. Without it the failsafe treats that rule as a legacy
        /// leftover and removes it.
        /// </summary>
        public static string GlobalBlockApprovalPath => Path.Combine(IsolationLease.StateDirectory, "global-outbound-block.approved");

        public static bool SystemChangesDisabled =>
            string.Equals(Environment.GetEnvironmentVariable(NoSystemChangesVariable), "1", StringComparison.Ordinal);

        public static bool AddRule(params string[] arguments)
        {
            if (SystemChangesDisabled)
            {
                CdsLogger.Warning("Firewall rule creation skipped: system changes are disabled for this process.", "NetworkProtection");
                return false;
            }

            ProcessExecutionResult result = SafeProcessRunner.Run(
                SafeProcessRunner.NetshPath,
                new[] { "advfirewall", "firewall", "add", "rule" }.Concat(arguments),
                TimeSpan.FromSeconds(15));

            if (result.TimedOut || result.ExitCode != 0)
            {
                CdsLogger.Warning(
                    $"Firewall rule command failed with exit code {result.ExitCode}: {result.StandardError}",
                    "NetworkProtection");
                return false;
            }

            return true;
        }

        public static bool RemoveRule(string ruleName)
        {
            if (string.IsNullOrWhiteSpace(ruleName))
                return false;

            ProcessExecutionResult result = SafeProcessRunner.Run(
                SafeProcessRunner.NetshPath,
                new[] { "advfirewall", "firewall", "delete", "rule", $"name={ruleName}" },
                TimeSpan.FromSeconds(15));

            return !result.TimedOut && result.ExitCode == 0;
        }

        /// <summary>
        /// Isolates the host for a bounded time. The lease is written first so
        /// that, if the process dies between the netsh calls, the failsafe
        /// still knows when the isolation must end.
        /// </summary>
        public static bool TriggerPanicRules(TimeSpan? duration = null)
        {
            if (SystemChangesDisabled)
                return false;

            DateTime expiresUtc = DateTime.UtcNow.Add(IsolationLease.Clamp(duration ?? IsolationLease.DefaultDuration));
            if (!IsolationLease.TryWrite(expiresUtc, out string error))
            {
                CdsLogger.Error($"PANIC_MODE_REFUSED - The isolation lease could not be written: {error}", "NetworkProtection");
                return false;
            }

            const string description = "description=BastionOps time-limited host isolation (state\\panic-lease.json)";
            bool inbound = AddRule(
                $"name={PanicInboundRuleName}",
                "dir=in", "action=block", "profile=any", "enable=yes", description);
            bool outbound = AddRule(
                $"name={PanicOutboundRuleName}",
                "dir=out", "action=block", "profile=any", "enable=yes", description);

            CdsLogger.Audit(
                $"PANIC_MODE_LEASE expires_utc={expiresUtc:O} inbound={inbound} outbound={outbound}",
                "NetworkProtection");
            return inbound && outbound;
        }

        public static bool ClearPanicRules()
        {
            RemoveRule(PanicInboundRuleName);
            RemoveRule(PanicOutboundRuleName);
            IsolationLease.Delete();
            // netsh reports an error when a rule is already absent; absence is
            // the desired state, so only report failure when a rule survives.
            return !RuleExists(PanicInboundRuleName) && !RuleExists(PanicOutboundRuleName);
        }

        /// <summary>
        /// Removes isolation rules whose lease is missing, unreadable or
        /// expired. Never adds rules.
        /// </summary>
        /// <param name="assumeRulesMayExist">
        /// true at service start (an absent lease may hide rules from an older
        /// release); false on the periodic check, so netsh is not invoked every
        /// cycle when there is nothing to do.
        /// </param>
        public static void EnforcePanicLease(bool assumeRulesMayExist)
        {
            try
            {
                IsolationLeaseState state = IsolationLease.Read(out DateTime expiresUtc);
                if (state == IsolationLeaseState.Active)
                    return;
                if (state == IsolationLeaseState.Missing && !assumeRulesMayExist)
                    return;

                bool cleared = ClearPanicRules();
                if (state != IsolationLeaseState.Missing)
                {
                    CdsLogger.Audit(
                        $"PANIC_MODE_EXPIRED lease={state} expires_utc={expiresUtc:O} rules_removed={cleared}",
                        "NetworkProtection");
                }
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Failed to enforce the isolation lease: {ex.Message}", "NetworkProtection");
            }
        }

        public static void SetGlobalBlockApproval(bool approved)
        {
            if (approved && SystemChangesDisabled)
                return;
            try
            {
                if (approved)
                {
                    Directory.CreateDirectory(IsolationLease.StateDirectory);
                    File.WriteAllText(GlobalBlockApprovalPath, DateTime.UtcNow.ToString("O"));
                }
                else if (File.Exists(GlobalBlockApprovalPath))
                {
                    File.Delete(GlobalBlockApprovalPath);
                }
            }
            catch (Exception ex)
            {
                CdsLogger.Warning($"Failed to update the global outbound block marker: {ex.Message}", "NetworkProtection");
            }
        }

        public static bool RuleExists(string ruleName)
        {
            ProcessExecutionResult result = SafeProcessRunner.Run(
                SafeProcessRunner.NetshPath,
                new[] { "advfirewall", "firewall", "show", "rule", $"name={ruleName}" },
                TimeSpan.FromSeconds(15));
            if (result.TimedOut)
                return true; // an unknown state is never reported as clean
            string combined = (result.StandardOutput ?? string.Empty) + (result.StandardError ?? string.Empty);
            return result.ExitCode == 0 &&
                !combined.Contains("No rules match", StringComparison.OrdinalIgnoreCase) &&
                !combined.Contains("Ninguna regla coincide", StringComparison.OrdinalIgnoreCase);
        }

        public static string NormalizeProgramPath(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
                return string.Empty;

            try
            {
                string fullPath = Path.GetFullPath(path);
                return File.Exists(fullPath) ? fullPath : string.Empty;
            }
            catch
            {
                return string.Empty;
            }
        }
    }
}
