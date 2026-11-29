using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows.Forms;
using Microsoft.Win32;

namespace CdsInstaller
{
    /// <summary>Paths and names shared by every installer component.</summary>
    internal static class InstallerPaths
    {
        public const string ServiceName = "CDSDaemon";
        public const string MaintenanceExecutableName = "BastionOpsSetup.exe";
        public const string DaemonExecutableName = "CapabilityDenialSystem.exe";
        public const string FailsafeExecutableName = "bastionops-failsafe.exe";
        public const string FailsafeTaskName = @"\BastionOps\NetworkFailsafe";

        public static string InstallDirectory => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "BastionOps");

        public static string DataDirectory => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BastionOps");

        public static string StateDirectory => Path.Combine(DataDirectory, "state");
        public static string BackupDirectory => Path.Combine(DataDirectory, "backup");
        public static string DaemonPath => Path.Combine(InstallDirectory, DaemonExecutableName);
        public static string MaintenancePath => Path.Combine(InstallDirectory, MaintenanceExecutableName);

        // Same files the service writes (see FirewallController in the agent).
        public static string PanicLeasePath => Path.Combine(StateDirectory, "panic-lease.json");
        public static string GlobalBlockApprovalPath => Path.Combine(StateDirectory, "global-outbound-block.approved");

        public static string SystemTool(string name) => Path.Combine(Environment.SystemDirectory, name);
    }

    /// <summary>
    /// Persistent installer log. It lives in the protected data directory
    /// (SYSTEM and Administrators only) and falls back to %TEMP% only when
    /// that directory cannot be created yet.
    /// </summary>
    internal static class InstallerLog
    {
        private static readonly object Sync = new();
        private const long MaxBytes = 5 * 1024 * 1024;

        public static string CurrentPath
        {
            get
            {
                try
                {
                    string directory = Path.Combine(InstallerPaths.DataDirectory, "logs");
                    Directory.CreateDirectory(directory);
                    return Path.Combine(directory, "installer.log");
                }
                catch
                {
                    return Path.Combine(Path.GetTempPath(), "BastionOps-installer.log");
                }
            }
        }

        public static void Write(string message)
        {
            lock (Sync)
            {
                try
                {
                    string path = CurrentPath;
                    if (File.Exists(path) && new FileInfo(path).Length > MaxBytes)
                        File.Move(path, path + ".1", overwrite: true);
                    File.AppendAllText(
                        path,
                        $"{DateTime.UtcNow:O} [{Environment.ProcessId}] {message}{Environment.NewLine}",
                        Encoding.UTF8);
                }
                catch
                {
                    // Logging must never break installation or recovery.
                }
            }
        }
    }

    internal sealed record ProcessOutcome(int ExitCode, string Output, bool TimedOut);

    internal static class ProcessTools
    {
        /// <summary>Runs a fixed executable without a shell; arguments are not concatenated.</summary>
        public static ProcessOutcome Run(string fileName, IEnumerable<string> arguments, int timeoutMs = 30_000)
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = fileName,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = Environment.SystemDirectory
            };
            foreach (string argument in arguments ?? Array.Empty<string>())
                startInfo.ArgumentList.Add(argument ?? string.Empty);

            using Process process = Process.Start(startInfo)
                ?? throw new InvalidOperationException($"No se pudo iniciar {fileName}");
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(timeoutMs))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                return new ProcessOutcome(-1, string.Empty, true);
            }
            process.WaitForExit();
            return new ProcessOutcome(process.ExitCode, stdout.Result + Environment.NewLine + stderr.Result, false);
        }

        public static void RunChecked(string fileName, IEnumerable<string> arguments, int timeoutMs = 30_000)
        {
            ProcessOutcome outcome = Run(fileName, arguments, timeoutMs);
            if (outcome.TimedOut)
                throw new TimeoutException($"El comando excedió el tiempo límite: {Path.GetFileName(fileName)}");
            if (outcome.ExitCode != 0)
                throw new InvalidOperationException($"{Path.GetFileName(fileName)} falló ({outcome.ExitCode}): {outcome.Output.Trim()}");
        }
    }

    /// <summary>
    /// Everything that can take network connectivity away is undone from
    /// here. Only rules that BastionOps owns AND that are shaped like a host
    /// isolation (block, every program, every remote address) are touched;
    /// third-party, Windows and administrator rules are never modified.
    /// </summary>
    internal static class NetworkSafety
    {
        public static readonly string[] KnownIsolationRules =
        {
            "CDS_Default_Block_Outbound",
            "BastionOps_Panic_Block_Inbound",
            "BastionOps_Panic_Block_Outbound",
            // Created by option 10 of the legacy Start-BastionOps.bat (no lease).
            "BastionOps_Panic_Block"
        };

        private const string GlobalBlockRule = "CDS_Default_Block_Outbound";
        private static readonly TimeSpan MaximumLease = TimeSpan.FromHours(24);

        public enum LeaseState { Missing, Active, Expired, Invalid }

        public static LeaseState ReadLease(out DateTime expiresUtc)
        {
            expiresUtc = DateTime.MinValue;
            try
            {
                if (!File.Exists(InstallerPaths.PanicLeasePath))
                    return LeaseState.Missing;
                using JsonDocument document = JsonDocument.Parse(File.ReadAllText(InstallerPaths.PanicLeasePath));
                if (!document.RootElement.TryGetProperty("expires_utc", out JsonElement element) ||
                    !element.TryGetDateTime(out DateTime parsed))
                    return LeaseState.Invalid;
                expiresUtc = parsed.ToUniversalTime();
                DateTime now = DateTime.UtcNow;
                if (expiresUtc - now > MaximumLease + TimeSpan.FromMinutes(5))
                    return LeaseState.Invalid;
                return expiresUtc > now ? LeaseState.Active : LeaseState.Expired;
            }
            catch
            {
                return LeaseState.Invalid;
            }
        }

        /// <summary>
        /// Lists BastionOps isolation rules currently present. With
        /// <paramref name="respectAuthorizations"/> a valid isolation lease and
        /// an explicit global-block approval are honored (those rules are not
        /// returned); without it every isolation rule is returned.
        /// </summary>
        public static List<string> FindIsolationRules(bool respectAuthorizations)
        {
            HashSet<string> found = new(StringComparer.OrdinalIgnoreCase);
            bool enumerated = false;
            try
            {
                Type policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
                if (policyType is not null)
                {
                    dynamic policy = Activator.CreateInstance(policyType);
                    foreach (dynamic rule in policy.Rules)
                    {
                        string name = (string)rule.Name ?? string.Empty;
                        if (!name.StartsWith("BastionOps_", StringComparison.OrdinalIgnoreCase) &&
                            !name.StartsWith("CDS_", StringComparison.OrdinalIgnoreCase))
                            continue;
                        int action = (int)rule.Action; // 0 = block
                        string application = (string)rule.ApplicationName;
                        string service = (string)rule.serviceName;
                        string remote = (string)rule.RemoteAddresses;
                        bool coversEverything = string.IsNullOrWhiteSpace(application) &&
                            string.IsNullOrWhiteSpace(service) &&
                            (string.IsNullOrWhiteSpace(remote) || remote == "*");
                        if (action == 0 && coversEverything)
                            found.Add(name);
                    }
                    enumerated = true;
                }
            }
            catch (Exception ex)
            {
                InstallerLog.Write($"Firewall COM enumeration unavailable, using known rule names: {ex.Message}");
            }

            if (!enumerated)
            {
                foreach (string name in KnownIsolationRules)
                {
                    if (RuleExists(name))
                        found.Add(name);
                }
            }

            if (respectAuthorizations)
            {
                if (ReadLease(out _) == LeaseState.Active)
                {
                    found.Remove("BastionOps_Panic_Block_Inbound");
                    found.Remove("BastionOps_Panic_Block_Outbound");
                }
                if (File.Exists(InstallerPaths.GlobalBlockApprovalPath))
                    found.Remove(GlobalBlockRule);
            }

            return found.ToList();
        }

        public static bool RuleExists(string ruleName)
        {
            try
            {
                ProcessOutcome outcome = ProcessTools.Run(
                    InstallerPaths.SystemTool("netsh.exe"),
                    new[] { "advfirewall", "firewall", "show", "rule", $"name={ruleName}" },
                    15_000);
                if (outcome.TimedOut)
                    return true; // unknown is never reported as clean
                return outcome.ExitCode == 0 &&
                    !outcome.Output.Contains("No rules match", StringComparison.OrdinalIgnoreCase) &&
                    !outcome.Output.Contains("Ninguna regla coincide", StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return true;
            }
        }

        /// <summary>Removes the given rules and verifies they are gone.</summary>
        public static bool RemoveRules(IEnumerable<string> ruleNames, string reason)
        {
            bool success = true;
            foreach (string name in ruleNames.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                try
                {
                    ProcessTools.Run(
                        InstallerPaths.SystemTool("netsh.exe"),
                        new[] { "advfirewall", "firewall", "delete", "rule", $"name={name}" },
                        15_000);
                }
                catch (Exception ex)
                {
                    InstallerLog.Write($"netsh delete failed for {name}: {ex.Message}");
                }

                bool stillPresent = RuleExists(name);
                success &= !stillPresent;
                InstallerLog.Write($"NETWORK_RULE_REMOVAL rule={name} reason={reason} removed={!stillPresent}");
            }
            return success;
        }

        /// <summary>
        /// Operator-requested recovery: stops the service so it cannot
        /// re-create a rule, then removes every BastionOps isolation rule,
        /// authorized or not, and the lease.
        /// </summary>
        public static bool RestoreConnectivity()
        {
            InstallerLog.Write("NETWORK_RECOVERY requested");
            try
            {
                ProcessTools.Run(InstallerPaths.SystemTool("sc.exe"), new[] { "stop", InstallerPaths.ServiceName }, 30_000);
            }
            catch (Exception ex)
            {
                InstallerLog.Write($"Service stop during recovery failed (continuing): {ex.Message}");
            }

            List<string> rules = FindIsolationRules(respectAuthorizations: false);
            rules.AddRange(KnownIsolationRules.Where(RuleExists));
            bool removed = RemoveRules(rules, "operator-recovery");
            TryDelete(InstallerPaths.PanicLeasePath);
            TryDelete(InstallerPaths.GlobalBlockApprovalPath);
            bool clean = FindIsolationRules(respectAuthorizations: false).Count == 0;
            InstallerLog.Write($"NETWORK_RECOVERY completed removed={removed} clean={clean}");
            return removed && clean;
        }

        /// <summary>
        /// Run by the scheduled task at boot and every 15 minutes, as SYSTEM,
        /// independently of the service. Removes isolation rules that have no
        /// valid authorization (expired/missing lease, unapproved global block).
        /// </summary>
        public static bool RunFailsafe()
        {
            List<string> unauthorized = FindIsolationRules(respectAuthorizations: true);
            if (unauthorized.Count == 0)
            {
                LeaseState lease = ReadLease(out _);
                if (lease is LeaseState.Expired or LeaseState.Invalid)
                    TryDelete(InstallerPaths.PanicLeasePath);
                return true;
            }

            InstallerLog.Write($"NETWORK_FAILSAFE unauthorized isolation detected: {string.Join(", ", unauthorized)}");
            bool removed = RemoveRules(unauthorized, "failsafe-unauthorized-or-expired");
            if (ReadLease(out _) != LeaseState.Active)
                TryDelete(InstallerPaths.PanicLeasePath);
            return removed;
        }

        private static void TryDelete(string path)
        {
            try
            {
                if (File.Exists(path))
                    File.Delete(path);
            }
            catch (Exception ex)
            {
                InstallerLog.Write($"Could not delete {path}: {ex.Message}");
            }
        }

        /// <summary>
        /// Exports the full Windows Firewall policy before BastionOps changes
        /// anything, so an administrator always has a known-good restore point
        /// (netsh advfirewall import). Keeps the five most recent exports.
        /// </summary>
        public static string BackupFirewallPolicy()
        {
            Directory.CreateDirectory(InstallerPaths.BackupDirectory);
            string path = Path.Combine(
                InstallerPaths.BackupDirectory,
                $"firewall-before-install-{DateTime.UtcNow:yyyyMMdd-HHmmss}.wfw");
            ProcessOutcome outcome = ProcessTools.Run(
                InstallerPaths.SystemTool("netsh.exe"),
                new[] { "advfirewall", "export", path },
                60_000);
            if (outcome.TimedOut || outcome.ExitCode != 0 || !File.Exists(path))
            {
                InstallerLog.Write($"Firewall policy backup failed (non-blocking): {outcome.Output.Trim()}");
                return null;
            }

            foreach (FileInfo old in new DirectoryInfo(InstallerPaths.BackupDirectory)
                .GetFiles("firewall-before-install-*.wfw")
                .OrderByDescending(file => file.CreationTimeUtc)
                .Skip(5))
            {
                try { old.Delete(); } catch { }
            }

            InstallerLog.Write($"Firewall policy exported to {path}");
            return path;
        }
    }

    /// <summary>
    /// Scheduled task that runs the network failsafe as SYSTEM at boot (after
    /// two minutes) and every 15 minutes. It only ever removes unauthorized
    /// BastionOps isolation rules; it never adds rules or changes other policy.
    /// </summary>
    internal static class FailsafeTask
    {
        public static void Register(string maintenanceExecutable)
        {
            string command = SecurityElement.Escape(maintenanceExecutable);
            string xml = $@"<?xml version=""1.0"" encoding=""UTF-16""?>
<Task version=""1.2"" xmlns=""http://schemas.microsoft.com/windows/2004/02/mit/task"">
  <RegistrationInfo>
    <Author>Straton Defense &amp; Security S.A.C.</Author>
    <Description>BastionOps network failsafe: removes expired or unauthorized BastionOps isolation rules so a workstation is never left offline.</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
      <Delay>PT2M</Delay>
    </BootTrigger>
    <TimeTrigger>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <Repetition>
        <Interval>PT15M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id=""Author"">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context=""Author"">
    <Exec>
      <Command>""{command}""</Command>
      <Arguments>--network-failsafe --quiet</Arguments>
    </Exec>
  </Actions>
</Task>";

            Directory.CreateDirectory(InstallerPaths.StateDirectory);
            string xmlPath = Path.Combine(InstallerPaths.StateDirectory, $"failsafe-task-{Guid.NewGuid():N}.xml");
            try
            {
                File.WriteAllText(xmlPath, xml, Encoding.Unicode);
                ProcessTools.RunChecked(
                    InstallerPaths.SystemTool("schtasks.exe"),
                    new[] { "/Create", "/TN", InstallerPaths.FailsafeTaskName, "/XML", xmlPath, "/F" });
                InstallerLog.Write("Network failsafe task registered");
            }
            finally
            {
                try { File.Delete(xmlPath); } catch { }
            }
        }

        public static void Remove()
        {
            try
            {
                ProcessTools.Run(
                    InstallerPaths.SystemTool("schtasks.exe"),
                    new[] { "/Delete", "/TN", InstallerPaths.FailsafeTaskName, "/F" });
            }
            catch (Exception ex)
            {
                InstallerLog.Write($"Failsafe task removal warning: {ex.Message}");
            }
        }
    }

    /// <summary>Conditions checked before anything on the machine is changed.</summary>
    internal static class Preflight
    {
        private const long RequiredFreeBytes = 1L * 1024 * 1024 * 1024;

        /// <summary>Returns blocking problems (empty = can install) and logs warnings.</summary>
        public static List<string> Check()
        {
            var problems = new List<string>();

            if (!Environment.Is64BitOperatingSystem)
                problems.Add("BastionOps requiere Windows de 64 bits.");

            Version version = Environment.OSVersion.Version;
            if (version.Major < 10 || (version.Major == 10 && version.Build < 17763))
                problems.Add($"Se requiere Windows 10 versión 1809 (compilación 17763) o superior. Detectado: {version}.");

            if (SystemInformation.BootMode != BootMode.Normal)
                problems.Add("Windows está en Modo seguro. Instale en un arranque normal (la recuperación de red sí funciona en Modo seguro).");

            try
            {
                string root = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
                long free = new DriveInfo(root).AvailableFreeSpace;
                if (free < RequiredFreeBytes)
                    problems.Add($"Espacio insuficiente en {root}: se necesita 1 GB libre.");
            }
            catch (Exception ex)
            {
                InstallerLog.Write($"Disk space check skipped: {ex.Message}");
            }

            if (Assembly.GetExecutingAssembly().GetManifestResourceInfo(PayloadIntegrity.DaemonResourceName) is null &&
                !File.Exists(Path.Combine(AppContext.BaseDirectory, InstallerPaths.DaemonExecutableName)))
            {
                problems.Add("El instalador está incompleto: no contiene el agente de BastionOps.");
            }

            try
            {
                using RegistryKey sessionManager = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager");
                if (sessionManager?.GetValue("PendingFileRenameOperations") is not null)
                    InstallerLog.Write("Warning: Windows has a pending reboot (PendingFileRenameOperations).");
            }
            catch
            {
                // Informational only.
            }

            foreach (string problem in problems)
                InstallerLog.Write($"PREFLIGHT_BLOCKED {problem}");
            return problems;
        }
    }

    internal enum SignatureState { Valid, Unsigned, Invalid }

    /// <summary>
    /// Payload and publisher integrity. The agent's SHA-256 is computed at
    /// build time and embedded next to it; the extracted file is verified
    /// before it replaces anything and again after it is in place.
    /// Authenticode is checked with WinVerifyTrust; a signature that exists
    /// but does not verify always blocks the installation. Unsigned builds
    /// are blocked only in release builds (REQUIRE_SIGNATURE).
    /// </summary>
    internal static class PayloadIntegrity
    {
        public const string DaemonResourceName = "CdsInstaller.CapabilityDenialSystem.exe";
        public const string DaemonHashResourceName = "CdsInstaller.CapabilityDenialSystem.sha256";

#if REQUIRE_SIGNATURE
        public const bool SignatureRequired = true;
#else
        public const bool SignatureRequired = false;
#endif

        public static string ExpectedDaemonHash()
        {
            using Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(DaemonHashResourceName);
            if (stream is null)
                return null;
            using var reader = new StreamReader(stream);
            string text = reader.ReadToEnd().Trim();
            string hash = text.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
            return hash?.ToLowerInvariant();
        }

        public static string FileSha256(string path)
        {
            using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }

        public static void VerifyDaemon(string path, bool embeddedPayload)
        {
            string expected = ExpectedDaemonHash();
            if (expected is null)
            {
                if (embeddedPayload)
                    throw new SecurityException("El instalador no contiene la huella SHA-256 del agente; no se puede verificar su integridad.");
                InstallerLog.Write("Developer build: adjacent agent without embedded hash (integrity not verified).");
                return;
            }

            string actual = FileSha256(path);
            if (!string.Equals(expected, actual, StringComparison.OrdinalIgnoreCase))
            {
                InstallerLog.Write($"INTEGRITY_FAILURE expected={expected} actual={actual} path={path}");
                throw new SecurityException("La huella SHA-256 del agente no coincide. El instalador o el archivo extraído fue alterado; la instalación se detuvo.");
            }
            InstallerLog.Write($"Agent integrity verified sha256={actual}");
        }

        public const string FailsafeResourceName = "CdsInstaller.bastionops-failsafe.exe";
        public const string FailsafeHashResourceName = "CdsInstaller.bastionops-failsafe.sha256";

        /// <summary>
        /// Extracts the native (Rust) network failsafe next to the agent and
        /// verifies its SHA-256 before and after it is in place. Returns null
        /// when this build does not embed it (the scheduled task then falls
        /// back to the installer's own --network-failsafe).
        /// </summary>
        public static string InstallFailsafe(string installDirectory)
        {
            Assembly assembly = Assembly.GetExecutingAssembly();
            using Stream resource = assembly.GetManifestResourceStream(FailsafeResourceName);
            if (resource is null)
            {
                InstallerLog.Write("Native failsafe not embedded in this build; using the installer failsafe.");
                return null;
            }

            string expected;
            using (Stream hashStream = assembly.GetManifestResourceStream(FailsafeHashResourceName))
            {
                if (hashStream is null)
                    throw new SecurityException("El instalador no contiene la huella SHA-256 de la red de seguridad.");
                using var reader = new StreamReader(hashStream);
                expected = reader.ReadToEnd().Trim().Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)[0].ToLowerInvariant();
            }

            string destination = Path.Combine(installDirectory, InstallerPaths.FailsafeExecutableName);
            string staging = destination + ".staging-" + Guid.NewGuid().ToString("N");
            try
            {
                using (FileStream output = new(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    resource.CopyTo(output);
                    output.Flush(true);
                }
                if (!string.Equals(FileSha256(staging), expected, StringComparison.OrdinalIgnoreCase))
                    throw new SecurityException("La huella SHA-256 de la red de seguridad no coincide; la instalación se detuvo.");
                File.Move(staging, destination, overwrite: true);
                if (!string.Equals(FileSha256(destination), expected, StringComparison.OrdinalIgnoreCase))
                    throw new SecurityException("La red de seguridad instalada no coincide con la huella esperada.");
                EnforcePublisher(destination, "la red de seguridad");
                InstallerLog.Write($"Native failsafe installed sha256={expected}");
                return destination;
            }
            finally
            {
                try { if (File.Exists(staging)) File.Delete(staging); } catch { }
            }
        }

        public static void EnforcePublisher(string path, string label)
        {
            SignatureState state = CheckSignature(path);
            InstallerLog.Write($"Authenticode {label}: {state}");
            if (state == SignatureState.Invalid)
                throw new SecurityException($"La firma digital de {label} no es válida. Archivo alterado o certificado no confiable.");
            if (state == SignatureState.Unsigned && SignatureRequired)
                throw new SecurityException($"{label} no está firmado digitalmente. Las versiones de producción deben estar firmadas.");
        }

        private const uint WTD_UI_NONE = 2;
        private const uint WTD_REVOKE_NONE = 0;
        private const uint WTD_CHOICE_FILE = 1;
        private const uint WTD_STATEACTION_VERIFY = 1;
        private const uint WTD_STATEACTION_CLOSE = 2;
        private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;
        private const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
        private const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
        private const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);
        private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WintrustFileInfo
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WintrustData
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, IntPtr data);

        public static SignatureState CheckSignature(string path)
        {
            IntPtr filePtr = IntPtr.Zero;
            IntPtr dataPtr = IntPtr.Zero;
            try
            {
                var fileInfo = new WintrustFileInfo
                {
                    cbStruct = (uint)Marshal.SizeOf<WintrustFileInfo>(),
                    pcwszFilePath = path
                };
                filePtr = Marshal.AllocHGlobal(Marshal.SizeOf<WintrustFileInfo>());
                Marshal.StructureToPtr(fileInfo, filePtr, false);

                var data = new WintrustData
                {
                    cbStruct = (uint)Marshal.SizeOf<WintrustData>(),
                    dwUIChoice = WTD_UI_NONE,
                    // Offline-friendly: isolated or air-gapped hosts must still
                    // be able to verify. Revocation is checked at signing time.
                    fdwRevocationChecks = WTD_REVOKE_NONE,
                    dwUnionChoice = WTD_CHOICE_FILE,
                    pFile = filePtr,
                    dwStateAction = WTD_STATEACTION_VERIFY,
                    dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL
                };
                dataPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WintrustData>());
                Marshal.StructureToPtr(data, dataPtr, false);

                Guid action = GenericVerifyV2;
                int result = WinVerifyTrust(IntPtr.Zero, ref action, dataPtr);

                data = Marshal.PtrToStructure<WintrustData>(dataPtr);
                data.dwStateAction = WTD_STATEACTION_CLOSE;
                Marshal.StructureToPtr(data, dataPtr, true);
                WinVerifyTrust(IntPtr.Zero, ref action, dataPtr);

                if (result == 0)
                    return SignatureState.Valid;
                if (result is TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN)
                    return SignatureState.Unsigned;
                InstallerLog.Write($"WinVerifyTrust {path} returned 0x{result:X8}");
                return SignatureState.Invalid;
            }
            catch (Exception ex)
            {
                InstallerLog.Write($"Signature check error for {path}: {ex.Message}");
                return SignatureState.Invalid;
            }
            finally
            {
                if (dataPtr != IntPtr.Zero)
                {
                    Marshal.DestroyStructure<WintrustData>(dataPtr);
                    Marshal.FreeHGlobal(dataPtr);
                }
                if (filePtr != IntPtr.Zero)
                {
                    Marshal.DestroyStructure<WintrustFileInfo>(filePtr);
                    Marshal.FreeHGlobal(filePtr);
                }
            }
        }
    }
}
