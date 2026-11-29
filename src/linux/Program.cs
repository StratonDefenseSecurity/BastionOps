using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using CapabilityDenialSystem;

[assembly: System.Runtime.Versioning.SupportedOSPlatform("linux")]

namespace BastionOps.Linux
{
    internal static class Program
    {
        private const int ExitOk = 0;
        private const int ExitError = 1;
        private const int ExitUsage = 2;
        private const int ExitNeedsRoot = 4;

        private const string Usage = @"BastionOps para Linux

Uso: bastionops <comando> [opciones]

  status                    Estado del servicio, aislamiento, sensores e incidentes
  incidents [--hours N]     Incidentes de las últimas N horas (por defecto 24)
  integrity                 Verifica la cadena de integridad de la telemetría
  isolate [--hours N]       Aísla el equipo (por defecto 2 h, máximo 24 h; vence solo)
          [--allow IP]...   Direcciones que siguen accesibles (p. ej. el SOC)
  restore-network           Retira el aislamiento de BastionOps de inmediato
  network-failsafe          Retira aislamientos vencidos (lo usa el temporizador)
  service                   Ejecuta el agente (lo usa systemd)
  version                   Versión

Configuración: /etc/bastionops/config.json   Registros: /var/log/bastionops
Recuperación de emergencia (como root): bastionops restore-network
  o bien: nft delete table inet bastionops_isolation";

        private static int Main(string[] args)
        {
            if (!OperatingSystem.IsLinux())
            {
                Console.Error.WriteLine("Este binario es para Linux. En Windows use BastionOps-Setup.exe.");
                return ExitUsage;
            }

            string command = args.Length > 0 ? args[0].ToLowerInvariant() : "help";
            try
            {
                return command switch
                {
                    "service" => RunService(),
                    "status" => Status(),
                    "incidents" => Incidents(args),
                    "integrity" => Integrity(),
                    "isolate" => Isolate(args),
                    "restore-network" => RestoreNetwork(),
                    "network-failsafe" => NetworkFailsafe(),
                    "version" or "--version" or "-v" => Version(),
                    "help" or "--help" or "-h" => Help(ExitOk),
                    _ => Help(ExitUsage)
                };
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Error: {ex.Message}");
                StartupDiagnostics.Record($"command {command}", ex);
                return ExitError;
            }
        }

        private static int Help(int code)
        {
            (code == ExitOk ? Console.Out : Console.Error).WriteLine(Usage);
            return code;
        }

        private static int Version()
        {
            Console.WriteLine($"bastionops {typeof(Program).Assembly.GetName().Version?.ToString(3)} linux-x64");
            return ExitOk;
        }

        private static bool RequireRoot()
        {
            if (Environment.IsPrivilegedProcess)
                return true;
            Console.Error.WriteLine("Este comando requiere root: use sudo.");
            return false;
        }

        private static LinuxConfig Bootstrap(bool forService)
        {
            CdsLogger.Initialize(null, enabled: true);
            LinuxConfig config = LinuxConfig.Load();
            TelemetryStore.Initialize(
                ConfigurationPaths.TelemetryDirectory,
                config.telemetry.enabled,
                config.telemetry.max_file_size_mb,
                config.telemetry.retention_days,
                config.telemetry.durable_critical_writes);
            if (forService)
                CdsLogger.ConfigureBehavioralDetection(config.behavioral_detection);
            return config;
        }

        private static int RunService()
        {
            if (!RequireRoot())
                return ExitNeedsRoot;
            StartupDiagnostics.InstallGlobalHandlers();
            LinuxConfig config = Bootstrap(forService: true);

            using var stop = new CancellationTokenSource();
            void OnSignal(PosixSignalContext context)
            {
                context.Cancel = true;
                stop.Cancel();
            }
            using PosixSignalRegistration term = PosixSignalRegistration.Create(PosixSignal.SIGTERM, OnSignal);
            using PosixSignalRegistration interrupt = PosixSignalRegistration.Create(PosixSignal.SIGINT, OnSignal);
            return new LinuxAgent(config).Run(stop.Token);
        }

        private static int Status()
        {
            ProcessExecutionResult service = SafeProcessRunner.Run(
                "/usr/bin/systemctl", new[] { "is-active", "bastionops.service" }, TimeSpan.FromSeconds(10));
            Console.WriteLine($"Servicio:    {(service.StandardOutput ?? "desconocido").Trim()}");

            bool isolated = LinuxIsolation.IsActive();
            IsolationLeaseState lease = IsolationLease.Read(out DateTime expiresUtc);
            Console.WriteLine(isolated
                ? $"Red:         AISLADA (plazo: {lease}{(lease == IsolationLeaseState.Active ? $", vence {expiresUtc.ToLocalTime():yyyy-MM-dd HH:mm}" : string.Empty)})"
                : "Red:         disponible");

            if (!Environment.IsPrivilegedProcess)
            {
                Console.WriteLine("(Ejecute con sudo para ver sensores e incidentes.)");
                return ExitOk;
            }

            Bootstrap(forService: false);
            Console.WriteLine($"Sensores:    {SensorHealthRegistry.Snapshot().ToDisplayString()}");
            Console.WriteLine($"Telemetría:  {TelemetryStore.Summarize(TimeSpan.FromHours(24)).ToDisplayString()}");
            return ExitOk;
        }

        private static int Incidents(string[] args)
        {
            if (!RequireRoot())
                return ExitNeedsRoot;
            Bootstrap(forService: false);
            double hours = ReadDouble(args, "--hours", 24);
            IReadOnlyList<IncidentRecord> incidents = TelemetryStore.ReadRecentIncidents(TimeSpan.FromHours(hours));
            if (incidents.Count == 0)
                Console.WriteLine($"Sin incidentes en las últimas {hours:0.#} h.");
            foreach (IncidentRecord incident in incidents)
                Console.WriteLine(incident.ToDisplayString());
            return ExitOk;
        }

        private static int Integrity()
        {
            if (!RequireRoot())
                return ExitNeedsRoot;
            Bootstrap(forService: false);
            TelemetryIntegrityReport report = TelemetryStore.VerifyIntegrity(TimeSpan.FromDays(1));
            Console.WriteLine(report.ToDisplayString());
            return ExitOk;
        }

        private static int Isolate(string[] args)
        {
            if (!RequireRoot())
                return ExitNeedsRoot;
            LinuxConfig config = Bootstrap(forService: false);
            double hours = ReadDouble(args, "--hours", IsolationLease.DefaultDuration.TotalHours);
            List<string> allow = new(config.isolation_allow_addresses);
            for (int i = 1; i < args.Length - 1; i++)
            {
                if (args[i] == "--allow")
                    allow.Add(args[i + 1]);
            }

            bool ok = LinuxIsolation.Isolate(TimeSpan.FromHours(hours), allow, out string message);
            (ok ? Console.Out : Console.Error).WriteLine(message);
            if (ok)
                Console.WriteLine("Para retirarlo antes: sudo bastionops restore-network");
            return ok ? ExitOk : ExitError;
        }

        private static int RestoreNetwork()
        {
            if (!RequireRoot())
                return ExitNeedsRoot;
            Bootstrap(forService: false);
            bool clean = LinuxIsolation.Restore("operator-recovery");
            Console.WriteLine(clean
                ? "Red restaurada: no queda ningún bloqueo de BastionOps."
                : "No se pudo confirmar. Ejecute como root: nft delete table inet bastionops_isolation");
            return clean ? ExitOk : ExitError;
        }

        private static int NetworkFailsafe()
        {
            if (!RequireRoot())
                return ExitNeedsRoot;
            Bootstrap(forService: false);
            return LinuxIsolation.EnforceLease("failsafe-timer") ? ExitOk : ExitError;
        }

        private static double ReadDouble(string[] args, string name, double fallback)
        {
            int index = Array.IndexOf(args, name);
            if (index >= 0 && index + 1 < args.Length &&
                double.TryParse(args[index + 1], NumberStyles.Float, CultureInfo.InvariantCulture, out double value) &&
                value > 0)
            {
                return value;
            }
            return fallback;
        }
    }
}
