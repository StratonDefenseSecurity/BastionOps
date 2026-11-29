using System;
using System.IO;
using System.Threading.Tasks;

namespace CapabilityDenialSystem
{
    internal static class StartupDiagnostics
    {
        private static readonly object Sync = new();

        public static void InstallGlobalHandlers()
        {
            AppDomain.CurrentDomain.UnhandledException += (_, eventArgs) =>
            {
                Exception exception = eventArgs.ExceptionObject as Exception
                    ?? new Exception(eventArgs.ExceptionObject?.ToString() ?? "Unknown unhandled exception");
                Record("Unhandled process exception", exception);
            };
            TaskScheduler.UnobservedTaskException += (_, eventArgs) =>
            {
                Record("Unobserved task exception", eventArgs.Exception);
                eventArgs.SetObserved();
            };
        }

        public static void Record(string phase, Exception exception)
        {
            string entry = $"[{DateTime.UtcNow:O}] {phase}: {exception}\r\n";
            // On Linux nothing is written to /tmp: a root process appending to
            // a predictable world-writable path is a symlink-attack target.
            string[] paths = OperatingSystem.IsWindows()
                ? new[]
                {
                    Path.Combine(Path.GetTempPath(), "BastionOps-service-startup.log"),
                    Path.Combine(ConfigurationPaths.RootDirectory, "logs", "service-startup.log")
                }
                : new[] { Path.Combine(ConfigurationPaths.LogDirectory, "service-startup.log") };

            lock (Sync)
            {
                foreach (string path in paths)
                {
                    try
                    {
                        string directory = Path.GetDirectoryName(path);
                        if (!string.IsNullOrWhiteSpace(directory))
                            Directory.CreateDirectory(directory);
                        File.AppendAllText(path, entry);
                    }
                    catch
                    {
                        // Diagnostics must never prevent the service from
                        // reporting its original startup failure to SCM.
                    }
                }
            }
        }
    }
}
