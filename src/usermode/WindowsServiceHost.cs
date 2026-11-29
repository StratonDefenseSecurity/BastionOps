using System;
using System.IO;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;

namespace CapabilityDenialSystem
{
    /// <summary>
    /// Native Windows Service lifetime. The service controller owns process
    /// lifetime; the daemon owns protection-engine lifetime. Keeping these
    /// responsibilities separate makes boot, stop, and SCM recovery idempotent.
    /// </summary>
    public sealed class BastionOpsWindowsService : ServiceBase
    {
        private CdsDaemon _daemon;
        private int _stopping;

        public BastionOpsWindowsService()
        {
            ServiceName = "CDSDaemon";
            CanStop = true;
            CanShutdown = true;
            AutoLog = false;
        }

        protected override void OnStart(string[] args)
        {
            try
            {
                // SCM normally gives OnStart about 30 seconds. WMI and Event Log
                // providers can be slow during a cold boot, so reserve two extra
                // intervals and let the installer wait for the real state.
                RequestAdditionalTime(120_000);

                // Load the protected configuration before bootstrap emits any
                // telemetry. The previous order could run hardening and the file
                // watcher with an uninitialized logger, hiding the real startup
                // exception and making SCM report only a timeout.
                _daemon = new CdsDaemon();
                BastionOpsBootstrap.Initialize();
                _daemon.Start();
                CdsLogger.Info("BastionOps Windows Service started successfully", "WindowsService");
            }
            catch (Exception ex)
            {
                StartupDiagnostics.Record("Windows service start failed", ex);
                CdsLogger.Error($"Windows Service start failed: {ex.Message}", "WindowsService");
                StopCore();
                throw;
            }
        }

        protected override void OnStop() => StopCore();

        protected override void OnShutdown()
        {
            StopCore();
            base.OnShutdown();
        }

        private void StopCore()
        {
            if (Interlocked.Exchange(ref _stopping, 1) == 1)
                return;

            try
            {
                _daemon?.Stop();
            }
            catch (Exception ex)
            {
                CdsLogger.Error($"Windows Service stop failed: {ex.Message}", "WindowsService");
            }
            finally
            {
                BastionOpsBootstrap.Stop();
            }
        }
    }

    public static class BastionOpsBootstrap
    {
        private static int _initialized;

        public static void Initialize()
        {
            if (Interlocked.Exchange(ref _initialized, 1) == 1)
                return;

            SecurityEnforcer.EnforceSecurity();
            ConfigurationProtector.ProtectConfiguration();
            FileIntegrityMonitor.StartMonitoring();
        }

        public static void Stop()
        {
            FileIntegrityMonitor.StopMonitoring();
        }
    }
}
