using System;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using CapabilityDenialSystem;

namespace BastionOps.Tests.Integration;

public class CdsDaemonIntegrationTests : IDisposable
{
    private readonly string _testDir;
    private readonly string _configPath;
    private readonly string _serviceLikeConfigPath;
    private readonly string _logPath;

    public CdsDaemonIntegrationTests()
    {
        _testDir = Path.Combine(Path.GetTempPath(), $"cds_test_{Guid.NewGuid()}");
        Directory.CreateDirectory(_testDir);

        _configPath = Path.Combine(_testDir, "whitelist.json");
        _serviceLikeConfigPath = Path.Combine(_testDir, "service-like-whitelist.json");
        _logPath = Path.Combine(_testDir, "audit.log");

        var config = new CdsConfiguration
        {
            system_version = "1.0.0-test",
            security_level = "TEST",
            logging = new LoggingConfig { enabled = true, log_path = _logPath },
            process_telemetry = new ProcessTelemetryConfig { enabled = false },
            windows_event_telemetry = new WindowsEventTelemetryConfig { enabled = false, observe_security_process_creation = false },
            whitelisted_processes = new System.Collections.Generic.List<WhitelistEntry>(),
            network_rules = new NetworkRules
            {
                block_all_outbound_by_default = false,
                allow_global_outbound_block = false,
                allowed_dns_resolvers = new System.Collections.Generic.List<string>()
            },
            protection_settings = new ProtectionSettings
            {
                enable_screen_protection = false,
                enable_keylog_protection = false,
                enable_process_injection_protection = false,
                enable_network_protection = false,
                enable_persistence_monitor = false,
                scan_interval_ms = 5000,
                auto_terminate_threats = false
            }
        };

        File.WriteAllText(_configPath, JsonSerializer.Serialize(config));

        config.process_telemetry.enabled = true;
        config.protection_settings.enable_process_injection_protection = true;
        config.protection_settings.enable_persistence_monitor = true;
        config.enterprise_security = new EnterpriseSecurityConfig
        {
            enabled = true,
            tamper_resistance = false,
            verify_telemetry_integrity = false,
            verify_service_health = false,
            alert_on_sensor_degradation = false,
            health_interval_seconds = 30
        };
        File.WriteAllText(_serviceLikeConfigPath, JsonSerializer.Serialize(config));
    }

    public void Dispose()
    {
        try { Directory.Delete(_testDir, true); } catch { }
    }

    [Fact]
    public void Daemon_StartStop_WithServiceLikeSensors_DoesNotThrow()
    {
        string originalDir = Environment.CurrentDirectory;
        try
        {
            Environment.CurrentDirectory = _testDir;
            var daemon = new CdsDaemon(_serviceLikeConfigPath);

            daemon.Start();
            Thread.Sleep(500);
            daemon.Stop();
        }
        finally
        {
            Environment.CurrentDirectory = originalDir;
        }
    }

    [Fact]
    public void Daemon_StartStop_LifecycleWorks()
    {
        string originalDir = Environment.CurrentDirectory;
        try
        {
            Environment.CurrentDirectory = _testDir;
            var daemon = new CdsDaemon(_configPath);

            daemon.Start();
            Thread.Sleep(200);
            daemon.Stop();
        }
        finally
        {
            Environment.CurrentDirectory = originalDir;
        }
    }

    [Fact]
    public void Daemon_MultipleStartCalls_HandledGracefully()
    {
        string originalDir = Environment.CurrentDirectory;
        try
        {
            Environment.CurrentDirectory = _testDir;
            var daemon = new CdsDaemon(_configPath);

            daemon.Start();
            daemon.Start(); // Segunda llamada debería ser ignorada
            Thread.Sleep(100);
            daemon.Stop();
        }
        finally
        {
            Environment.CurrentDirectory = originalDir;
        }
    }

    [Fact]
    public void Daemon_StopWithoutStart_DoesNotThrow()
    {
        string originalDir = Environment.CurrentDirectory;
        try
        {
            Environment.CurrentDirectory = _testDir;
            var daemon = new CdsDaemon(_configPath);

            daemon.Stop();
        }
        finally
        {
            Environment.CurrentDirectory = originalDir;
        }
    }

    [Fact]
    public async Task Daemon_RunAsService_ExitsPromptlyAfterStop()
    {
        string originalDir = Environment.CurrentDirectory;
        try
        {
            Environment.CurrentDirectory = _testDir;
            var daemon = new CdsDaemon(_configPath);
            Task serviceLoop = Task.Run(daemon.RunAsService);

            await Task.Delay(150);
            daemon.Stop();

            Task completed = await Task.WhenAny(serviceLoop, Task.Delay(TimeSpan.FromSeconds(5)));
            Assert.Same(serviceLoop, completed);
        }
        finally
        {
            Environment.CurrentDirectory = originalDir;
        }
    }
}
