using System.Reflection;
using CapabilityDenialSystem;

namespace BastionOps.Tests.Unit;

public sealed class AdvancedInjectionMonitorTests
{
    [Fact]
    public void LifecycleMethodsAreAvailableForDaemonOwnership()
    {
        Assert.NotNull(typeof(AdvancedInjectionMonitor).GetMethod("StartMonitoring", BindingFlags.Public | BindingFlags.Static));
        Assert.NotNull(typeof(AdvancedInjectionMonitor).GetMethod("StopMonitoring", BindingFlags.Public | BindingFlags.Static));
    }

    [Fact]
    public void StartStop_DoesNotThrowWhenWmiProviderIsUnavailable()
    {
        AdvancedInjectionMonitor.StartMonitoring();
        AdvancedInjectionMonitor.StopMonitoring();
    }
}
