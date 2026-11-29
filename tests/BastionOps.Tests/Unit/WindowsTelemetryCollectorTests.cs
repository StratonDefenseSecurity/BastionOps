using CapabilityDenialSystem;

namespace BastionOps.Tests.Unit;

public sealed class WindowsTelemetryCollectorTests
{
    [Fact]
    public void ProcessCollector_DisabledStartStopIsSideEffectFree()
    {
        using var collector = new WindowsProcessTelemetryCollector(new ProcessTelemetryConfig { enabled = false });
        collector.Start();
        collector.Stop();
    }

    [Fact]
    public void EventCollector_DisabledStartStopIsSideEffectFree()
    {
        using var collector = new WindowsEventTelemetryCollector(new WindowsEventTelemetryConfig { enabled = false });
        collector.Start();
        collector.Stop();
    }
}
