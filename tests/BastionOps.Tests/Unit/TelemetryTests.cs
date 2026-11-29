using System;
using System.IO;
using CapabilityDenialSystem;

namespace BastionOps.Tests.Unit;

public sealed class TelemetryTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"bastionops_telemetry_{Guid.NewGuid()}");

    public void Dispose()
    {
        TelemetryStore.Initialize(ConfigurationPaths.TelemetryDirectory, false, 1, 1);
        try { Directory.Delete(_directory, true); } catch { }
    }

    [Fact]
    public void PublishAndSummarize_ProducesStructuredBoundedEvents()
    {
        TelemetryStore.Initialize(_directory, true, 1, 1);
        TelemetryStore.Publish("THREAT", "TelemetryTest", "line one\nline two");

        TelemetrySummary summary = TelemetryStore.Summarize(TimeSpan.FromHours(1));

        Assert.Equal(1, summary.total_events);
        Assert.Equal(1, summary.by_severity["THREAT"]);
        Assert.Equal(1, summary.by_source["TelemetryTest"]);
        string telemetryFile = Assert.Single(Directory.GetFiles(_directory, "events-*.jsonl"));
        Assert.DoesNotContain("\nline two", File.ReadAllText(telemetryFile));
    }
}
