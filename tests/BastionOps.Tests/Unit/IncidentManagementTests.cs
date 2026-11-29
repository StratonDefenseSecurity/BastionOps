using System;
using CapabilityDenialSystem;

namespace BastionOps.Tests.Unit;

public sealed class IncidentManagementTests : IDisposable
{
    public IncidentManagementTests()
    {
        TelemetryStore.Initialize(ConfigurationPaths.TelemetryDirectory, false, 1, 1);
    }

    public void Dispose()
    {
        TelemetryStore.Initialize(ConfigurationPaths.TelemetryDirectory, false, 1, 1);
    }

    [Fact]
    public void AlertingSignalsMergeIntoOneIncidentWithinWindow()
    {
        var manager = new IncidentManager(TimeSpan.FromMinutes(10));
        var assessment = new RiskAssessment
        {
            Score = 12,
            Confidence = 0.9,
            Verdict = "HIGH_CONFIDENCE",
            ShouldAlert = true,
            Tactics = new[] { "EXECUTION", "COMMAND_CONTROL" },
            Factors = new[] { "execution-plus-command-control" }
        };
        DateTime now = DateTime.UtcNow;

        IncidentRecord first = manager.Observe(
            new SecurityObservation(now, "WARNING", "Test", "first signal"), assessment);
        IncidentRecord second = manager.Observe(
            new SecurityObservation(now.AddMinutes(1), "THREAT", "Test", "second signal"), assessment);

        Assert.Equal(first.incident_id, second.incident_id);
        Assert.Equal(2, second.event_count);
    }

    [Fact]
    public void NonAlertingAssessmentDoesNotCreateIncident()
    {
        var manager = new IncidentManager();
        IncidentRecord incident = manager.Observe(
            new SecurityObservation(DateTime.UtcNow, "INFO", "Test", "benign"),
            new RiskAssessment { ShouldAlert = false });

        Assert.Null(incident);
        Assert.Empty(manager.Snapshot());
    }
}
