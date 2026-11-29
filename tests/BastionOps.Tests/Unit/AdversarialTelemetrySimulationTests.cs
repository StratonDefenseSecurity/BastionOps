using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using CapabilityDenialSystem;

namespace BastionOps.Tests.Unit;

public sealed class AdversarialTelemetrySimulationTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"bastionops_integrity_{Guid.NewGuid()}");

    public void Dispose()
    {
        TelemetryStore.Initialize(ConfigurationPaths.TelemetryDirectory, false, 1, 1);
        SensorHealthRegistry.Reset();
        try { Directory.Delete(_directory, true); } catch { }
    }

    [Fact]
    public void TamperingWithMiddleEvent_IsDetectedByChain()
    {
        TelemetryStore.Initialize(_directory, true, 1, 1);
        TelemetryStore.Publish("AUDIT", "Simulation", "first");
        TelemetryStore.Publish("WARNING", "Simulation", "second");
        TelemetryStore.Publish("THREAT", "Simulation", "third");

        string file = Assert.Single(Directory.GetFiles(_directory, "events-*.jsonl"));
        List<TelemetryEvent> events = File.ReadLines(file)
            .Select(line => JsonSerializer.Deserialize<TelemetryEvent>(line)!)
            .ToList();
        events[1].message = "second event silently altered";
        File.WriteAllLines(file, events.Select(item => JsonSerializer.Serialize(item)));

        TelemetryIntegrityReport report = TelemetryStore.VerifyIntegrity(TimeSpan.FromDays(1));

        Assert.False(report.IsHealthy);
        Assert.True(report.ChainBreaks > 0);
    }

    [Fact]
    public void DeletingMiddleEvent_IsDetectedBySequenceGap()
    {
        TelemetryStore.Initialize(_directory, true, 1, 1);
        TelemetryStore.Publish("AUDIT", "Simulation", "first");
        TelemetryStore.Publish("AUDIT", "Simulation", "second");
        TelemetryStore.Publish("AUDIT", "Simulation", "third");

        string file = Assert.Single(Directory.GetFiles(_directory, "events-*.jsonl"));
        string[] lines = File.ReadAllLines(file);
        File.WriteAllLines(file, new[] { lines[0], lines[2] });

        TelemetryIntegrityReport report = TelemetryStore.VerifyIntegrity(TimeSpan.FromDays(1));

        Assert.False(report.IsHealthy);
        Assert.Contains(report.Issues, issue => issue.Contains("mismatch", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void RawSuspiciousEvents_DoNotTrainAdaptiveMemory()
    {
        var memory = new AdaptiveBehaviorMemory();
        var vector = new AdaptiveFeatureVector(new Dictionary<string, double>
        {
            [AdaptiveFeatureVector.Injection] = 1,
            [AdaptiveFeatureVector.CommandControl] = 1
        });

        AdaptivePrediction before = memory.Predict(vector);
        _ = new BehavioralRiskEngine().Observe(new SecurityObservation(
            DateTime.UtcNow, "THREAT", "Simulation", "remote thread injection plus suspicious network connection"));
        AdaptivePrediction after = memory.Predict(vector);

        Assert.False(memory.HasLearned);
        Assert.Equal(before.Score, after.Score);
    }

    [Fact]
    public void ExplicitFeedbackLearnsButIsBoundedAndRateLimited()
    {
        var memory = new AdaptiveBehaviorMemory();
        var vector = new AdaptiveFeatureVector(new Dictionary<string, double>
        {
            [AdaptiveFeatureVector.Injection] = 1,
            [AdaptiveFeatureVector.CommandControl] = 1
        });

        string feedbackId = Guid.NewGuid().ToString("N");
        AdaptiveLearningResult first = memory.Learn(vector, true, feedbackId, true, true);
        Assert.True(first.Accepted);
        Assert.True(memory.Predict(vector).Score > 0.5);

        AdaptiveLearningResult duplicate = memory.Learn(vector, true, feedbackId, true, true);
        Assert.False(duplicate.Accepted);

        AdaptiveLearningResult last = first;
        for (int i = 0; i < 20; i++)
            last = memory.Learn(vector, true, Guid.NewGuid().ToString("N"), true, true);
        Assert.False(last.Accepted);
        Assert.Contains("rate-limit", last.Reason, StringComparison.Ordinal);
        Assert.True(memory.Predict(vector).Score < 1.0);
    }

    [Fact]
    public void UnhealthyTelemetryFreezesLearning()
    {
        var memory = new AdaptiveBehaviorMemory();
        var vector = new AdaptiveFeatureVector(new Dictionary<string, double>
        {
            [AdaptiveFeatureVector.DefenseEvasion] = 1
        });

        AdaptiveLearningResult result = memory.Learn(vector, true, Guid.NewGuid().ToString("N"), false, true);

        Assert.False(result.Accepted);
        Assert.Contains("integrity", result.Reason, StringComparison.Ordinal);
        Assert.True(memory.Predict(vector).LearningFrozen);
        Assert.False(memory.HasLearned);
    }

    [Fact]
    public void ProtectedMemorySnapshot_SurvivesReload()
    {
        string path = Path.Combine(_directory, "state", "adaptive-memory.dpapi");
        var source = new AdaptiveBehaviorMemory();
        var vector = new AdaptiveFeatureVector(new Dictionary<string, double>
        {
            [AdaptiveFeatureVector.Execution] = 1,
            [AdaptiveFeatureVector.DefenseEvasion] = 1
        });
        Assert.True(source.Learn(vector, true, Guid.NewGuid().ToString("N"), true, true).Accepted);
        Assert.True(source.SaveProtected(path));

        var restored = new AdaptiveBehaviorMemory();

        Assert.True(restored.TryLoadProtected(path));
        Assert.True(restored.HasLearned);
        Assert.True(restored.Predict(vector).Score > 0.5);
    }

    [Fact]
    public void SensorFailureIsVisibleAsDegraded()
    {
        SensorHealthRegistry.Register("simulation-sensor");
        SensorHealthRegistry.MarkFailure("simulation-sensor", new InvalidOperationException("simulated watcher failure"));

        SensorHealthReport report = SensorHealthRegistry.Snapshot();

        Assert.False(report.IsHealthy);
        SensorHealthRecord sensor = Assert.Single(report.Sensors.Where(x => x.Name == "simulation-sensor"));
        Assert.Equal("DEGRADED", sensor.State);
    }
}
