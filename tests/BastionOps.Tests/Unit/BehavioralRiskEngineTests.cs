using System;
using CapabilityDenialSystem;

namespace BastionOps.Tests.Unit;

public sealed class BehavioralRiskEngineTests
{
    private static BehavioralRiskEngine CreateEngine() => new(new BehavioralDetectionConfig
    {
        enabled = true,
        window_seconds = 300,
        suspicious_threshold = 6,
        high_confidence_threshold = 10,
        max_events = 64,
        duplicate_suppression_seconds = 15
    });

    [Fact]
    public void SingleBenignEvent_DoesNotAlert()
    {
        BehavioralRiskEngine engine = CreateEngine();

        RiskAssessment assessment = engine.Observe(new SecurityObservation(
            DateTime.UtcNow, "INFO", "CDS", "Protection engine started"));

        Assert.False(assessment.ShouldAlert);
        Assert.Equal("NORMAL", assessment.Verdict);
    }

    [Fact]
    public void ModuleNamesAndLifecycleMessages_AreNotEvidenceByThemselves()
    {
        BehavioralRiskEngine engine = CreateEngine();

        RiskAssessment assessment = engine.Observe(new SecurityObservation(
            DateTime.UtcNow, "INFO", "ProcessInjectionMonitor", "Process Injection Monitor stopped"));

        Assert.Equal("NORMAL", assessment.Verdict);
        Assert.Empty(assessment.Tactics);
        Assert.False(assessment.ShouldAlert);
    }

    [Fact]
    public void MultiStageCredentialPersistenceAndNetworkChain_AlertsWithExplainableFactors()
    {
        BehavioralRiskEngine engine = CreateEngine();
        DateTime now = DateTime.UtcNow;

        engine.Observe(new SecurityObservation(now, "WARNING", "BrowserGuard", "Access to browser cookie store detected"));
        engine.Observe(new SecurityObservation(now.AddSeconds(5), "THREAT", "PersistenceMonitor", "Scheduled task created for persistence"));
        RiskAssessment assessment = engine.Observe(new SecurityObservation(now.AddSeconds(10), "WARNING", "NetworkProtection", "Outbound connection to remote endpoint"));

        Assert.True(assessment.ShouldAlert);
        Assert.Contains("CREDENTIAL_ACCESS", assessment.Tactics);
        Assert.Contains("PERSISTENCE", assessment.Tactics);
        Assert.Contains("COMMAND_CONTROL", assessment.Tactics);
        Assert.Contains(assessment.Factors, x => x.Contains("credential-access-plus-persistence", StringComparison.Ordinal));
    }

    [Fact]
    public void RepeatedSameSignal_IsSuppressedWithinCooldown()
    {
        BehavioralRiskEngine engine = CreateEngine();
        DateTime now = DateTime.UtcNow;
        engine.Observe(new SecurityObservation(now, "WARNING", "Injection", "WriteProcessMemory detected"));

        RiskAssessment duplicate = engine.Observe(new SecurityObservation(
            now.AddSeconds(1), "WARNING", "Injection", "WriteProcessMemory detected"));

        Assert.True(duplicate.IsDuplicate);
        Assert.Contains("duplicate-suppressed", duplicate.Factors);
    }

    [Fact]
    public void OldSignalsDecayOutOfWindow()
    {
        BehavioralRiskEngine engine = CreateEngine();
        DateTime now = DateTime.UtcNow;
        engine.Observe(new SecurityObservation(now, "THREAT", "Injection", "Remote thread injection"));

        RiskAssessment assessment = engine.Observe(new SecurityObservation(
            now.AddSeconds(301), "INFO", "CDS", "Heartbeat"));

        Assert.Equal("NORMAL", assessment.Verdict);
        Assert.False(assessment.ShouldAlert);
    }

    [Fact]
    public void SensorBehaviorTagsAndNetworkEventFormAnActionableChain()
    {
        BehavioralRiskEngine engine = CreateEngine();
        DateTime now = DateTime.UtcNow;

        engine.Observe(new SecurityObservation(
            now,
            "WARNING",
            "ProcessTelemetry",
            "Process start behavior=SCRIPT_INTERPRETER,LOLBIN,ENCODED_OR_HIDDEN,USER_WRITABLE_PATH; pid=42; parent=powershell.exe"));
        engine.Observe(new SecurityObservation(
            now.AddSeconds(5),
            "THREAT",
            "PersistenceMonitor",
            "New scheduled task detected: UpdateTask"));
        RiskAssessment assessment = engine.Observe(new SecurityObservation(
            now.AddSeconds(10),
            "THREAT",
            "NetworkProtection",
            "Suspicious network connection detected: PID 42 -> remote endpoint"));

        Assert.True(assessment.ShouldAlert);
        Assert.Contains("EXECUTION", assessment.Tactics);
        Assert.Contains("DEFENSE_EVASION", assessment.Tactics);
        Assert.Contains("PERSISTENCE", assessment.Tactics);
        Assert.Contains("COMMAND_CONTROL", assessment.Tactics);
    }
}
