using CapabilityDenialSystem;

namespace BastionOps.Tests.Unit;

public sealed class EnterpriseSecurityTests
{
    [Fact]
    public void EvaluatorEscalatesBinaryAndTelemetryTamperingToCritical()
    {
        DefenseImpairmentAssessment assessment = DefenseImpairmentEvaluator.Evaluate(new DefenseImpairmentInput
        {
            binary_hash_mismatch = true,
            telemetry_integrity_failed = true
        });

        Assert.True(assessment.IsImpaired);
        Assert.Equal("CRITICAL", assessment.Severity);
        Assert.Contains("agent-binary-hash-mismatch", assessment.Signals);
        Assert.Contains("telemetry-integrity-failed", assessment.Signals);
    }

    [Fact]
    public void EvaluatorTreatsSensorDegradationAsHighWithoutInventingCriticalEvidence()
    {
        DefenseImpairmentAssessment assessment = DefenseImpairmentEvaluator.Evaluate(new DefenseImpairmentInput
        {
            sensor_health_degraded = true,
            event_log_not_running = true
        });

        Assert.True(assessment.IsImpaired);
        Assert.Equal("HIGH", assessment.Severity);
        Assert.DoesNotContain("agent-binary-hash-mismatch", assessment.Signals);
    }

    [Fact]
    public void EvaluatorReportsHealthyPostureWhenNoImpairmentSignalExists()
    {
        DefenseImpairmentAssessment assessment = DefenseImpairmentEvaluator.Evaluate(new DefenseImpairmentInput());

        Assert.False(assessment.IsImpaired);
        Assert.Equal("INFO", assessment.Severity);
        Assert.Empty(assessment.Signals);
    }
}
