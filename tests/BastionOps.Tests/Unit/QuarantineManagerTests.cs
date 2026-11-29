using System;
using System.IO;
using CapabilityDenialSystem;

namespace BastionOps.Tests.Unit;

public sealed class QuarantineManagerTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "BastionOps-quarantine-tests", Guid.NewGuid().ToString("N"));

    [Fact]
    public void QuarantineAndRestorePreservesEvidenceAndHash()
    {
        Directory.CreateDirectory(_root);
        string source = Path.Combine(_root, "suspicious-test.bin");
        File.WriteAllText(source, "defensive-test-payload");
        var manager = new QuarantineManager(Path.Combine(_root, "quarantine"));

        QuarantineResult quarantined = manager.QuarantineFile(source, "simulated ransomware fixture", "test");

        Assert.True(quarantined.Success);
        Assert.False(File.Exists(source));
        Assert.Single(manager.List());

        QuarantineResult restored = manager.RestoreFile(quarantined.QuarantineId);

        Assert.True(restored.Success);
        Assert.True(File.Exists(source));
        Assert.Equal("defensive-test-payload", File.ReadAllText(source));
        Assert.Empty(manager.List());
    }

    [Fact]
    public void QuarantineRejectsProtectedRoot()
    {
        Directory.CreateDirectory(_root);
        string protectedFile = Path.Combine(_root, "agent-state.txt");
        File.WriteAllText(protectedFile, "should not be moved");
        var manager = new QuarantineManager(_root);

        QuarantineResult result = manager.QuarantineFile(protectedFile, "test");

        Assert.False(result.Success);
        Assert.True(File.Exists(protectedFile));
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_root)) Directory.Delete(_root, true); } catch { }
    }
}
