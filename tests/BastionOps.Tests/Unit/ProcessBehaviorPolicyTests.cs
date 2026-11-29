using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using CapabilityDenialSystem;

namespace BastionOps.Tests.Unit;

public sealed class ProcessBehaviorPolicyTests
{
    [Fact]
    public void CapabilityAllowlistRequiresExactPath()
    {
        var entries = new List<WhitelistEntry>
        {
            new()
            {
                name = "example.exe",
                path = @"C:\Program Files\Example\example.exe"
            }
        };

        Assert.True(ProcessBehaviorPolicy.IsConfiguredExecutablePath(
            @"C:\Program Files\Example\example.exe", entries));
        Assert.False(ProcessBehaviorPolicy.IsConfiguredExecutablePath(
            @"C:\Other\example.exe", entries));
        Assert.False(ProcessBehaviorPolicy.IsConfiguredExecutablePath(
            @"C:\Other\different.exe", entries));
    }

    [Fact]
    public void CapabilityAllowlistRejectsHashMismatch()
    {
        string path = Path.Combine(Path.GetTempPath(), $"bastionops-policy-{Guid.NewGuid():N}.bin");
        try
        {
            File.WriteAllText(path, "trusted content");
            var entries = new List<WhitelistEntry>
            {
                new()
                {
                    path = path,
                    sha256 = new string('0', 64)
                }
            };

            Assert.False(ProcessBehaviorPolicy.IsConfiguredExecutablePath(path, entries));
        }
        finally
        {
            try { File.Delete(path); } catch { }
        }
    }

    [Fact]
    public void CapabilityAllowlistAcceptsMatchingHash()
    {
        string path = Path.Combine(Path.GetTempPath(), $"bastionops-policy-{Guid.NewGuid():N}.bin");
        try
        {
            File.WriteAllText(path, "trusted content");
            string hash;
            using (FileStream stream = File.OpenRead(path))
                hash = Convert.ToHexString(SHA256.HashData(stream));

            var entries = new List<WhitelistEntry>
            {
                new()
                {
                    path = path,
                    sha256 = hash
                }
            };

            Assert.True(ProcessBehaviorPolicy.IsConfiguredExecutablePath(path, entries));
        }
        finally
        {
            try { File.Delete(path); } catch { }
        }
    }
}
