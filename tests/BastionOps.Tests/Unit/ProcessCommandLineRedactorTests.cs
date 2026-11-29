using CapabilityDenialSystem;

namespace BastionOps.Tests.Unit;

public sealed class ProcessCommandLineRedactorTests
{
    [Fact]
    public void Redact_RemovesCommonSecretArguments()
    {
        string result = ProcessCommandLineRedactor.Redact(
            "tool.exe --user alice --password=super-secret token=abc123 cookie=session-value");

        Assert.Contains("password=<redacted>", result);
        Assert.Contains("token=<redacted>", result);
        Assert.Contains("cookie=<redacted>", result);
        Assert.DoesNotContain("super-secret", result);
        Assert.DoesNotContain("abc123", result);
        Assert.DoesNotContain("session-value", result);
    }
}
