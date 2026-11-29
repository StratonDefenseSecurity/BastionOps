using CapabilityDenialSystem;

namespace BastionOps.Tests.Unit;

public sealed class RemoteTelemetryForwarderTests
{
    [Fact]
    public void RemoteEndpointRequiresHttpsByDefault()
    {
        bool valid = RemoteTelemetryForwarder.TryValidateEndpoint("http://collector.example.test/api/v1/telemetry", false, out string reason);

        Assert.False(valid);
        Assert.Contains("HTTPS", reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void LoopbackHttpRequiresExplicitOptIn()
    {
        Assert.False(RemoteTelemetryForwarder.TryValidateEndpoint("http://127.0.0.1:8787/api/v1/telemetry", false, out _));
        Assert.True(RemoteTelemetryForwarder.TryValidateEndpoint("http://127.0.0.1:8787/api/v1/telemetry", true, out _));
    }

    [Fact]
    public void RemoteEndpointRejectsUserInfo()
    {
        bool valid = RemoteTelemetryForwarder.TryValidateEndpoint("https://user:password@collector.example.test/api", false, out string reason);

        Assert.False(valid);
        Assert.Contains("userinfo", reason, StringComparison.OrdinalIgnoreCase);
    }
}
