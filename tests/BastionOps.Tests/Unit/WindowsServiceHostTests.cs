using CapabilityDenialSystem;

namespace BastionOps.Tests.Unit;

public sealed class WindowsServiceHostTests
{
    [Fact]
    public void ServiceHost_UsesStableScmIdentityAndSupportsShutdown()
    {
        using var service = new BastionOpsWindowsService();

        Assert.Equal("CDSDaemon", service.ServiceName);
        Assert.True(service.CanStop);
        Assert.True(service.CanShutdown);
        Assert.False(service.AutoLog);
    }
}
