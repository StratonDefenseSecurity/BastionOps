using System;
using CapabilityDenialSystem;
using Xunit;

namespace BastionOps.Tests.Unit
{
    /// <summary>
    /// Pure tests of the shared isolation lease (Windows and Linux). No netsh/nft.
    /// </summary>
    public class PanicLeaseTests
    {
        private static readonly DateTime Now = new(2026, 11, 13, 12, 0, 0, DateTimeKind.Utc);

        [Fact]
        public void FutureLeaseWithinMaximum_IsActive()
        {
            string json = $"{{\"expires_utc\":\"{Now.AddHours(2):O}\"}}";
            Assert.Equal(IsolationLeaseState.Active, IsolationLease.Evaluate(json, Now, out _));
        }

        [Fact]
        public void PastLease_IsExpired()
        {
            string json = $"{{\"expires_utc\":\"{Now.AddMinutes(-1):O}\"}}";
            Assert.Equal(IsolationLeaseState.Expired, IsolationLease.Evaluate(json, Now, out _));
        }

        [Fact]
        public void LeaseBeyondMaximum_IsNotHonored()
        {
            string json = $"{{\"expires_utc\":\"{Now.AddDays(7):O}\"}}";
            Assert.Equal(IsolationLeaseState.Invalid, IsolationLease.Evaluate(json, Now, out _));
        }

        [Theory]
        [InlineData("")]
        [InlineData("not json")]
        [InlineData("{}")]
        [InlineData("{\"expires_utc\":\"tomorrow\"}")]
        public void MalformedLease_IsInvalid(string json)
        {
            Assert.Equal(IsolationLeaseState.Invalid, IsolationLease.Evaluate(json, Now, out _));
        }

        [Fact]
        public void Duration_IsClampedToSafeBounds()
        {
            Assert.Equal(IsolationLease.MaximumDuration, IsolationLease.Clamp(TimeSpan.FromDays(7)));
            Assert.Equal(IsolationLease.MinimumDuration, IsolationLease.Clamp(TimeSpan.Zero));
        }

        [Fact]
        public void TestAssembly_DisablesSystemChanges()
        {
            Assert.True(FirewallController.SystemChangesDisabled);
            Assert.False(FirewallController.AddRule("name=BastionOps_Test_Never_Created", "dir=out", "action=block"));
        }
    }
}
