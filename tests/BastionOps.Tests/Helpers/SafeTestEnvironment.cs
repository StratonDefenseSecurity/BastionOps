using System;
using System.Runtime.CompilerServices;

namespace BastionOps.Tests.Helpers
{
    /// <summary>
    /// Runs before any test. Several tests start the real protection engines;
    /// this guarantees they can never add Windows Firewall rules (and isolate
    /// the developer's workstation), even when the test runner is elevated.
    /// </summary>
    internal static class SafeTestEnvironment
    {
        [ModuleInitializer]
        internal static void Initialize()
        {
            Environment.SetEnvironmentVariable(
                CapabilityDenialSystem.FirewallController.NoSystemChangesVariable,
                "1");
        }
    }
}
