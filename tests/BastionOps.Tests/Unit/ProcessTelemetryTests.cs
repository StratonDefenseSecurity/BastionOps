using System;
using CapabilityDenialSystem;

namespace BastionOps.Tests.Unit;

public sealed class ProcessTelemetryTests
{
    [Fact]
    public void Classifier_UsesBehaviorAndLineageWithoutTrustingSignatures()
    {
        var tags = ProcessBehaviorClassifier.Classify(
            "rundll32.exe",
            "powershell.exe",
            @"C:\Users\Public\payload.dll",
            "powershell.exe -nop -w hidden -enc AAAA");

        Assert.Contains("LOLBIN", tags);
        Assert.Contains("SCRIPT_INTERPRETER", tags);
        Assert.Contains("ENCODED_OR_HIDDEN", tags);
        Assert.Contains("USER_WRITABLE_PATH", tags);
        Assert.Contains("SCRIPTED_CHILD_PROCESS", tags);
    }

    [Fact]
    public void Classifier_DoesNotElevateOrdinarySignedOrUnsignedProcessNamesAlone()
    {
        var tags = ProcessBehaviorClassifier.Classify(
            "notepad.exe",
            "explorer.exe",
            @"C:\Windows\System32\notepad.exe",
            "notepad.exe");

        Assert.Empty(tags);
    }

    [Fact]
    public void Classifier_OnlyMarksOfficeChildWhenLineageIsConsistent()
    {
        var officeItself = ProcessBehaviorClassifier.Classify(
            "winword.exe", "explorer.exe", @"C:\Program Files\Microsoft Office\winword.exe", "winword.exe");
        var officeChild = ProcessBehaviorClassifier.Classify(
            "rundll32.exe", "winword.exe", @"C:\Windows\System32\rundll32.exe", "rundll32.exe payload.dll");

        Assert.DoesNotContain("OFFICE_CHILD", officeItself);
        Assert.Contains("OFFICE_CHILD", officeChild);
    }
}
