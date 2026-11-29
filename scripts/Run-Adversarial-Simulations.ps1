param(
    [switch]$NoBuild
)

$ErrorActionPreference = 'Stop'
$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$projectRoot = Split-Path -Parent $scriptRoot
$filter = 'FullyQualifiedName~AdversarialTelemetrySimulationTests|FullyQualifiedName~AdvancedInjectionMonitorTests|FullyQualifiedName~WindowsTelemetryCollectorTests|FullyQualifiedName~EnterpriseSecurityTests|FullyQualifiedName~QuarantineManagerTests|FullyQualifiedName~SignedUpdateManagerTests'
$arguments = @('test', 'tests\BastionOps.Tests\BastionOps.Tests.csproj', '--no-restore', '--verbosity', 'minimal', '--filter', $filter)
if ($NoBuild) { $arguments += '--no-build' }
& dotnet @arguments
if ($LASTEXITCODE -ne 0) { throw "Adversarial defensive simulation suite failed with exit code $LASTEXITCODE" }

$evidence = Join-Path $projectRoot 'build\release-evidence'
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
$report = [ordered]@{
    generated_utc = [DateTime]::UtcNow.ToString('O')
    mode = 'safe-defensive-simulations'
    scenarios = @(
        'ransomware-like file churn and reversible quarantine',
        'living-off-the-land and process lineage correlation',
        'ETW/WMI sensor degradation and health loss',
        'driver registration and tamper boundary validation',
        'telemetry chain modification and signed update tampering'
    )
    destructive_payloads_executed = $false
    result = 'passed'
}
$report | ConvertTo-Json -Depth 8 | Set-Content -Encoding UTF8 (Join-Path $evidence 'adversarial-simulation-report.json')
Write-Host "Safe adversarial simulation report written to $evidence"
