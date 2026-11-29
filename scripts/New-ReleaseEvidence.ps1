param(
    [string]$OutputDirectory = ".\build\release-evidence",
    # The open-source ZIP contains this evidence, so including the ZIP in its
    # own attestation would create a circular hash. Validate/package it
    # separately after this evidence is generated.
    [string]$PackagePath = ""
)

$ErrorActionPreference = 'Stop'
$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$projectRoot = Split-Path -Parent $scriptRoot
$resolvedOutput = if ([IO.Path]::IsPathRooted($OutputDirectory)) { [IO.Path]::GetFullPath($OutputDirectory) } else { [IO.Path]::GetFullPath((Join-Path $projectRoot $OutputDirectory)) }
New-Item -ItemType Directory -Path $resolvedOutput -Force | Out-Null

$packageRoots = @(
    (Join-Path $projectRoot 'src\usermode\obj\project.assets.json'),
    (Join-Path $projectRoot 'src\installer\obj\project.assets.json'),
    (Join-Path $projectRoot 'tests\BastionOps.Tests\obj\project.assets.json')
)
$components = @{}
foreach ($assetsPath in $packageRoots) {
    if (-not (Test-Path -LiteralPath $assetsPath)) { continue }
    $assets = Get-Content -Raw -LiteralPath $assetsPath | ConvertFrom-Json
    foreach ($property in $assets.libraries.PSObject.Properties) {
        if ($property.Value.type -ne 'package') { continue }
        $parts = $property.Name -split '/', 2
        if ($parts.Count -ne 2) { continue }
        $key = $property.Name.ToLowerInvariant()
        $components[$key] = [ordered]@{
            type = 'library'
            name = $parts[0]
            version = $parts[1]
            purl = "pkg:nuget/$($parts[0])@$($parts[1])"
        }
    }
}

$artifactPaths = @(
    (Join-Path $projectRoot 'build\BastionOps-win-x64\CapabilityDenialSystem.exe'),
    (Join-Path $projectRoot 'build\BastionOps-installer-win-x64\CdsInstaller.exe'),
    (Join-Path $projectRoot 'build\BastionOps-central-win-x64\BastionOpsCentral.exe')
)
if (-not [string]::IsNullOrWhiteSpace($PackagePath)) {
    $artifactPaths += Join-Path $projectRoot $PackagePath
}
$artifacts = @()
foreach ($artifact in $artifactPaths) {
    if (Test-Path -LiteralPath $artifact) {
        $file = Get-Item -LiteralPath $artifact
        $artifacts += [ordered]@{
            path = $file.FullName.Substring($projectRoot.Length).TrimStart('\')
            size_bytes = $file.Length
            sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    }
}

$commit = (& git -C $projectRoot rev-parse HEAD 2>$null)
$sbom = [ordered]@{
    bomFormat = 'CycloneDX'
    specVersion = '1.5'
    serialNumber = "urn:uuid:$([guid]::NewGuid())"
    version = 1
    metadata = [ordered]@{
        timestamp = [DateTime]::UtcNow.ToString('O')
        component = [ordered]@{ type = 'application'; name = 'BastionOps'; version = '2.2.4' }
    }
    components = @($components.Values)
}
$attestation = [ordered]@{
    predicateType = 'https://slsa.dev/provenance/v1'
    subject = $artifacts
    builder = [ordered]@{ id = 'local-bastionops-release-evidence' }
    buildType = 'dotnet-publish-win-x64-self-contained-single-file'
    invocation = [ordered]@{ command = 'dotnet publish -c Release -r win-x64 --self-contained true' }
    metadata = [ordered]@{
        generated_utc = [DateTime]::UtcNow.ToString('O')
        git_commit = [string]$commit
        dotnet_version = (& dotnet --version)
        signing_status = 'requires-production-certificate-and-Sign-Release.ps1'
    }
}
$sbom | ConvertTo-Json -Depth 10 | Set-Content -Encoding UTF8 (Join-Path $resolvedOutput 'SBOM.cyclonedx.json')
$attestation | ConvertTo-Json -Depth 10 | Set-Content -Encoding UTF8 (Join-Path $resolvedOutput 'build-attestation.slsa-provenance.json')
Write-Host "Release evidence written to $resolvedOutput"
