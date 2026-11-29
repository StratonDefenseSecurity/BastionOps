param(
    [Parameter(Mandatory = $true)]
    [string]$CertificateThumbprint,
    [string]$InputPath = ".\build",
    [string]$TimestampUrl = 'http://timestamp.digicert.com'
)

$ErrorActionPreference = 'Stop'
$resolvedInput = (Resolve-Path -LiteralPath $InputPath).Path
$thumbprint = ($CertificateThumbprint -replace '\s', '').ToUpperInvariant()
$certificate = Get-ChildItem "Cert:\LocalMachine\My\$thumbprint" -ErrorAction SilentlyContinue
if ($null -eq $certificate) {
    $certificate = Get-ChildItem "Cert:\CurrentUser\My\$thumbprint" -ErrorAction SilentlyContinue
}
if ($null -eq $certificate) {
    throw "No certificate with thumbprint $thumbprint was found in LocalMachine\My or CurrentUser\My."
}
if (-not $certificate.HasPrivateKey) {
    throw 'The selected signing certificate does not expose a private key.'
}

$signTool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending | Select-Object -First 1
if ($null -eq $signTool) { throw 'signtool.exe was not found in the Windows SDK.' }

$files = Get-ChildItem -LiteralPath $resolvedInput -Recurse -File |
    Where-Object { $_.Extension -in @('.exe', '.dll', '.sys', '.cat') }
if ($files.Count -eq 0) { throw "No release binaries found under $resolvedInput" }

foreach ($file in $files) {
    & $signTool.FullName sign /fd SHA256 /td SHA256 /tr $TimestampUrl /sha1 $thumbprint $file.FullName
    if ($LASTEXITCODE -ne 0) { throw "Signing failed for $($file.FullName)" }
    & $signTool.FullName verify /pa /all $file.FullName
    if ($LASTEXITCODE -ne 0) { throw "Signature verification failed for $($file.FullName)" }
}
Write-Host "Signed and verified $($files.Count) release files under $resolvedInput"
