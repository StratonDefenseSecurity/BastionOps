# Builds every BastionOps installer into build\release:
#   BastionOps-Setup-<v>-win-x64.exe         Windows 10/11 (agent, console, service, native failsafe)
#   BastionOps-RecuperarRed-<v>-win-x64.exe  standalone emergency network recovery (Rust, ~0.4 MB)
#   bastionops_<v>_amd64.deb                 Debian / Ubuntu (Rust agent, static)
#   bastionops-<v>-linux-x64.run             any other x86-64 Linux with systemd
#   SHA256SUMS.txt
#
# Nothing is installed on this machine. Besides compilers, two build tools run:
#   tools\GoldenVectors  computes reference vectors from the C# code in memory;
#   tools\Packager       writes the .deb and .run files.
# The Rust parity tests (pure computation) always run: they prove the Rust
# core produces byte-identical telemetry, hashes and scores.
#
# -SkipTests  Do not RUN the C# test suite (it starts the real Windows
#             engines); it is still compiled.
# -Release    Production build. Requires -CertificateThumbprint. Windows
#             binaries are signed BEFORE being embedded; the installer is built
#             with BastionOpsRelease=true (refuses unsigned payloads) and signed last.
param(
    [switch]$SkipTests,
    [switch]$Release,
    [string]$CertificateThumbprint
)

$ErrorActionPreference = "Stop"
$SCRIPT_ROOT = Split-Path -Parent $MyInvocation.MyCommand.Path
$ROOT = Split-Path -Parent $SCRIPT_ROOT
$RUST = Join-Path $ROOT "rust"
$VERSION = "2.4.0"
$RELEASE_DIR = Join-Path $ROOT "build\release"

if ($Release -and [string]::IsNullOrWhiteSpace($CertificateThumbprint)) {
    throw "-Release requires -CertificateThumbprint (code-signing certificate)."
}

function Invoke-Checked([scriptblock]$Command, [string]$Description) {
    Write-Host "[*] $Description..." -ForegroundColor Cyan
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$Description failed with exit code $LASTEXITCODE" }
}

function Copy-Into([string]$Source, [string]$Directory) {
    New-Item -ItemType Directory -Force $Directory | Out-Null
    Copy-Item $Source $Directory -Force
}

$common = @("-c", "Release", "--self-contained", "true", "-p:PublishSingleFile=true", "-p:IncludeNativeLibrariesForSelfExtract=true", "-nologo")

# ---------- Parity: C# reference vectors -> Rust tests ----------
Invoke-Checked { dotnet run --project (Join-Path $ROOT "tools\GoldenVectors\GoldenVectors.csproj") -c Release -- (Join-Path $RUST "core\tests\golden\golden.json") } "Generating C# reference vectors"
Push-Location $RUST
try {
    Invoke-Checked { cargo test --release -p bastionops-core -p bastionops-linux } "Rust parity tests"
} finally {
    Pop-Location
}

# ---------- C# tests ----------
$tests = Join-Path $ROOT "tests\BastionOps.Tests\BastionOps.Tests.csproj"
if ($SkipTests) {
    Invoke-Checked { dotnet build $tests -c Release -nologo } "Compiling C# tests (not running them)"
} else {
    Invoke-Checked { dotnet test $tests -c Release -nologo --verbosity minimal } "Running C# tests"
}

# ---------- Rust binaries ----------
Push-Location $RUST
try {
    Invoke-Checked { cargo build --release -p bastionops-failsafe } "Building the Windows network failsafe (Rust)"
    Invoke-Checked { cargo build --release -p bastionops-linux --target x86_64-unknown-linux-musl } "Building the Linux agent (Rust, static)"
} finally {
    Pop-Location
}
$FAILSAFE_DIR = Join-Path $ROOT "build\BastionOps-failsafe-win-x64"
$LINUX_DIR = Join-Path $ROOT "build\BastionOps-linux-x64"
Copy-Into (Join-Path $RUST "target\release\bastionops-failsafe.exe") $FAILSAFE_DIR
Copy-Into (Join-Path $RUST "target\x86_64-unknown-linux-musl\release\bastionops") $LINUX_DIR

# ---------- Windows ----------
$WIN_AGENT_DIR = Join-Path $ROOT "build\BastionOps-win-x64"
Invoke-Checked { dotnet publish (Join-Path $ROOT "src\usermode\CapabilityDenialSystem.csproj") -r win-x64 @common -o $WIN_AGENT_DIR } "Publishing the Windows agent"

if ($Release) {
    # Signed before embedding: the installer embeds these exact files and their SHA-256.
    & (Join-Path $SCRIPT_ROOT "Sign-Release.ps1") -CertificateThumbprint $CertificateThumbprint -InputPath $WIN_AGENT_DIR
    & (Join-Path $SCRIPT_ROOT "Sign-Release.ps1") -CertificateThumbprint $CertificateThumbprint -InputPath $FAILSAFE_DIR
}

$WIN_INSTALLER_DIR = Join-Path $ROOT "build\BastionOps-installer-win-x64"
$releaseFlag = if ($Release) { "-p:BastionOpsRelease=true" } else { "-p:BastionOpsRelease=false" }
Invoke-Checked { dotnet publish (Join-Path $ROOT "src\installer\CdsInstaller.csproj") -r win-x64 @common $releaseFlag -o $WIN_INSTALLER_DIR } "Publishing the Windows installer"

if ($Release) {
    & (Join-Path $SCRIPT_ROOT "Sign-Release.ps1") -CertificateThumbprint $CertificateThumbprint -InputPath $WIN_INSTALLER_DIR
}

# ---------- Linux packages ----------
Invoke-Checked {
    dotnet run --project (Join-Path $ROOT "tools\Packager\Packager.csproj") -c Release -- `
        --version $VERSION `
        --binary (Join-Path $LINUX_DIR "bastionops") `
        --packaging (Join-Path $ROOT "packaging\linux") `
        --out $RELEASE_DIR
} "Packaging .deb and universal .run"

# ---------- Release folder ----------
New-Item -ItemType Directory -Force $RELEASE_DIR | Out-Null
Get-ChildItem $RELEASE_DIR -File | Where-Object { $_.Name -match '-(2\.3\.\d|2\.2\.\d)[-_]|_2\.3\.\d_' } | ForEach-Object {
    Write-Host "[!] Older release file kept, not part of $VERSION`: $($_.Name)" -ForegroundColor Yellow
}
Copy-Item (Join-Path $WIN_INSTALLER_DIR "CdsInstaller.exe") (Join-Path $RELEASE_DIR "BastionOps-Setup-$VERSION-win-x64.exe") -Force
Copy-Item (Join-Path $FAILSAFE_DIR "bastionops-failsafe.exe") (Join-Path $RELEASE_DIR "BastionOps-RecuperarRed-$VERSION-win-x64.exe") -Force

$sums = Get-ChildItem $RELEASE_DIR -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" -and $_.Name -like "*$VERSION*" } | Sort-Object Name | ForEach-Object {
    "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $_.Name
}
[IO.File]::WriteAllText((Join-Path $RELEASE_DIR "SHA256SUMS.txt"), (($sums -join "`n") + "`n"), (New-Object Text.UTF8Encoding($false)))

if (-not $Release) {
    Write-Host "[!] Unsigned development build: for internal testing only." -ForegroundColor Yellow
}
Write-Host "[+] Installers in $RELEASE_DIR" -ForegroundColor Green
Get-ChildItem $RELEASE_DIR -File | Where-Object { $_.Name -like "*$VERSION*" -or $_.Name -eq "SHA256SUMS.txt" } |
    Format-Table Name, @{ n = "MB"; e = { [math]::Round($_.Length / 1MB, 2) } } -AutoSize
