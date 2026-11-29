# Creates BastionOps-Prueba.wsb (Windows Sandbox) next to this script, pointing
# at this checkout's build\release and tests\manual folders (read-only).
# The .wsb contains local absolute paths, so it is generated, not versioned.
#
#   powershell -ExecutionPolicy Bypass -File .\tests\manual\Crear-Sandbox.ps1
#   then double-click tests\manual\BastionOps-Prueba.wsb

$ErrorActionPreference = "Stop"
$manual = $PSScriptRoot
$release = [IO.Path]::GetFullPath((Join-Path $manual "..\..\build\release"))
if (-not (Test-Path $release)) {
    throw "No existe $release. Compile primero: scripts\Build-All.ps1 -SkipTests"
}

function Escape([string]$value) { [Security.SecurityElement]::Escape($value) }

$xml = @"
<Configuration>
  <!--
    Windows Sandbox for testing BastionOps WITHOUT touching this computer.
    Everything installed inside (service, firewall rules, scheduled task)
    is discarded when the Sandbox window is closed.
    Both folders are mapped read-only: the sandbox cannot modify them.
  -->
  <Networking>Enable</Networking>
  <VGpu>Disable</VGpu>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <MemoryInMB>4096</MemoryInMB>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$(Escape $release)</HostFolder>
      <SandboxFolder>C:\BastionOps-release</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$(Escape $manual)</HostFolder>
      <SandboxFolder>C:\BastionOps-pruebas</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>explorer.exe C:\BastionOps-release</Command>
  </LogonCommand>
</Configuration>
"@

$target = Join-Path $manual "BastionOps-Prueba.wsb"
[IO.File]::WriteAllText($target, $xml, (New-Object Text.UTF8Encoding($false)))
Write-Host "Creado: $target"
Write-Host "Abralo con doble clic para iniciar la prueba en Windows Sandbox."
