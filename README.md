# BastionOps

![BastionOps / STRATON](assets/branding/bastionops-straton-logo.png)

BastionOps is a host-protection and security-operations agent for **Windows
and Linux** from STRATON DEFENSE & SECURITY S.A.C. It provides behavior-first
telemetry, incident correlation, sensor health, tamper-evident local records
and time-limited host isolation. It observes and alerts; it never kills
processes or blocks the network on its own.

## One installer per platform

| Platform | File (`build/release`) | Install |
|---|---|---|
| Windows 10 1809+ / 11 (x64) | `BastionOps-Setup-2.4.0-win-x64.exe` | double-click, accept the administrator prompt |
| Debian / Ubuntu | `bastionops_2.4.0_amd64.deb` | `sudo apt install ./bastionops_2.4.0_amd64.deb` |
| Any other x86-64 Linux with systemd | `bastionops-2.4.0-linux-x64.run` | `sudo sh bastionops-2.4.0-linux-x64.run` |

Each installer is self-contained (no .NET runtime needed) and installs the
agent, its service and the network failsafe. `SHA256SUMS.txt` lists the
checksums. `BastionOps-RecuperarRed-2.4.0-win-x64.exe` (0.4 MB) is the
standalone emergency network recovery for Windows: double-click, accept the
administrator prompt, answer `S`.

## Rust components (2.4)

| Component | Before (C#/.NET) | Now (Rust) |
|---|---|---|
| Linux agent (`rust/linux-agent`) | 34 MB, needs glibc/libssl | 1.1 MB static binary, any distro; `.deb`/`.run` 0.6 MB (was 28 MB) |
| Windows network failsafe (`rust/win-failsafe`) | ran the 311 MB installer every 15 min | 0.4 MB, no .NET, independent of the agent |
| Core (`rust/core`) | `src/shared` | telemetry hash chain, risk engine, incidents, sensor health, isolation lease |

Compatibility is enforced, not assumed: `tools/GoldenVectors` computes
reference outputs with the C# code (JSON escaping, number/date format,
telemetry hashes, risk scores, incidents, redaction, auth-log patterns,
nftables ruleset) and `cargo test` checks the Rust code against them byte for
byte on every build. Files, paths, commands and exit codes are unchanged, and
telemetry chains written by either implementation verify in the other.

The Windows agent and console are still C# (`src/usermode`). The C# Linux agent
(`src/linux`) is kept only as the parity reference and is no longer packaged.

- Windows: the same file repairs (`--repair`) and uninstalls (`--uninstall`);
  BastionOps also appears in Settings > Apps.
- Debian: `sudo apt remove bastionops` (`purge` also deletes logs).
- `.run`: `sudo sh bastionops-2.4.0-linux-x64.run --uninstall` (or `--purge`).

## Network safety (2.4.0)

The previous incident (a global outbound block re-applied at every boot) cannot
recur:

- No global block by default. Isolation is an explicit operator action and
  **always expires** (2 h default, 24 h maximum) through a lease
  (`state/panic-lease.json`).
- An independent failsafe removes any BastionOps isolation without a valid
  lease, at boot and every 15 minutes: Windows scheduled task
  `\BastionOps\NetworkFailsafe`; Linux `bastionops-failsafe.timer`.
- Linux isolation lives in its own nftables table and is never persisted, so a
  reboot always ends it. Management addresses can stay reachable
  (`--allow IP`).
- The Windows installer backs up the firewall policy, verifies the agent's
  SHA-256 and signature, checks that the service stays up and the network is
  not blocked, and rolls back on any failure.
- Tests can never change the firewall (`BASTIONOPS_NO_SYSTEM_CHANGES=1`).

### Emergency network recovery

Windows: Start > BastionOps > **Restaurar conectividad**, or as Administrator:

```powershell
& "C:\Program Files\BastionOps\BastionOpsSetup.exe" --restore-network
```

Without the maintenance copy (elevated PowerShell; do **not** use
`netsh advfirewall reset`):

```powershell
sc.exe stop CDSDaemon
netsh advfirewall firewall delete rule name="CDS_Default_Block_Outbound"
netsh advfirewall firewall delete rule name="BastionOps_Panic_Block_Inbound"
netsh advfirewall firewall delete rule name="BastionOps_Panic_Block_Outbound"
```

Linux:

```bash
sudo bastionops restore-network
```

or, if the agent is unavailable:

```bash
sudo nft delete table inet bastionops_isolation
```

## Build

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\Build-All.ps1 -SkipTests
```

Produces the three installers in `build/release`. Production builds:
`-Release -CertificateThumbprint <thumbprint>` (signs the Windows agent before
embedding it and the installer last; unsigned payloads are then refused).
Install tests belong in snapshot-backed virtual machines, never on a
development workstation.

The optional `BastionOpsCentral` collector (`src/central`) is a separate
management-plane component and is not installed on endpoints.

The code is available under Apache License 2.0. The STRATON/BastionOps names,
logos and brand identity remain protected brand assets; see `NOTICE` and
`assets/branding/README.md`.

See [the full documentation](docs/README.md), the
[Linux guide](packaging/linux/README.md) and the
[real-world evaluation](docs/REAL_WORLD_EVALUATION.md).
