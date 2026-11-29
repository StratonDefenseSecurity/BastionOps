# BastionOps — Rust components

| Crate | Output | Purpose |
|---|---|---|
| `core` | library | Port of `src/shared`: telemetry hash chain, behavioral risk engine, incidents, sensor health, isolation lease, audit logger |
| `linux-agent` | `bastionops` (static x86-64 Linux) | Linux agent: same commands, paths and files as the C# 2.3 agent |
| `win-failsafe` | `bastionops-failsafe.exe` | Windows network failsafe (scheduled task) and emergency recovery |

## Build (from Windows, nothing is installed or executed on the host)

```powershell
cargo build --release -p bastionops-failsafe
cargo build --release -p bastionops-linux --target x86_64-unknown-linux-musl
```

The Linux binary is linked with the bundled `rust-lld` (see `.cargo/config.toml`),
so no cross toolchain is needed. `scripts/Build-All.ps1` does all of this and
packages the installers.

## Parity with the C# implementation

```powershell
dotnet run --project ..\tools\GoldenVectors -c Release -- core\tests\golden\golden.json
cargo test -p bastionops-core -p bastionops-linux
```

`GoldenVectors` computes, with the C# code, the exact System.Text.Json output
(string escaping, doubles, dates), telemetry lines and SHA-256 hashes, risk
scores and incidents for scripted scenarios, `0.00` formatting, command-line
redaction, the auth-log regexes and the nftables ruleset. The Rust tests must
reproduce every vector byte for byte. Both tools only compute in memory.

## Rules

- Never kill processes automatically; isolation is explicit and always time-limited.
- No `unsafe` except thin, documented OS calls (libc, Windows COM).
- Keep on-disk formats identical to the C# agent until it is retired.
