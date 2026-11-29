# BastionOps 2.4 — Host protection for Windows and Linux

![BastionOps / STRATON](../assets/branding/bastionops-straton-logo.png)

BastionOps es un producto de **STRATON DEFENSE & SECURITY S.A.C.** El código se
distribuye bajo Apache License 2.0; el nombre y el logo siguen siendo activos
de marca (ver `NOTICE` y `assets/branding/README.md`).

BastionOps sigue el enfoque *assume breach*: observa el comportamiento del
equipo, correlaciona incidentes, guarda telemetría con cadena de integridad y
permite aislar el equipo de la red **por un tiempo limitado** cuando un
operador lo decide. No mata procesos ni bloquea la red por su cuenta.

---

## Instalar (una sola app por sistema)

| Sistema | Archivo (en `build/release`) | Cómo se instala |
|---|---|---|
| Windows 10 (1809+) / 11, x64 | `BastionOps-Setup-2.4.0-win-x64.exe` | Doble clic → permiso de administrador → Instalar |
| Debian / Ubuntu | `bastionops_2.4.0_amd64.deb` | `sudo apt install ./bastionops_2.4.0_amd64.deb` |
| Otras distribuciones Linux x86-64 con systemd | `bastionops-2.4.0-linux-x64.run` | `sudo sh bastionops-2.4.0-linux-x64.run` |

Cada instalador trae todo lo necesario (no hace falta instalar .NET).
Desinstalar: Windows → Configuración > Aplicaciones; Debian →
`sudo apt remove bastionops` (`purge` borra también registros); `.run` →
`sudo sh bastionops-2.4.0-linux-x64.run --uninstall`.

Detalle de Linux: [`packaging/linux/README.md`](../packaging/linux/README.md).

### Qué protege

| Área | Windows | Linux |
|---|---|---|
| Procesos | ETW/WMI, inyección, LOLBins, comandos ocultos | /proc: ejecución desde /tmp o binarios borrados, shells inversas, descarga-y-ejecuta, mineros, webshells, LD_PRELOAD |
| Persistencia | Run keys, tareas programadas, servicios | cron, systemd, init.d, ld.so.preload, perfiles, claves SSH, sudoers, PAM |
| Credenciales/entrada | anti-keylogger, anti-captura de pantalla | fuerza bruta SSH, root por SSH, altas de cuentas |
| Red | conexiones y puertos de C2 | nuevos puertos en escucha, puertos de C2 |
| Kernel | carga de módulos (ETW) | módulos nuevos y *taint* del kernel |
| Integridad | política DPAPI, binario, telemetría encadenada | binario, telemetría encadenada |
| Aislamiento | Firewall de Windows, vence solo | nftables (tabla propia), vence solo, no sobrevive a un reinicio |

## Requisitos

| | Windows | Linux |
|---|---|---|
| Sistema | Windows 10 1809+ / 11 / Server 2019+ (x64) | x86-64 con systemd; nftables para el aislamiento |
| Permisos | Administrador | root |
| Disco | 1 GB libre | 100 MB |

---

## Estructura del proyecto

```
BastionOps/
├── src/
│   ├── shared/      # Núcleo común Windows/Linux: registro, motor de riesgo,
│   │                # incidentes, telemetría con integridad, plazo de aislamiento
│   ├── usermode/    # Agente y consola de Windows
│   ├── installer/   # Instalador único de Windows (.exe)
│   ├── linux/       # Agente Linux en C#: solo referencia de paridad (ya no se empaqueta)
│   └── central/     # Colector central opcional (no se instala en los equipos)
├── rust/            # 2.4: núcleo, agente Linux y red de seguridad de Windows en Rust (ver rust/README.md)
├── packaging/linux/ # Unidades systemd, scripts del .deb, instalador .run
├── tools/Packager/  # Arma el .deb y el .run desde Windows
├── tests/           # Pruebas xUnit (no tocan el Firewall: BASTIONOPS_NO_SYSTEM_CHANGES)
├── config/          # Política por defecto de Windows
└── scripts/         # Build-All.ps1, Sign-Release.ps1, evidencias
```

## Compilar los tres instaladores

```powershell
# Desarrollo (sin firmar). -SkipTests compila las pruebas sin ejecutarlas.
powershell -ExecutionPolicy Bypass -File .\scripts\Build-All.ps1 -SkipTests

# Producción: firma el agente antes de embeberlo y el instalador al final.
powershell -ExecutionPolicy Bypass -File .\scripts\Build-All.ps1 -Release -CertificateThumbprint <huella>
```

Resultado en `build/release/` junto con `SHA256SUMS.txt`. Las pruebas reales
de instalación se hacen en máquinas virtuales con instantánea, nunca en el
equipo de desarrollo.

---

## Windows Service Usage

```powershell
# Install: run BastionOps-Setup-2.4.0-win-x64.exe (or "--install --quiet" for RMM/GPO).

# Check status
sc.exe query CDSDaemon

# Start
Start-Service CDSDaemon

# Stop
Stop-Service CDSDaemon

# Inspect recovery configuration
sc.exe qfailure CDSDaemon
sc.exe qfailureflag CDSDaemon

# Uninstall (ProgramData logs and telemetry are preserved).
& "C:\Program Files\BastionOps\BastionOpsSetup.exe" --uninstall
```

The service uses a real `ServiceBase` host, starts with `delayed-auto`, and is
configured to restart after process failure. It performs a bounded bootstrap,
uses machine-scope DPAPI for the active configuration, and separates code in
`C:\Program Files\BastionOps` from protected telemetry and policy data in
`C:\ProgramData\BastionOps`. The service's data directory is restricted to
`SYSTEM` and local Administrators. A plain configuration file is accepted only
for an explicit portable/test override; policy updates must be provisioned
with the installer or `--provision-config`.

### Enterprise defense posture

The Windows agent now runs an independent enterprise posture monitor alongside
the protection engines. It periodically checks:

- the SHA-256 baseline of the running agent executable;
- the existence and SHA-256 baseline of the machine-protected policy;
- Windows Event Log availability;
- `CDSDaemon` service state;
- sensor health and heartbeat state;
- the tamper-evident telemetry chain.

The baseline is stored under `C:\ProgramData\BastionOps\state` using
machine-scope DPAPI. It is not a trust decision based on a file hash: the hash
is an integrity signal used to detect unexpected replacement or modification.
An approved administrator update must refresh it explicitly:

```powershell
& "C:\Program Files\BastionOps\CapabilityDenialSystem.exe" --refresh-baseline
```

The installer refreshes the baseline automatically after provisioning the
initial policy. On upgrade, an existing encrypted policy is preserved instead
of being silently replaced by the default policy. A posture failure generates
an explainable `EnterpriseSecurity` threat event with signals such as
`agent-binary-hash-mismatch`, `protected-policy-changed`,
`telemetry-integrity-failed` or `sensor-health-degraded`.

The agent treats a degraded sensor as a security event and freezes adaptive
learning through the existing feedback safeguards. It does not terminate a
process or isolate the host solely because one heuristic fired; destructive
response requires a separately authorized policy and operational validation.

### Central append-only collector

The repository includes an optional separate `BastionOpsCentral` ASP.NET Core
collector. It is not started by the endpoint installer. The collector requires
an explicit bearer token, limits request size, accepts only JSON objects with a
device identifier, and stores received envelopes in a server-side hash chain.
With no token it reports `configuration_required` and rejects ingestion.

For a lab run:

```powershell
$env:BASTIONOPS_CENTRAL_INGEST_TOKEN = 'set-a-lab-token-out-of-band'
$env:BASTIONOPS_CENTRAL_URLS = 'http://127.0.0.1:8787'
& '.\releases\central-win-x64\BastionOpsCentral.exe'
```

The endpoint forwarder is disabled by default. To enable it, provision the
protected policy with `telemetry.remote.enabled=true`, an HTTPS endpoint, a
device identifier and a bearer token. Loopback HTTP is available only through
the explicit `allow_loopback_http` test setting. Production deployments should
terminate TLS with a managed certificate and use mTLS or an equivalent
certificate-backed identity layer at the management plane.

The current central collector is a secure integration baseline, not a finished
multi-tenant SaaS. It still needs tenant identity, RBAC, durable replicated
storage, key rotation, fleet inventory, alert routing and a production TLS/mTLS
deployment before critical use.

## Consola de operaciones de Windows

La interfaz se ejecuta sin argumentos desde la versión actual; `--control` y
`--tray` siguen siendo alias compatibles:

```powershell
& "C:\Program Files\BastionOps\CapabilityDenialSystem.exe"
```

La consola muestra el estado del servicio `CDSDaemon`, la salud persistente de
los sensores, el estado de la cadena de integridad, incidentes de las últimas
24 horas, un resumen de telemetría y las últimas entradas de auditoría. También
permite iniciar, detener o reiniciar el servicio y activar/retirar reglas de
pánico. Cada operación sensible solicita UAC y se ejecuta en un proceso
allow-listed separado; no se acepta una orden arbitraria desde la UI.

La política normal de red es de observación: no se crea un bloqueo global de
salida durante el arranque. El aislamiento completo solo se activa mediante
Panic Mode, después de la confirmación explícita del operador. Las versiones
anteriores podían dejar `CDS_Default_Block_Outbound`; el servicio actual
retira esa regla gestionada cuando la política no autoriza aislamiento.

Cerrar la ventana solo cierra la interfaz: nunca detiene el servicio ni reduce
la protección. La consola no es una dependencia de arranque y el servicio
continúa recuperándose después de reinicios o apagados.

Por diseño, la consola no relaja las ACL de `C:\ProgramData\BastionOps`. Si el
operador no tiene permiso para leer telemetría o `audit.log`, el panel muestra
`ACL restringida` en vez de copiar los datos a una ubicación más débil. En una
estación de inteligencia se debe ejecutar con una cuenta/grupo de operadores
autorizado y mantener el almacén bajo `SYSTEM`/Administradores.

---

## Panic Mode (aislamiento con vencimiento)

El aislamiento del equipo se activa desde la consola ("Aislar equipo 2 h").
Desde la versión 2.4.0 **todo aislamiento vence solo**:

1. Antes de crear las reglas `BastionOps_Panic_Block_Inbound/Outbound`, el
   agente escribe `C:\ProgramData\BastionOps\state\panic-lease.json` con la
   hora de vencimiento (2 h por defecto, mínimo 5 min, máximo 24 h).
2. El servicio retira las reglas al vencer el plazo, y también al arrancar si
   el plazo ya venció o el archivo falta o está dañado.
3. Independiente del servicio, la tarea programada
   `\BastionOps\NetworkFailsafe` (SYSTEM, al arrancar Windows + cada 15 min)
   ejecuta `BastionOpsSetup.exe --network-failsafe`, que retira cualquier regla
   de bloqueo de BastionOps que cubra todo el tráfico y no tenga autorización
   vigente. Aunque el servicio falle, el equipo no queda aislado más de 15 min
   después del vencimiento.
4. `CDS_Default_Block_Outbound` (bloqueo global de salida) solo se respeta si
   la política lo habilita explícitamente; el servicio lo marca con
   `state\global-outbound-block.approved`. Sin esa marca se trata como un resto
   de versiones antiguas y se retira.

La tarea nunca crea reglas ni toca reglas de Windows, de administradores o de
otros productos: solo reglas cuyo nombre empieza por `BastionOps_` o `CDS_`,
de tipo bloqueo y sin programa ni dirección remota concreta.

> Versiones antiguas creaban `BastionOps_Panic_Block` sin plazo; la tarea de
> seguridad también la retira.

### Recuperación de red (para cualquier usuario)

- Inicio > BastionOps > **Restaurar conectividad** (pide permiso de administrador).
- O bien: `"C:\Program Files\BastionOps\BastionOpsSetup.exe" --restore-network`
- Funciona también en Modo seguro con funciones de red.
- Respaldo completo del Firewall previo a cada instalación:
  `C:\ProgramData\BastionOps\backup\firewall-before-install-*.wfw`
  (restaurar con `netsh advfirewall import <archivo>` solo como último recurso:
  reemplaza toda la política del Firewall).

---

## Logs

| Type | Location |
|------|----------|
| Audit Log | `C:\ProgramData\BastionOps\logs\audit.log` |
| Structured telemetry | `C:\ProgramData\BastionOps\telemetry\events-YYYYMMDD.jsonl` |
| Incidents | `C:\ProgramData\BastionOps\telemetry\incidents-YYYYMMDD.jsonl` |
| Initialization Log | `logs\auto_init_YYYYMMDD_HHMMSS.log` |
| Setup Log | `C:\ProgramData\BastionOps\logs\setup.log` |

```powershell
# View logs in real-time
Get-Content C:\ProgramData\BastionOps\logs\audit.log -Tail 50 -Wait

# Search for detected threats
Select-String -Path C:\ProgramData\BastionOps\logs\audit.log -Pattern "THREAT"
```

### Telemetry summary

The executable can summarize the last 24 hours without starting any protection
engine:

```powershell
.\CapabilityDenialSystem.exe --analyze
.\CapabilityDenialSystem.exe --integrity
.\CapabilityDenialSystem.exe --health
```

`--health` reports `NO_ACTIVE_SENSORS` when the service is not running; that is
an intentional fail-visible state, not a clean bill of health.

`telemetry.durable_critical_writes` is enabled by default. Warning, threat,
error and incident records are flushed durably; informational volume remains
buffer-friendly so a telemetry burst cannot stall the host.

Telemetry is local, JSONL-formatted, rotated at a bounded size, and retained for
14 days by default. Messages are sanitized to prevent log-forging control
characters. The daemon runs in monitor mode by default; automatic remediation
must be explicitly enabled after validating the host's allowlist.

### Behavioral correlation

The Windows build includes an explainable behavioral correlation engine. It
does not try to identify an "AI malware" family or trust a file hash alone;
instead it correlates behavior invariants over a bounded five-minute window:

- script/interpreter execution and living-off-the-land utilities;
- credential or browser-secret access indicators;
- persistence changes such as scheduled tasks and Run keys;
- process injection and writable-executable memory indicators;
- collection signals and outbound/command-and-control indicators.

The engine applies time decay, independent-source corroboration, sequence
bonuses and duplicate suppression. Every structured event stores its score,
confidence, tactics and factors, so an operator can explain why an event was
elevated. The default action is monitor-only. Automatic termination remains
disabled by default because a single heuristic must not become a destructive
decision.

Detection is behavior-first. File signatures and hashes are not trust
decisions; they may be retained as optional forensic context only. The process
collector observes Windows process-start events, parent PID lineage, process
name, executable path and a redacted command line. It can identify chains such
as an interpreter launching a living-off-the-land binary from a user-writable
directory without assuming that a particular hash or publisher is safe. The
allowlist only grants a named capability when the executable's exact normalized
path matches. A process name by itself is never sufficient. An optional
`sha256` field adds a mandatory content check; malformed or mismatched hashes
fail closed. The exception is limited to the named capability, does not mark
the process globally trusted and does not disable behavioral correlation. If the
binary changes, a hash-bound exception stops applying until an administrator
provisions an updated policy.

Outbound firewall exceptions are stricter: they are created only when the
entry contains a valid, matching SHA-256. Windows Firewall stores the program
selector by path rather than by file content, so BastionOps rechecks the hash
on every network-monitor cycle and removes the managed rule after a replacement
or policy mismatch. Entries without a content binding are observed normally;
they are not silently turned into network bypasses.

Suspicious process starts are stored as `PROCESS_START` telemetry events. The
correlation layer groups elevated signals into incidents in
`incidents-YYYYMMDD.jsonl` and associates the incident ID with related log
events. Use these commands to inspect the local data without starting the
protection engines:

```powershell
.\CapabilityDenialSystem.exe --analyze
.\CapabilityDenialSystem.exe --incidents
```

### Windows audit baseline

For stronger process context, administrators should enable Windows Audit
Process Creation and, where the privacy policy allows it, include command-line
data in event 4688. Microsoft documents that process creation auditing is
disabled by default and that command lines can contain sensitive values, so
BastionOps redacts common secret parameters before persisting its own copy.
PowerShell Script Block Logging and Protected Event Logging should be enabled
through the organization's managed policy rather than changed silently by the
agent. BastionOps observes 4688 process-creation events and the resulting
4103/4104 PowerShell events when available; it stores only behavior-relevant
fields and redacted arguments.
Use Audit or monitoring mode first for Defender Attack Surface Reduction rules;
do not let the application overwrite an organization's Defender policy.

Lifecycle messages and module names are deliberately excluded as evidence;
the detector needs a concrete behavior in the event content or an elevated
severity from a real monitor. This prevents the sensor from treating its own
startup/shutdown messages as an attack chain.

Behavioral correlation is configured in `config\whitelist.json` under
`behavioral_detection`:

```json
{
  "enabled": true,
  "window_seconds": 300,
  "suspicious_threshold": 6.0,
  "high_confidence_threshold": 10.0,
  "max_events": 512,
  "duplicate_suppression_seconds": 15,
  "adaptive_memory_enabled": true,
  "adaptive_bonus_max": 1.25,
  "adaptive_learning_rate": 0.08
}
```

Telemetry events now carry a per-process, tamper-evident hash chain. Use
`CapabilityDenialSystem.exe --integrity` to verify the retained chain and
`CapabilityDenialSystem.exe --health` to inspect sensor heartbeat state. The
chain detects modification, middle-record deletion and malformed records in
the retained local files; it cannot prove that a privileged attacker deleted
the entire local store or the tail of a chain. A production deployment must
forward events to an independent, append-only collector as well.

The adaptive memory is a bounded online logistic model, not an autonomous
neural retrainer. Raw telemetry never updates its weights. Updates require an
explicit, deduplicated operator feedback identifier, are rate-limited and
bounded, and are rejected when telemetry integrity or sensor health is not
healthy. This prevents a noisy or compromised sensor from poisoning the model.

This is a Windows-first defensive sensor. The portability step for Linux is to
place process, persistence and network collectors behind platform interfaces;
Linux support should use native event sources rather than pretending that
Windows heuristics are portable.

See [`REAL_WORLD_EVALUATION.md`](REAL_WORLD_EVALUATION.md) for the scenario
matrix, response behavior, residual coverage gaps and operational mitigations.

---

## Troubleshooting

### Build Fails
```bash
dotnet --version
rm -rf src/usermode/obj src/usermode/bin
dotnet build src/usermode/CapabilityDenialSystem.csproj -c Release
```

### Service Won't Start
```powershell
sc.exe query CDSDaemon
sc.exe qfailure CDSDaemon
Get-EventLog -LogName Application -Source ".NET Runtime" -Newest 20
Get-Content C:\ProgramData\BastionOps\logs\audit.log -Tail 100
```

### Legitimate Software Blocked
1. Get SHA256: `Get-FileHash C:\Path\app.exe`
2. Update the policy through the administrator-controlled installer workflow;
   do not edit the encrypted policy while the service is running.
3. Restart: `Stop-Service CDSDaemon; Start-Service CDSDaemon`

---

## Known Limitations

- Does not protect against kernel-mode rootkits (requires compiled WDK driver)
- .NET runtime dependency (potential attack vector)
- Heuristic screen capture detection (not absolute)
- Process-memory heuristics are low-confidence signals and should be correlated
  with other evidence before enabling automated remediation
- No kernel driver is shipped (the unsigned WDK prototype was removed in 2.4.0); tamper resistance is user-mode: service ACLs, integrity checks and signed installers
- Windows process telemetry depends on WMI process-start events being available;
  if the provider is unavailable, the user-mode monitors continue operating
- The local service recovery policy cannot detect an attacker with local
  administrator rights who disables the Service Control Manager or removes the
  entire host; use a separate management plane and remote collector for that
  threat model
- The service currently runs as `LocalSystem` because system-wide process,
  memory, event-log and kernel-driver visibility require high privilege; this
  must be paired with signed binaries, restricted ACLs, service recovery and a
  separately monitored update process

---

## License

This software is provided **solely for defensive security purposes**. Use responsibly and only on systems you own or have explicit authorization to protect.

---

## Credits

- **Original Development:** HackEvR-lgtm
- **Audit & Fixes:** qwen.ai (bot) + manual review
- **Test Suite:** xUnit + Moq

---

## Version History

| Version | Date | Changes |
|---------|------|---------|
| **2.0** | 2026-08 | 15+ bugs fixed, test suite, auto script, verified build |
| 1.0 | 2024 | Initial release with 5 protection engines |

---

**Repository:** https://github.com/HackEvR-lgtm/BastionOps
