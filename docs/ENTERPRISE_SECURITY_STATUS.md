# BastionOps — Enterprise Security Status

## What this release is

This release is a Windows-first, behavior-oriented host protection and
security-operations agent. It is closer to an endpoint detection and response
(EDR) foundation than to a signature-only antivirus: it correlates process
lineage, persistence, injection, collection and network signals, keeps a
tamper-evident local event chain, tracks sensor health and provides controlled
operator actions.

The enterprise hardening tranche adds a posture monitor that periodically
checks the running binary, machine-protected policy, Windows Event Log,
`CDSDaemon`, sensor health and telemetry integrity. Unexpected degradation is
reported as an explainable `EnterpriseSecurity` event. Adaptive learning is
not allowed to consume feedback while telemetry integrity or sensor health is
unhealthy.

(Removed in 2.3.0: the kernel driver prototype was never built or shipped and was deleted from the source tree.) The kernel driver source was hardened so that its registration IOCTL is not
`FILE_ANY_ACCESS`, the device ACL is restricted to SYSTEM and Administrators,
the caller can register only its own process, the driver retains a referenced
process object instead of a reusable PID, and the `ObRegisterCallbacks`
registration has an explicit altitude.

The endpoint also exposes operator-controlled defensive actions:

- AMSI file scanning through the antimalware provider installed on Windows;
- reversible quarantine with SHA-256 evidence and restore verification;
- signed RSA-PSS update manifest verification;
- staging, backup and rollback for an update transaction;
- bounded HTTPS telemetry forwarding with an explicit opt-in;
- local firewall isolation through the existing panic rules;
- an optional central append-only collector with a server-side hash chain.

## Validation performed

- .NET Release build: passed with 0 warnings and 0 errors.
- Automated test suite: 96 passed, 0 failed, 0 skipped.
- Main executable smoke test: rejected non-allow-listed control action with
  exit code `2`.
- Telemetry integrity smoke test: exit code `0`, no invalid records and no
  chain breaks.
- Installer resource validation: full logo and default policy are present as
  embedded resources.
- Open-source package validation: required source, binaries, license, notice,
  branding and hardened kernel driver source are present.
- AMSI smoke test: a benign README was scanned successfully with
  `Supported=true` and `Detected=false`.
- Central collector smoke test: health `ready`, telemetry response `202`, and
  one event returned from the recent-events endpoint.

## Production gate

This release is suitable for controlled lab evaluation, internal pilots and
authorized defensive testing. It must not be marketed as “more secure than
every commercial antivirus” or as a complete replacement for a commercial EPP
until the following gates are closed:

1. (If a kernel driver is reintroduced) compile, test and sign it with a production WDK/HLK pipeline,
   EV/attestation signing and Secure Boot/HVCI compatibility testing.
2. Sign the user-mode binaries and installer, publish an SBOM and generate
   reproducible release attestations.
3. Add an independent management plane with remote append-only telemetry,
   fleet health, certificate-backed update authorization and device isolation.
4. Add AMSI, Windows Filtering Platform and file-system minifilter coverage
   where legally and operationally appropriate.
5. Implement reversible quarantine with operator approval, rollback and
   evidence preservation; keep destructive response disabled by default.
6. Run a dedicated adversarial test program: driver tampering, sensor
   suppression, ETW/WMI impairment, LOTL chains, ransomware simulation,
   suspend/resume, offline boot and service recovery across supported Windows
   builds.
7. Complete an external code review and a signed-update/rollback exercise
   before deployment to critical or intelligence environments.

The current endpoint installer remains intentionally separate from the central
collector. Installing a central management plane on every laptop would expand
the attack surface and duplicate authority. The open-source package contains
both artifacts; deploy the collector to a hardened management host.

The local DPAPI baseline detects unexpected changes but does not defeat an
attacker who already controls LocalSystem or a local administrator. The local
hash chain detects record modification and gaps inside retained files, but it
cannot prove that a privileged attacker erased the entire local store. An
independent collector remains mandatory for that threat model.
