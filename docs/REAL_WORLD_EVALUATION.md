# BastionOps — Evaluación de respuesta en escenarios reales

## Alcance

Esta evaluación revisa cómo responde la versión Windows frente a cadenas de
comportamiento habituales. El análisis es defensivo: no ejecuta malware ni
incluye payloads. Las pruebas automatizadas usan eventos sintéticos y nombres
de comportamiento para comprobar la correlación.

El principio de diseño es behavior-first. Firmas y hashes no son decisiones de
confianza. Pueden aparecer como contexto forense, pero una excepción de
capacidad no desactiva el correlador.

## Matriz de respuesta

| Escenario | Señales observadas | Respuesta actual | Riesgo residual | Mitigación recomendada |
|---|---|---|---|---|
| PowerShell o intérprete iniciado por Office | Proceso padre, nombre, línea de comandos redactada, eventos 4688 y tags `SCRIPT_INTERPRETER`, `OFFICE_CHILD`, `ENCODED_OR_HIDDEN` | Telemetría `PROCESS_START`, score conductual e incidente si se combina con persistencia o red | Si la auditoría de PowerShell no está habilitada, se pierde contenido contextual de 4103/4104; si WMI y Security no están disponibles, queda menos contexto de proceso | Habilitar Audit Process Creation, Script Block Logging y Protected Event Logging mediante política administrada; usar ASR primero en Audit y después Block tras medir falsos positivos |
| LOLBin desde ruta escribible | `rundll32`, `regsvr32`, `certutil`, `bitsadmin`, `mshta`, `AppData`, `Temp`, `Downloads`, relación padre-hijo | El colector clasifica comportamiento y el correlador puede elevar `EXECUTION` + `DEFENSE_EVASION` | Un binario no catalogado puede no tener tag específico | Correlacionar con comportamiento de red, persistencia y memoria; mantener reglas de ASR gestionadas por Defender |
| Persistencia en Run Keys o tareas | Cambios de registro, tarea nueva, ejecutable asociado | `PersistenceMonitor` registra `THREAT`; el correlador lo combina con proceso/red | Persistencia por servicios, WMI permanent event subscription, startup folder u otras rutas requiere sensores adicionales | Añadir observación de servicios/WMI/startup; revisar cambios de configuración con Windows Event Log |
| Inyección de procesos | Memoria privada writable-executable, crecimiento anómalo, nombres de módulos, carga en procesos críticos | `ProcessInjectionMonitor` con cooldown por PID; `AdvancedInjectionMonitor` ahora se inicia y detiene con el daemon | La memoria RWX es una señal de baja confianza y puede no ver técnicas sin RWX | Correlacionar con acceso a handles, parent/child lineage, módulos y eventos de seguridad; usar controles de Defender/ASR administrados externamente |
| Robo de credenciales de navegador o LSASS | Indicadores textuales de `cookie`, `DPAPI`, `credential`, `password`, hooks o inyección | El correlador puede agrupar `CREDENTIAL_ACCESS` con inyección, persistencia o C2; no extrae secretos | No se inspeccionan secretos, LSASS ni perfiles de navegador directamente | Detectar acceso a procesos protegidos y sesiones privilegiadas mediante auditoría/EDR; nunca copiar credenciales como mecanismo de detección |
| C2 o exfiltración | Conexión sospechosa, endpoint remoto, socket, DNS tunnel, tráfico asociado al proceso | `NetworkProtectionEngine` registra y puede activar reglas de pánico manuales; el score combina red con ejecución/colección | Escaneos periódicos pueden perder conexiones muy cortas y HTTPS no revela intención | Complementar con ETW/Windows Filtering Platform, DNS telemetry y egress policy; mantener el pánico como acción explícita |
| Evasión o tampering | Cambios en configuración, debugger, bypass, encoded/hidden, modificación del directorio BastionOps | FIM, `SecurityEnforcer`, telemetría y correlación; el agente no mata herramientas de análisis | Un atacante con privilegios administrativos puede detener o reconfigurar el proceso | Ejecutar como servicio protegido, ACLs mínimas, recuperación externa del servicio y monitoreo desde otro límite de confianza |
| Degradación de sensores | WMI, PowerShell Event Log o driver ausente | El componente falla de forma tolerante; los colectores críticos publican heartbeat y estado `DEGRADED`/`STALE` | Un atacante con privilegios puede silenciar el agente completo o borrar su almacenamiento local | Exponer `--health`, alertar fuera del host y usar recuperación externa del servicio y un colector independiente |
| Borrado o alteración de telemetría | Cambiar una línea JSONL, eliminar un registro intermedio, insertar JSON inválido | La cadena `sequence → previous_event_hash → event_hash` detecta alteración, huecos y registros corruptos; `--integrity` lo verifica | Un administrador/root puede borrar todo el directorio o el final de la cadena local | Reenviar a SIEM/collector fuera del host, almacenamiento append-only y ACL/retención administradas independientemente |
| Envenenamiento de memoria adaptativa | Repetición de señales, feedback falso o labels masivos | Los eventos no entrenan el modelo; el feedback requiere identificador explícito, deduplicación, rate limit, límites de peso y salud de sensores | Un operador comprometido o una integración de feedback no autenticada sigue siendo un riesgo | Añadir identidad fuerte, doble revisión, registro externo de feedback y entrenamiento offline validado para producción |
| Reinicio o apagado del equipo | Corte de energía, reinicio por actualización, cierre del usuario, crash del proceso | `ServiceBase` real, `delayed-auto`, parada idempotente, heartbeat persistente y recuperación SCM escalonada | La fase de arranque puede depender de permisos WMI/Event Log o del driver WDK | Validar cada build en una matriz de Windows; mantener recuperación externa, código firmado y un watchdog fuera del host |

## Mitigaciones operativas basadas en investigación

Microsoft documenta que Audit Process Creation genera el evento 4688 y que la
línea de comandos requiere una política adicional; también advierte que esas
líneas pueden contener información sensible. BastionOps redacta parámetros
secretos comunes antes de persistir su propia telemetría, pero la política de Windows
debe habilitarse de forma controlada y con ACLs adecuadas:

- [Audit Process Creation — Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-process-creation)
- [Command line process auditing — Microsoft Learn](https://learn.microsoft.com/en-ca/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing)

PowerShell ofrece Module Logging y Script Block Logging; los eventos 4103 y
4104 proporcionan contexto útil, pero pueden generar volumen y contenido
confidencial. Se recomienda Protected Event Logging y configuración centralizada,
no que el agente cambie políticas silenciosamente:

- [about_Logging_Windows — PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows)
- [WindowsPowerShell Policy CSP — Microsoft Learn](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowspowershell)

Microsoft Defender Attack Surface Reduction apunta precisamente a conductas
como scripts que descargan archivos, scripts ofuscados e inyección de procesos.
La recomendación de despliegue es Audit primero, medir ruido y después Block
con exclusiones gobernadas por la organización:

- [Configure Attack Surface Reduction rules — Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/threat-protection/microsoft-defender-atp/enable-attack-surface-reduction)

MITRE ATT&CK mantiene detecciones para creación de procesos, PowerShell,
persistencia, inyección y Browser Session Hijacking. BastionOps usa esas
familias como referencia conductual, no como una lista de firmas:

- [MITRE ATT&CK Enterprise techniques](https://attack.mitre.org/techniques/)
- [MITRE DET0507 — Browser Session Hijacking](https://attack.mitre.org/detectionstrategies/DET0507/)

### Telemetría adversarial y aprendizaje seguro

La evaluación simulada cubre cuatro evasiones que no requieren ejecutar
malware: modificar una línea, eliminar una línea intermedia, producir JSON
inválido y silenciar un colector. La respuesta esperada es degradar confianza
y conservar una señal de integridad/health, nunca convertir la ausencia de
eventos en evidencia de que el host está limpio. MITRE documenta la detección
de limpieza de Event Logs mediante una cadena de comportamiento, incluyendo
el evento 1102 y el contexto de creación de procesos; esa lógica respalda la
decisión de correlacionar salud, procesos y cambios de logging:

- [MITRE DET0532 — Clear Windows Event Logs via Behavioral Chain](https://attack.mitre.org/detectionstrategies/DET0532/)
- [Microsoft Defender Tamper Protection overview](https://learn.microsoft.com/en-ie/defender-endpoint/tamper-protection-overview)
- [CISA joint guidance on comprehensive and tamper-resistant logging](https://www.cisa.gov/sites/default/files/2025-08/joint-advisory-cisa-identifies-areas-for-cyber-hygiene-improvement-after-conducting-proactive-threat-hunt-508c.pdf)
- [ServiceBase.OnStart — Microsoft Learn](https://learn.microsoft.com/dotnet/api/system.serviceprocess.servicebase.onstart)
- [Configuring a Service Using SC — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/services/configuring-a-service-using-sc)
- [SERVICE_FAILURE_ACTIONS_FLAG — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actions_flag)

NIST clasifica por separado la evasión y el data/model poisoning. En
BastionOps, el componente experimental es una memoria logística online
pequeña, explicable y acotada: únicamente aplica un bonus limitado después de
haber aprendido; jamás sustituye las reglas conductuales ni puede disminuir
una señal determinista. No se entrena con cada proceso, porque el aprendizaje
continuo basado en entradas controlables por un atacante es precisamente una
superficie de poisoning:

- [NIST Adversarial Machine Learning: Taxonomy and Terminology](https://www.nist.gov/publications/adversarial-machine-learning-taxonomy-and-terminology-attacks-and-mitigations)
- [NIST AI 100-2e2025 report](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-2e2025.pdf)

## Resultado de la evaluación

La aplicación responde adecuadamente como sensor host-based en modo monitor:

1. observa procesos y relaciones padre-hijo;
2. redacta argumentos sensibles;
3. etiqueta comportamiento sin depender de hash;
4. correlaciona ejecución, evasión, persistencia y red;
5. agrupa eventos en incidentes explicables;
6. conserva evidencia estructurada;
7. mantiene protección user-mode si un sensor opcional falla;
8. hace visible la salud de los sensores y la integridad del almacén local;
9. no permite que los eventos sin revisar envenenen la memoria adaptativa;
10. no ejecuta acciones destructivas por una señal aislada.

No debe presentarse todavía como sustituto único de Defender/EDR. Las brechas
principales restantes son cobertura de servicios/WMI persistence, observación
de handles y sesiones privilegiadas, conexiones de muy corta duración,
integridad/recuperación externa del servicio, autenticación fuerte para
feedback de aprendizaje y validación en varias versiones de Windows. La
cadena local no puede demostrar que un administrador borró todo el almacén:
ese límite solo se resuelve con un destino independiente. Son límites de
cobertura y confianza operacional, no dependencias de firmas. La operación
como `LocalSystem` está justificada por la visibilidad host-wide, pero eleva el
impacto de una vulnerabilidad en el agente; por eso el binario debe estar
firmado y el canal de actualización debe estar separado del servicio.

