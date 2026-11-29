# Probar BastionOps en Windows sin arriesgar este equipo

Todo se hace dentro de **Windows Sandbox**: una copia desechable de Windows.
Lo que BastionOps haga ahí (servicio, reglas de Firewall, tarea programada)
desaparece al cerrar la ventana. El Firewall del Sandbox no es el de tu PC.

## 0. Activar Windows Sandbox (una sola vez)

PowerShell **como administrador** en tu PC:

    Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All

Reinicia cuando lo pida.

## 1. Abrir la prueba

Desde la carpeta del proyecto, una sola vez (genera el archivo con las rutas
de tu equipo):

    powershell -ExecutionPolicy Bypass -File .\tests\manual\Crear-Sandbox.ps1

Luego doble clic en `tests\manual\BastionOps-Prueba.wsb`. Se abre el Sandbox
con la carpeta `C:\BastionOps-release` (solo lectura) que contiene el instalador.

## 2. Lista de comprobación (dentro del Sandbox)

Abre PowerShell **como administrador dentro del Sandbox** para los comandos.

| # | Paso | Resultado esperado |
|---|---|---|
| 1 | Doble clic en `BastionOps-Setup-2.4.0-win-x64.exe` → Instalar | Termina con "instalado y verificado". Aviso de "sin firma digital" (normal en pruebas) |
| 2 | `Get-Service CDSDaemon` | `Running` |
| 3 | `Test-NetConnection 1.1.1.1 -Port 443` | `TcpTestSucceeded : True` (la red sigue funcionando) |
| 4 | `schtasks /Query /TN "\BastionOps\NetworkFailsafe" /V /FO LIST \| Select-String "Tarea que se ejecutará\|Task To Run"` | La tarea existe y ejecuta `C:\Program Files\BastionOps\bastionops-failsafe.exe --network-failsafe --quiet` |
| 5 | Inicio > BastionOps > Consola de operaciones → "Aislar equipo 2 h" | `Test-NetConnection` del paso 3 ahora da `False` |
| 6 | `Get-Content C:\ProgramData\BastionOps\state\panic-lease.json` | Muestra `expires_utc` ≈ 2 h después |
| 7 | Inicio > BastionOps > **Restaurar conectividad** → acepta el permiso → escribe `S` | La ventana dice "LISTO: no queda ningún bloqueo de BastionOps"; el paso 3 vuelve a `True`. El servicio queda desactivado: reactívalo con `& "C:\Program Files\BastionOps\BastionOpsSetup.exe" --repair` |
| 7b | Copia `C:\BastionOps-release\BastionOps-RecuperarRed-2.4.0-win-x64.exe` al escritorio del Sandbox, aísla otra vez y ábrelo con doble clic | Igual que el paso 7, sin necesitar nada instalado |
| 8 | **Prueba del vencimiento**: aísla de nuevo (paso 5), luego edita el plazo para que ya esté vencido: `'{"expires_utc":"2020-01-01T00:00:00Z"}' \| Set-Content C:\ProgramData\BastionOps\state\panic-lease.json` y ejecuta `schtasks /Run /TN "\BastionOps\NetworkFailsafe"` | En menos de 1 minuto el paso 3 vuelve a `True` sin que hagas nada más |
| 9 | Igual que el 8 pero deteniendo antes el servicio (`Stop-Service CDSDaemon`) | La tarea igual quita el bloqueo: no depende del servicio |
| 10 | Configuración > Aplicaciones > BastionOps > Desinstalar | Servicio, tarea y reglas eliminados; el paso 3 da `True` |

Registro del instalador: `C:\ProgramData\BastionOps\logs\installer.log`.
Si algo falla, copia ese archivo (o una captura) antes de cerrar el Sandbox:
al cerrarlo se pierde todo.

## Qué no cubre el Sandbox

- **Reinicios**: el Sandbox no conserva estado tras apagarse, así que la
  limpieza "al arrancar Windows" se prueba en una máquina virtual de Hyper-V
  con punto de control (checkpoint), no aquí.
- Equipos reales de clientes: solo después de pasar esta lista y la de la VM.
