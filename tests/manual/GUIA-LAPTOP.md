# BastionOps en tu laptop: instalar, recuperar y reparar

> Copia al **Escritorio** y a una **USB** antes de instalar:
> `build\release\BastionOps-RecuperarRed-2.4.0-win-x64.exe` (recuperación en un
> doble clic, 0.4 MB, no necesita nada instalado), `RECUPERAR-RED-BastionOps.cmd`
> y esta guía. Si te quedas sin red no podrás abrir el chat.

## A. Antes de instalar (5 minutos)

PowerShell **como administrador**:

```powershell
# 1. Punto de restauración de Windows
Enable-ComputerRestore -Drive "C:\"
Checkpoint-Computer -Description "Antes de BastionOps" -RestorePointType MODIFY_SETTINGS

# 2. Copia completa de tu Firewall actual
netsh advfirewall export "$env:USERPROFILE\Desktop\firewall-antes-bastionops.wfw"

# 3. Verificar que el instalador no está alterado
cd "<carpeta del proyecto BastionOps-dev>\build\release"
Get-FileHash .\BastionOps-Setup-2.4.0-win-x64.exe
Get-Content .\SHA256SUMS.txt     # el Hash debe coincidir con la línea del .exe
```

Copia al Escritorio y a la USB: `BastionOps-RecuperarRed-2.4.0-win-x64.exe`
(de `build\release`), `RECUPERAR-RED-BastionOps.cmd` y esta guía (`tests\manual\`).

## B. Instalar, paso a paso

1. Abre `build\release` y haz doble clic en `BastionOps-Setup-2.4.0-win-x64.exe`.
2. Si aparece "Windows protegió su PC": **Más información → Ejecutar de todas
   formas** (es normal: aún no tiene firma digital).
3. Acepta el permiso de administrador (UAC).
4. Pulsa **Instalar / reparar BastionOps** y espera (1–3 min). La ventana dice
   en qué paso va.
5. Debe terminar con "instalado y verificado". Si falla, el instalador deshace
   todo solo y te muestra la ruta del registro.
6. Comprueba (PowerShell normal):
   ```powershell
   Get-Service CDSDaemon                         # Running
   Test-NetConnection 1.1.1.1 -Port 443          # TcpTestSucceeded : True
   ```

Instalación sin ventanas (alternativa):
`.\BastionOps-Setup-2.4.0-win-x64.exe --install --quiet` (código 0 = éxito).

## C. Si te quedas sin red: recuperar (de más fácil a más fuerte)

1. **Inicio > BastionOps > Restaurar conectividad** (acepta el permiso,
   escribe `S`). Detiene y desactiva el servicio y quita sus reglas.
2. **Desde el Escritorio o la USB**: doble clic en
   `BastionOps-RecuperarRed-2.4.0-win-x64.exe` → permiso → `S`. No depende de
   BastionOps ni de .NET. O en PowerShell como administrador:
   ```powershell
   & "C:\Program Files\BastionOps\bastionops-failsafe.exe" --restore-network --disable-service
   ```
3. **Respaldo sin ejecutables**: clic derecho en
   `RECUPERAR-RED-BastionOps.cmd` → *Ejecutar como administrador*.
4. A mano, en CMD como administrador:
   ```bat
   sc stop CDSDaemon
   sc config CDSDaemon start= disabled
   netsh advfirewall firewall delete rule name="BastionOps_Panic_Block_Outbound"
   netsh advfirewall firewall delete rule name="BastionOps_Panic_Block_Inbound"
   netsh advfirewall firewall delete rule name="CDS_Default_Block_Outbound"
   del "%ProgramData%\BastionOps\state\panic-lease.json"
   ```
5. **Si Windows no responde bien**: Configuración > Sistema > Recuperación >
   Inicio avanzado > Reiniciar ahora > Solucionar problemas > Opciones
   avanzadas > Configuración de inicio > Reiniciar > tecla **5** (Modo seguro
   con funciones de red). BastionOps no arranca en Modo seguro. Ejecuta el
   paso 3 o 4 y reinicia normal.
6. **Último recurso** (reemplaza TODO el Firewall por tu copia previa):
   ```powershell
   netsh advfirewall import "$env:USERPROFILE\Desktop\firewall-antes-bastionops.wfw"
   ```
   o Restaurar sistema (`rstrui.exe`) al punto "Antes de BastionOps".

No uses `netsh advfirewall reset`: borra también reglas que no son de BastionOps.

Aunque no hagas nada, un aislamiento vence solo (2 h) y la tarea de seguridad
quita cualquier bloqueo vencido en ≤ 15 min.

## D. Reparar

```powershell
# Reinstala el agente, el servicio y la tarea de seguridad conservando tu configuración
& "C:\Program Files\BastionOps\BastionOpsSetup.exe" --repair

# Si usaste los pasos C.1 a C.4 (servicio desactivado), Reparar lo vuelve a activar.
# Si BastionOpsSetup.exe no existe, ejecuta otra vez el instalador original
# (build\release\BastionOps-Setup-2.4.0-win-x64.exe) y elige Instalar / reparar.
```

## E. Desinstalar

- Configuración > Aplicaciones > BastionOps > Desinstalar, o
- `& "C:\Program Files\BastionOps\BastionOpsSetup.exe" --uninstall`

Quita servicio, tarea, reglas y accesos. Los registros quedan en
`C:\ProgramData\BastionOps` por si hay que revisarlos.

## F. Diagnóstico (qué mandarme si algo falla)

```powershell
Get-Service CDSDaemon
schtasks /Query /TN "\BastionOps\NetworkFailsafe"
netsh advfirewall firewall show rule name=all | Select-String "BastionOps|CDS_"
Get-Content C:\ProgramData\BastionOps\logs\installer.log -Tail 50
Get-Content C:\Windows\Temp\BastionOps-service-startup.log -Tail 50
```
