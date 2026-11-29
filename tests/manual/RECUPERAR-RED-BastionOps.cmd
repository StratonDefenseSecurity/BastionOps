@echo off
rem ==========================================================================
rem  BastionOps - recuperacion de red de emergencia (no necesita BastionOps)
rem  Uso: clic derecho > "Ejecutar como administrador"
rem  Solo quita reglas de BastionOps. No toca el resto del Firewall.
rem ==========================================================================
setlocal

net session >nul 2>&1
if errorlevel 1 (
    echo.
    echo  Este archivo debe ejecutarse como ADMINISTRADOR.
    echo  Clic derecho sobre el archivo ^> "Ejecutar como administrador".
    echo.
    pause
    exit /b 1
)

echo.
echo [1/4] Deteniendo el servicio de BastionOps y evitando que arranque solo...
sc stop CDSDaemon >nul 2>&1
sc config CDSDaemon start= disabled >nul 2>&1

echo [2/4] Quitando las reglas de bloqueo de BastionOps...
for %%R in (BastionOps_Panic_Block_Outbound BastionOps_Panic_Block_Inbound CDS_Default_Block_Outbound BastionOps_Panic_Block) do (
    netsh advfirewall firewall delete rule name="%%R" >nul 2>&1
)

echo [3/4] Borrando el plazo de aislamiento...
del /f /q "%ProgramData%\BastionOps\state\panic-lease.json" >nul 2>&1
del /f /q "%ProgramData%\BastionOps\state\global-outbound-block.approved" >nul 2>&1

echo [4/4] Comprobando...
set LEFT=0
for %%R in (BastionOps_Panic_Block_Outbound BastionOps_Panic_Block_Inbound CDS_Default_Block_Outbound BastionOps_Panic_Block) do (
    netsh advfirewall firewall show rule name="%%R" >nul 2>&1 && (echo   QUEDA la regla %%R & set LEFT=1)
)

echo.
if "%LEFT%"=="0" (
    echo  LISTO: no queda ningun bloqueo de BastionOps.
    echo  El servicio quedo DESACTIVADO. Para reactivarlo use "Reparar".
    echo  Si sigue sin Internet, el problema no es BastionOps: reinicie el equipo.
) else (
    echo  Quedaron reglas. Reinicie en Modo seguro con funciones de red y vuelva a ejecutar este archivo.
)
echo.
pause
