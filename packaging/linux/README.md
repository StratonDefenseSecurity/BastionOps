# BastionOps para Linux

Agente de protección de STRATON para Linux x86-64 con systemd (Debian,
Ubuntu, Fedora, RHEL/Rocky/Alma, openSUSE, Arch).

## Instalar

- Debian / Ubuntu: `sudo apt install ./bastionops_VERSION_amd64.deb`
- Cualquier otra distribución: `sudo sh bastionops-VERSION-linux-x64.run`

## Qué vigila

- Procesos nuevos: ejecución desde /tmp, /dev/shm o binarios borrados/memfd,
  shells inversas, descarga-y-ejecuta, mineros, shells lanzadas por el
  servidor web, inyección con LD_PRELOAD.
- Persistencia: cron, unidades systemd, init.d, ld.so.preload, perfiles de
  shell, cuentas (passwd/shadow/sudoers), claves SSH autorizadas, PAM, udev,
  módulos del kernel.
- Red: nuevos puertos en escucha y conexiones a puertos típicos de C2.
- Accesos: fuerza bruta SSH, inicio de sesión directo como root, altas de
  cuentas y cambios de grupos.
- Kernel: módulos cargados después del arranque y cambios de "taint".

BastionOps observa y alerta; **no mata procesos automáticamente**.

## Aislamiento de red (siempre vence)

`sudo bastionops isolate --hours 2 [--allow IP-del-SOC]`

- Usa su propia tabla nftables (`inet bastionops_isolation`); no toca el
  resto del firewall.
- Vence solo (2 h por defecto, máximo 24 h). El agente y el temporizador
  `bastionops-failsafe.timer` (al arrancar y cada 15 min) lo retiran.
- No se guarda en la configuración permanente: reiniciar el equipo siempre lo
  termina.

Recuperación inmediata: `sudo bastionops restore-network`
(o `sudo nft delete table inet bastionops_isolation`).

## Archivos

| Ruta | Contenido |
|---|---|
| `/opt/bastionops/bastionops` | agente (un solo binario, sin dependencias de .NET) |
| `/etc/bastionops/config.json` | configuración (root, 0600) |
| `/var/log/bastionops/` | auditoría |
| `/var/lib/bastionops/` | telemetría con cadena de integridad, estado |

## Comandos

`bastionops status | incidents [--hours N] | integrity | isolate | restore-network | version`
