#!/bin/sh
# BastionOps @VERSION@ - universal Linux installer (x86-64, systemd)
# Works on Debian, Ubuntu, Fedora, RHEL/Rocky/Alma, openSUSE, Arch...
#
#   sudo sh bastionops-@VERSION@-linux-x64.run              install / update
#   sudo sh bastionops-@VERSION@-linux-x64.run --uninstall  remove (keeps logs)
#   sudo sh bastionops-@VERSION@-linux-x64.run --purge      remove everything
#
# On Debian/Ubuntu you can also use the .deb: sudo apt install ./bastionops_@VERSION@_amd64.deb
set -eu

VERSION="@VERSION@"
EXPECTED_SHA256="@SHA256@"
PREFIX=/opt/bastionops
UNITDIR=/etc/systemd/system

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "ejecute como root: sudo sh $0"

uninstall() {
    if [ -d /run/systemd/system ]; then
        systemctl stop bastionops.service bastionops-failsafe.timer >/dev/null 2>&1 || true
        systemctl disable bastionops.service bastionops-failsafe.timer >/dev/null 2>&1 || true
    fi
    # Never leave the host isolated.
    "$PREFIX/bastionops" restore-network >/dev/null 2>&1 \
        || nft delete table inet bastionops_isolation >/dev/null 2>&1 || true
    rm -f "$UNITDIR/bastionops.service" "$UNITDIR/bastionops-failsafe.service" "$UNITDIR/bastionops-failsafe.timer"
    rm -f /usr/local/bin/bastionops
    rm -rf "$PREFIX"
    [ -d /run/systemd/system ] && systemctl daemon-reload || true
    if [ "${1:-}" = "purge" ]; then
        rm -rf /var/lib/bastionops /var/log/bastionops /etc/bastionops
        say "BastionOps eliminado por completo."
    else
        say "BastionOps desinstalado. Registros conservados en /var/log/bastionops (use --purge para borrarlos)."
    fi
}

case "${1:-}" in
    --uninstall) uninstall; exit 0 ;;
    --purge) uninstall purge; exit 0 ;;
    ""|--install) ;;
    *) die "opción desconocida: $1 (use --uninstall o --purge)" ;;
esac

[ "$(uname -s)" = "Linux" ] || die "este instalador es para Linux"
case "$(uname -m)" in x86_64|amd64) ;; *) die "arquitectura no soportada: $(uname -m) (se requiere x86-64)" ;; esac
[ -d /run/systemd/system ] || die "se requiere systemd"
command -v sha256sum >/dev/null 2>&1 || die "falta sha256sum (coreutils)"
command -v tar >/dev/null 2>&1 || die "falta tar"
command -v nft >/dev/null 2>&1 || say "Aviso: nftables no está instalado; el aislamiento de red no estará disponible hasta instalarlo."

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT INT TERM
LINE=$(awk '/^__BASTIONOPS_PAYLOAD_BELOW__$/ { print NR + 1; exit 0 }' "$0")
[ -n "$LINE" ] || die "instalador dañado (sin contenido)"
tail -n +"$LINE" "$0" | tar -xzf - -C "$WORK" || die "instalador dañado (no se pudo extraer)"

ACTUAL_SHA256=$(sha256sum "$WORK/bastionops" | cut -d' ' -f1)
[ "$ACTUAL_SHA256" = "$EXPECTED_SHA256" ] || die "la huella SHA-256 del agente no coincide: el instalador fue alterado"

say "Instalando BastionOps $VERSION..."
if [ -d /run/systemd/system ]; then
    systemctl stop bastionops.service >/dev/null 2>&1 || true
fi

install -d -m 0755 "$PREFIX"
install -m 0755 "$WORK/bastionops" "$PREFIX/bastionops.new"
mv -f "$PREFIX/bastionops.new" "$PREFIX/bastionops"
printf '%s  %s\n' "$EXPECTED_SHA256" "$PREFIX/bastionops" > "$PREFIX/bastionops.sha256"
chmod 0644 "$PREFIX/bastionops.sha256"
install -d -m 0755 /usr/share/doc/bastionops
install -m 0644 "$WORK/README.md" /usr/share/doc/bastionops/README.md
ln -sf "$PREFIX/bastionops" /usr/local/bin/bastionops

install -d -m 0700 /etc/bastionops /var/lib/bastionops /var/lib/bastionops/state /var/log/bastionops
if [ ! -f /etc/bastionops/config.json ]; then
    install -m 0600 "$WORK/config.json" /etc/bastionops/config.json
else
    install -m 0600 "$WORK/config.json" /etc/bastionops/config.json.new
    say "Se conservó su configuración; la nueva por defecto está en /etc/bastionops/config.json.new"
fi

for unit in bastionops.service bastionops-failsafe.service bastionops-failsafe.timer; do
    install -m 0644 "$WORK/$unit" "$UNITDIR/$unit"
done

"$PREFIX/bastionops" network-failsafe >/dev/null 2>&1 || true
systemctl daemon-reload
systemctl enable bastionops.service bastionops-failsafe.timer >/dev/null 2>&1
systemctl start bastionops-failsafe.timer
systemctl restart bastionops.service

sleep 3
if systemctl is-active --quiet bastionops.service; then
    say "BastionOps $VERSION instalado y en ejecución."
else
    say "Aviso: el servicio no quedó activo. Revise: journalctl -u bastionops.service"
fi
say "Estado: sudo bastionops status | Recuperación de red: sudo bastionops restore-network"
say "Desinstalar: sudo sh $0 --uninstall"
exit 0
__BASTIONOPS_PAYLOAD_BELOW__
