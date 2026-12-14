#!/usr/bin/env bash
# Desinstala antivirus360d, el CLI a360 y la integración con Monit/Argos.
# Uso: sudo ./deploy/uninstall-daemon.sh [--purge]
set -euo pipefail

ROOT=${A360_ROOT:-/opt/antivirus360}
STATE_DIR=${A360_STATE_DIR:-/var/lib/antivirus360}
SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PURGE=0
for ARG in "$@"; do
  [ "$ARG" = "--purge" ] && PURGE=1
done

systemctl disable --now antivirus360d 2>/dev/null || true
rm -f /etc/systemd/system/antivirus360d.service
systemctl daemon-reload 2>/dev/null || true
rm -f /etc/monit.d/antivirus360.conf
monit reload >/dev/null 2>&1 || true
rm -f /usr/local/bin/a360 /usr/local/bin/a360-compare /usr/local/bin/a360-healthcheck
rm -f /.socket/antivirus360/daemon.sock 2>/dev/null || true
rmdir /.socket/antivirus360 2>/dev/null || true

if [ "$PURGE" -eq 1 ]; then
  rm -rf "$STATE_DIR" /etc/antivirus360
  # Reglas de versiones anteriores (WAF y Fail2ban).
  rm -f /etc/httpd/modsecurity.d/antivirus360.conf
  rm -f /etc/fail2ban/filter.d/antivirus360-modsec.conf /etc/fail2ban/jail.d/99-antivirus360.local
  # Conserva un checkout de git; una instalación copiada (p. ej. /opt) sí se borra.
  if [ ! -d "$ROOT/.git" ]; then
    rm -rf "$ROOT"
  fi
fi

echo "Daemon desinstalado."
