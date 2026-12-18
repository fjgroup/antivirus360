#!/usr/bin/env bash
# Desinstala antivirus360d, el CLI a360 y la integración con Monit/Argos.
# Uso: sudo ./deploy/uninstall-daemon.sh [--purge]
set -euo pipefail

ROOT=${A360_ROOT:-/opt/antivirus360}
STATE_DIR=${A360_STATE_DIR:-/var/lib/antivirus360}
SOCKET_DIR=${A360_SOCKET_DIR:-/.socket/antivirus360}
CONFIG_DIR=${A360_CONFIG_DIR:-/etc/antivirus360}
SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PURGE=0
for ARG in "$@"; do
  [ "$ARG" = "--purge" ] && PURGE=1
done

systemctl disable --now antivirus360-health.timer antivirus360-scan.timer \
    antivirus360-compare.timer 2>/dev/null || true
systemctl disable --now antivirus360d antivirus360-webshield 2>/dev/null || true
rm -f /etc/systemd/system/antivirus360d.service \
      /etc/systemd/system/antivirus360-webshield.service \
      /etc/systemd/system/antivirus360-scan.service \
      /etc/systemd/system/antivirus360-scan.timer \
      /etc/systemd/system/antivirus360-compare.service \
      /etc/systemd/system/antivirus360-compare.timer \
      /etc/systemd/system/antivirus360-health.service \
      /etc/systemd/system/antivirus360-health.timer
systemctl daemon-reload 2>/dev/null || true
rm -f /etc/monit.d/antivirus360.conf
monit reload >/dev/null 2>&1 || true
rm -f /usr/local/bin/a360 /usr/local/bin/a360-compare \
      /usr/local/bin/a360-healthcheck /usr/local/bin/a360-healthguard
rm -f "$SOCKET_DIR/daemon.sock" 2>/dev/null || true
rmdir "$SOCKET_DIR" 2>/dev/null || true

if [ "$PURGE" -eq 1 ]; then
  rm -rf "$STATE_DIR" "$CONFIG_DIR"
  # Reglas de versiones anteriores (WAF por sitio, ModSecurity y Fail2ban).
  rm -f /etc/httpd/modsecurity.d/antivirus360.conf /etc/httpd/conf/site*/antivirus360-waf.conf
  rm -f /etc/fail2ban/filter.d/antivirus360-modsec.conf /etc/fail2ban/jail.d/99-antivirus360.local
  fail2ban-client reload >/dev/null 2>&1 || true
fi

# El código se retira siempre; se conserva un checkout de git (repo == instalación).
if [ ! -d "$ROOT/.git" ]; then
  rm -rf "$ROOT"
fi

echo "Daemon desinstalado."
