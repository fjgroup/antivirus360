#!/usr/bin/env bash
# Instalación completa de Antivirus360 en un servidor ApisCP.
#
#   sudo ./deploy/install.sh              # instala o repara (idempotente)
#   sudo ./deploy/install.sh --dry-run    # muestra lo que haría
#   sudo ./deploy/install.sh --with-snuffleupagus
#
# Variables: A360_ROOT (/opt/antivirus360), APNSCP_ROOT (/usr/local/apnscp),
#            PYTHON_BIN (python3)
set -euo pipefail

ROOT=${A360_ROOT:-/opt/antivirus360}
APNSCP_ROOT=${APNSCP_ROOT:-/usr/local/apnscp}
PYTHON_BIN=${PYTHON_BIN:-python3}
DRY_RUN=0
WITH_SNUF=0

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --with-snuffleupagus) WITH_SNUF=1 ;;
    -h|--help) sed -n 2,12p "$0"; exit 0 ;;
    *) echo "opción desconocida: $arg" >&2; exit 2 ;;
  esac
done

SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
step() { printf '\n== %s ==\n' "$*"; }
run() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}
run_shell() {
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] bash -c %s\n' "$1"
  else
    bash -c "$1"
  fi
}

[ "$(id -u)" -eq 0 ] || { echo "ejecuta como root" >&2; exit 2; }

step "1/8  Código en $ROOT"
run install -d -m 0755 "$ROOT"
for component in daemon php-ast-worker rules deploy apiscp-plugin; do
  run install -d -m 0755 "$ROOT/$component"
  run cp -a "$SRC/$component/." "$ROOT/$component/"
done

step "2/8  Entorno Python y worker AST"
if [ ! -x "$ROOT/venv/bin/python" ]; then
  run "$PYTHON_BIN" -m venv "$ROOT/venv"
fi
run "$ROOT/venv/bin/pip" install -q --upgrade pip
run "$ROOT/venv/bin/pip" install -q "$ROOT/daemon" pymysql
if [ -f "$ROOT/php-ast-worker/composer.json" ]; then
  run_shell "cd '$ROOT/php-ast-worker' && COMPOSER_ALLOW_SUPERUSER=1 composer install --no-interaction --no-progress"
fi

step "3/8  Directorios, socket y estado"
run install -d -m 0755 /.socket/antivirus360
run install -d -m 0700 /var/lib/antivirus360
run install -d -m 0750 /etc/antivirus360
run install -d -m 0750 /etc/antivirus360/rules/yara

step "4/8  Reglas (YARA, ModSecurity, Snuffleupagus)"
run cp -a "$SRC/rules/yara/." /etc/antivirus360/rules/yara/
run install -m 0644 "$SRC/rules/modsecurity/antivirus360.conf" /etc/httpd/modsecurity.d/antivirus360.conf
run install -m 0600 "$SRC/rules/snuffleupagus/antivirus360.rules" /etc/antivirus360/snuffleupagus.rules
run httpd -t
if [ "$WITH_SNUF" -eq 1 ]; then
  run_shell 'build=$(mktemp -d) && git clone --depth 1 https://github.com/jvoisin/snuffleupagus.git "$build/sp" && cd "$build/sp" && phpize && ./configure --enable-snuffleupagus && make -j4 && make install'
fi

step "5/8  Servicios systemd"
run install -m 0644 "$SRC/deploy/systemd/antivirus360d.service" /etc/systemd/system/
run install -m 0644 "$SRC/deploy/systemd/antivirus360-scan.service" /etc/systemd/system/
run install -m 0644 "$SRC/deploy/systemd/antivirus360-scan.timer" /etc/systemd/system/
run systemctl daemon-reload
run systemctl enable --now antivirus360d
run systemctl enable --now antivirus360-scan.timer

step "6/8  Monitoreo y firewall (Monit/Argos + Fail2ban)"
run install -m 0755 "$SRC/deploy/scripts/a360-healthcheck" /usr/local/bin/a360-healthcheck
run install -m 0755 "$SRC/deploy/scripts/a360-compare" /usr/local/bin/a360-compare
run install -m 0644 "$SRC/deploy/monit/antivirus360.conf" /etc/monit.d/antivirus360.conf
run install -m 0644 "$SRC/deploy/fail2ban/filter.d/antivirus360-modsec.conf" /etc/fail2ban/filter.d/
run install -m 0644 "$SRC/deploy/fail2ban/jail.d/99-antivirus360.local" /etc/fail2ban/jail.d/
run monit -t
run monit reload
run fail2ban-client reload

step "7/8  Integración con el panel ApisCP (admin + cliente)"
run env APNSCP_ROOT="$APNSCP_ROOT" "$ROOT/deploy/install-apiscp-plugin.sh"

step "8/8  Verificación"
run systemctl is-active antivirus360d
run /usr/local/bin/a360-healthcheck
run php -l "$APNSCP_ROOT/lib/modules/antivirus360.php"
run php -l "$APNSCP_ROOT/apps/antivirus360/antivirus360.php"
printf '\nInstalación completada. Abre el panel: %s/apps/antivirus360\n' "$APNSCP_ROOT"
