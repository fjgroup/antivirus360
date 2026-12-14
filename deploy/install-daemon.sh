#!/usr/bin/env bash
# Instala/actualiza antivirus360d, el CLI a360 y la integración con Monit/Argos.
# Uso: sudo ./deploy/install-daemon.sh   (A360_ROOT=/opt/antivirus360 por defecto)
set -euo pipefail

ROOT=${A360_ROOT:-/opt/antivirus360}
SRC=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
VENV=${A360_VENV:-$ROOT/daemon/.venv}
SOCKET_DIR=${A360_SOCKET_DIR:-/.socket/antivirus360}
STATE_DIR=${A360_STATE_DIR:-/var/lib/antivirus360}
UNIT=/etc/systemd/system/antivirus360d.service

install -d -m 0755 "$ROOT" "$ROOT/daemon" "$SOCKET_DIR" "$STATE_DIR"

# Código del daemon (no copiar encima de sí mismo cuando se ejecuta desde la instalación).
if [ "$SRC/daemon/src" != "$ROOT/daemon/src" ]; then
  install -d -m 0755 "$ROOT/daemon/src"
  cp -a "$SRC/daemon/src/." "$ROOT/daemon/src/"
  cp -a "$SRC/daemon/pyproject.toml" "$ROOT/daemon/"
fi
for DIR in php-ast-worker rules; do
  if [ -d "$SRC/$DIR" ] && [ "$SRC/$DIR" != "$ROOT/$DIR" ]; then
    install -d -m 0755 "$ROOT/$DIR"
    cp -a "$SRC/$DIR/." "$ROOT/$DIR/"
  fi
done

# Dependencias del worker AST: nikic/php-parser no se versiona en el repo.
if [ -f "$ROOT/php-ast-worker/composer.json" ] \
   && [ ! -f "$ROOT/php-ast-worker/vendor/autoload.php" ]; then
  if command -v composer >/dev/null 2>&1; then
    ( cd "$ROOT/php-ast-worker" \
      && COMPOSER_ALLOW_SUPERUSER=1 composer install --no-interaction --no-progress )
  else
    echo "a360: aviso: falta composer; el worker AST no estará disponible" >&2
  fi
fi

if [ ! -x "$VENV/bin/python" ]; then
  python3 -m venv "$VENV"
fi
if ! "$VENV/bin/python" -c 'import yara' 2>/dev/null; then
  "$VENV/bin/pip" install -q yara-python || echo "a360: aviso: YARA no se pudo instalar" >&2
fi
if ! "$VENV/bin/python" -c 'import pymysql' 2>/dev/null; then
  "$VENV/bin/pip" install -q PyMySQL || echo "a360: aviso: PyMySQL no se pudo instalar" >&2
fi

# Unidad systemd con las rutas de esta instalación y timers auxiliares.
sed -e "s|^\[Service\]$|[Service]\nEnvironment=PYTHONPATH=$ROOT/daemon/src|" \
    -e "s|/opt/antivirus360/venv/bin/python|$VENV/bin/python|g" \
    -e "s|/opt/antivirus360|$ROOT|g" \
    "$SRC/deploy/systemd/antivirus360d.service" > "$UNIT"
for EXTRA in antivirus360-scan.service antivirus360-scan.timer \
             antivirus360-compare.service antivirus360-compare.timer \
             antivirus360-health.service antivirus360-health.timer; do
  install -m 0644 "$SRC/deploy/systemd/$EXTRA" "/etc/systemd/system/$EXTRA"
done
systemctl daemon-reload
systemctl enable antivirus360d >/dev/null
systemctl restart antivirus360d
sleep 1
if ! systemctl is-active --quiet antivirus360d; then
  journalctl -u antivirus360d -n 20 --no-pager || true
  echo "a360: el daemon no arrancó" >&2
  exit 1
fi

# CLI corto y utilidades.
for BIN in a360 a360-compare a360-healthcheck a360-healthguard; do
  install -m 0755 "$SRC/deploy/scripts/$BIN" "/usr/local/bin/$BIN"
done

# Timers: escaneo semanal (A360), comparación mensual (A360+ClamAV) y salud.
systemctl enable --now antivirus360-scan.timer antivirus360-compare.timer \
    antivirus360-health.timer >/dev/null

# Monit/Argos: reinicia el daemon si se cuelga o deja de responder.
if [ -d /etc/monit.d ]; then
  install -m 0644 "$SRC/deploy/monit/antivirus360.conf" /etc/monit.d/antivirus360.conf
  monit reload >/dev/null 2>&1 || true
fi

echo "Daemon instalado en $ROOT (socket $SOCKET_DIR/daemon.sock)."
systemctl is-active antivirus360d
