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

# Secretos HMAC separados: panel.secret (solo root/CLI) y panel.token (solo panel ApisCP),
# además del directorio para tokens aislados por sitio.
SECRET_DIR=${A360_CONFIG_DIR:-/etc/antivirus360}
SECRET_FILE="$SECRET_DIR/panel.secret"
PANEL_TOKEN_FILE="$SECRET_DIR/panel.token"
TOKENS_DIR="$SECRET_DIR/tokens"
NOTIFY_FILE="$SECRET_DIR/notify.json"
install -d -m 0700 "$SECRET_DIR" "$TOKENS_DIR"
if [ ! -s "$SECRET_FILE" ]; then
  ( umask 077; python3 -c 'import secrets; print(secrets.token_hex(32))' > "$SECRET_FILE" )
  chmod 0600 "$SECRET_FILE"
fi
if [ ! -s "$PANEL_TOKEN_FILE" ]; then
  ( umask 077; python3 -c 'import secrets; print(secrets.token_hex(32))' > "$PANEL_TOKEN_FILE" )
  chmod 0600 "$PANEL_TOKEN_FILE"
fi
# Correo del administrador para avisos (si se indicó en install.sh o por entorno).
if [ -n "${A360_ADMIN_EMAIL:-}" ]; then
  python3 - "$NOTIFY_FILE" "$A360_ADMIN_EMAIL" <<'PY'
import json, os, sys
path, email = sys.argv[1], sys.argv[2].strip()
try:
    data = json.load(open(path, encoding="utf-8"))
    if not isinstance(data, dict):
        data = {}
except Exception:
    data = {}
data["admin_email"] = email
data["enabled"] = True
with open(path, "w", encoding="utf-8") as handle:
    json.dump(data, handle, indent=2, ensure_ascii=False)
    handle.write("\n")
os.chmod(path, 0o600)
PY
  chmod 0600 "$NOTIFY_FILE"
fi
# Secreto del proxy opcional WebShield Nivel B (solo si se activa).
SHIELD_SECRET="$SECRET_DIR/shield.secret"
if [ ! -s "$SHIELD_SECRET" ]; then
  ( umask 077; python3 -c 'import secrets; print(secrets.token_hex(32))' > "$SHIELD_SECRET" )
  chmod 0600 "$SHIELD_SECRET"
fi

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
    -e "s|/etc/antivirus360|$SECRET_DIR|g" \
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

# WebShield Nivel B (proxy con desafío JS): opcional y solo opt-in. Se instala
# la unidad si el administrador indica A360_WEBSHIELD_LISTEN y
# A360_WEBSHIELD_BACKEND; nunca se activa por defecto ni toca Apache.
WEBSHIELD_UNIT=/etc/systemd/system/antivirus360-webshield.service
if [ -n "${A360_WEBSHIELD_LISTEN:-}" ] && [ -n "${A360_WEBSHIELD_BACKEND:-}" ]; then
  SHIELD_USER=antivirus360-shield
  if ! id -u "$SHIELD_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /nonexistent --shell /sbin/nologin "$SHIELD_USER"
  fi
  chgrp "$SHIELD_USER" "$SECRET_DIR"
  chmod 0710 "$SECRET_DIR"
  chown "root:$SHIELD_USER" "$SHIELD_SECRET"
  chmod 0640 "$SHIELD_SECRET"

  SHIELD_TTL=${A360_WEBSHIELD_COOKIE_TTL:-86400}
  if ! printf '%s' "$A360_WEBSHIELD_LISTEN" | grep -Eq '^[A-Za-z0-9.\[\]:-]+$' \
     || ! printf '%s' "$A360_WEBSHIELD_BACKEND" | grep -Eq '^[A-Za-z0-9.\[\]:-]+$' \
     || ! printf '%s' "$SHIELD_TTL" | grep -Eq '^[0-9]+$'; then
    echo "a360: error: parámetros de WebShield inválidos" >&2
    exit 1
  fi
  SHIELD_EXTRA=""
  [ "${A360_WEBSHIELD_SECURE:-0}" = "1" ] && SHIELD_EXTRA="--cookie-secure"
  [ "${A360_WEBSHIELD_TRUST_PROXY:-0}" = "1" ] && SHIELD_EXTRA="$SHIELD_EXTRA --trust-proxy"
  # El paquete antivirus360 no se instala en el venv: se expone por PYTHONPATH,
  # igual que en antivirus360d.service, para que `-m antivirus360` funcione.
  if ! PYTHONPATH="$ROOT/daemon/src" "$VENV/bin/python" -c 'import antivirus360, antivirus360.webshield' 2>/dev/null; then
    echo "a360: aviso: el venv de WebShield no puede importar antivirus360; revisa $ROOT/daemon/src" >&2
  fi
  sed -e "s|^\[Service\]$|[Service]\nEnvironment=PYTHONPATH=$ROOT/daemon/src|" \
      -e "s|/opt/antivirus360/daemon/.venv/bin/python|$VENV/bin/python|g" \
      -e "s|/opt/antivirus360|$ROOT|g" \
      -e "s|--listen 127.0.0.1:8081|--listen $A360_WEBSHIELD_LISTEN|g" \
      -e "s|--backend 127.0.0.1:8080|--backend $A360_WEBSHIELD_BACKEND|g" \
      -e "s|--cookie-ttl 86400|--cookie-ttl $SHIELD_TTL $SHIELD_EXTRA|g" \
      -e "s|/etc/antivirus360|$SECRET_DIR|g" \
      "$SRC/deploy/systemd/antivirus360-webshield.service" > "$WEBSHIELD_UNIT"
  systemctl daemon-reload
  systemctl enable --now antivirus360-webshield >/dev/null
  echo "WebShield Nivel B activo en $A360_WEBSHIELD_LISTEN -> $A360_WEBSHIELD_BACKEND"
fi

# Defensas complementarias: ModSecurity (WAF), Fail2ban y Snuffleupagus.
# Solo se escriben configuraciones; si el paquete no está instalado se avisa y
# se continúa. No se reinician servicios: se indica cómo recargarlos.
MODSEC_DIR=/etc/httpd/modsecurity.d
if [ -f "$SRC/rules/modsecurity/antivirus360.conf" ] \
   && { [ -d "$MODSEC_DIR" ] \
        || { command -v httpd >/dev/null 2>&1 \
             && httpd -M 2>/dev/null | grep -q 'security2_module'; }; }; then
  install -d -m 0755 "$MODSEC_DIR"
  install -m 0644 "$SRC/rules/modsecurity/antivirus360.conf" \
      "$MODSEC_DIR/antivirus360.conf"
  echo "ModSecurity: reglas en $MODSEC_DIR/antivirus360.conf (recarga httpd para aplicarlas)."
else
  echo "a360: aviso: ModSecurity no está instalado; se omiten sus reglas" >&2
fi

if [ -d /etc/fail2ban ]; then
  install -d -m 0755 /etc/fail2ban/filter.d /etc/fail2ban/jail.d
  install -m 0644 "$SRC/deploy/fail2ban/filter.d/antivirus360-modsec.conf" \
      /etc/fail2ban/filter.d/antivirus360-modsec.conf
  install -m 0644 "$SRC/deploy/fail2ban/jail.d/99-antivirus360.local" \
      /etc/fail2ban/jail.d/99-antivirus360.local
  echo "Fail2ban: filtro y jail instalados (recarga fail2ban para aplicarlos)."
else
  echo "a360: aviso: Fail2ban no está instalado; se omite su configuración" >&2
fi

SNUFFLE_SRC="$SRC/rules/snuffleupagus/antivirus360.rules"
SNUFFLE_FILE="$SECRET_DIR/snuffleupagus.rules"
SNUFFLE_READY=0
if command -v php >/dev/null 2>&1 \
   && php -m 2>/dev/null | grep -qi snuffleupagus; then
  SNUFFLE_READY=1
elif compgen -G '/etc/php.d/*snuffle*' >/dev/null 2>&1; then
  SNUFFLE_READY=1
fi
if [ -f "$SNUFFLE_SRC" ] && [ "$SNUFFLE_READY" -eq 1 ]; then
  # Clave única por servidor: se conserva entre ejecuciones para no invalidar
  # las cookies/HMAC que ya emitió el módulo.
  SP_KEY=$(awk -F'"' '/^sp\.global\.secret_key\("/ { print $2; exit }' \
           "$SNUFFLE_FILE" 2>/dev/null) || SP_KEY=""
  if ! printf '%s' "$SP_KEY" | grep -Eq '^[0-9a-fA-F]{64}$'; then
    SP_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
  fi
  (
    umask 077
    {
      printf 'sp.global.secret_key("%s");\n' "$SP_KEY"
      sed '/^# sp\.global\.secret_key("CAMBIAR_POR_32_BYTES_ALEATORIOS");/d' "$SNUFFLE_SRC"
    } > "$SNUFFLE_FILE"
  )
  chmod 0600 "$SNUFFLE_FILE"
  echo "Snuffleupagus: reglas en $SNUFFLE_FILE; añade sp.configuration_file=$SNUFFLE_FILE al php.ini."
else
  echo "a360: aviso: Snuffleupagus no está instalado; se omiten sus reglas" >&2
fi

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
