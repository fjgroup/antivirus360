#!/usr/bin/env bash
# Instala el plugin de Antivirus360 en un servidor ApisCP.
# Uso: sudo ./deploy/install-apiscp-plugin.sh
set -euo pipefail

APNSCP_ROOT=${APNSCP_ROOT:-/usr/local/apnscp}
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SRC="$HERE/../apiscp-plugin"

install -d -m 0755 "$APNSCP_ROOT/apps/antivirus360/views"
install -m 0644 "$SRC/apps/antivirus360/application.yml" "$APNSCP_ROOT/apps/antivirus360/"
install -m 0644 "$SRC/apps/antivirus360/antivirus360.php" "$APNSCP_ROOT/apps/antivirus360/"
install -m 0644 "$SRC/apps/antivirus360/routes.php" "$APNSCP_ROOT/apps/antivirus360/"
install -m 0644 "$SRC/apps/antivirus360/views/index.blade.php" "$APNSCP_ROOT/apps/antivirus360/views/"
# Inyecta el token HMAC propio del panel (panel.token) y su key_id ("panel")
# sin exponer nunca el secreto de root (panel.secret) al módulo PHP.
CONFIG_DIR=${A360_CONFIG_DIR:-/etc/antivirus360}
TOKEN_FILE="$CONFIG_DIR/panel.token"
KEY_ID="panel"
if [ ! -r "$TOKEN_FILE" ]; then
  TOKEN_FILE="$CONFIG_DIR/panel.secret"
  KEY_ID="legacy"
fi
if [ ! -r "$TOKEN_FILE" ]; then
  echo "ERROR: no se puede leer $CONFIG_DIR/panel.token ni $CONFIG_DIR/panel.secret; instala antes el daemon (deploy/install-daemon.sh)" >&2
  exit 1
fi
SECRET=$(tr -d '\r\n' < "$TOKEN_FILE")
case "$SECRET" in
  "" | *[!0-9a-fA-F]*)
    echo "ERROR: $TOKEN_FILE debe contener un secreto hexadecimal no vacío" >&2
    exit 1
    ;;
esac
# El módulo contiene el token HMAC del panel: solo root y el grupo del panel pueden leerlo.
(umask 077; sed -e "s|__A360_HMAC_SECRET__|$SECRET|g" \
    -e "s|__A360_KEY_ID__|$KEY_ID|g" \
    "$SRC/modules/antivirus360.php" > "$APNSCP_ROOT/lib/modules/antivirus360.php")
if getent group apnscp >/dev/null 2>&1; then
  chown root:apnscp "$APNSCP_ROOT/lib/modules/antivirus360.php"
else
  chown root "$APNSCP_ROOT/lib/modules/antivirus360.php"
fi
chmod 0640 "$APNSCP_ROOT/lib/modules/antivirus360.php"

# El menú se construye desde config/custom/templates/<rol>.php y se cachea por sesión.
TEMPLATES="$APNSCP_ROOT/config/custom/templates"
for ROLE in site admin; do
  FILE="$TEMPLATES/$ROLE.php"
  if [ ! -f "$FILE" ]; then
    printf '<?php\n' > "$FILE"
  fi
  if ! grep -q antivirus360 "$FILE"; then
    cp -a "$FILE" "$FILE.bak-a360"
    printf '\n$templateClass->create_link(%s, %s, true, %s, %s);\n' \
      "'Antivirus360'" "'/apps/antivirus360'" \
      "'<i class=\"fa fa-shield\" style=\"width:17.5px;margin-right:12.8px;text-align:center;display:inline-block\"></i>'" \
      "''" >> "$FILE"
  fi
done

# Blade y las plantillas de menú se compilan en caché: invalidarlas tras actualizar.
grep -al antivirus360 "$APNSCP_ROOT/storage/framework/cache/"*.php 2>/dev/null | xargs -r rm -f || true
grep -al antivirus360 "$APNSCP_ROOT/storage/cache/"*.php 2>/dev/null | xargs -r rm -f || true
find "$APNSCP_ROOT/storage/cache" -name '*.php.bin' \
  \( -path '*antivirus360*' -o -path '*custom/templates*' \) -delete 2>/dev/null || true

php -l "$APNSCP_ROOT/lib/modules/antivirus360.php"
php -l "$APNSCP_ROOT/apps/antivirus360/antivirus360.php"

echo "Plugin instalado. Verifica con: cpcmd -d <dominio> antivirus360_status"
