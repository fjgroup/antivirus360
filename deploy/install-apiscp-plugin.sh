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
# Inyecta el secreto compartido (solo hexadecimal) en el módulo instalado.
SECRET_FILE=${A360_CONFIG_DIR:-/etc/antivirus360}/panel.secret
SECRET=""
if [ -r "$SECRET_FILE" ]; then
  SECRET=$(tr -d '\r\n' < "$SECRET_FILE")
  case "$SECRET" in
    *[!0-9a-fA-F]*) SECRET="" ;;
  esac
fi
sed "s|__A360_HMAC_SECRET__|$SECRET|g" \
  "$SRC/modules/antivirus360.php" > "$APNSCP_ROOT/lib/modules/antivirus360.php"
chmod 0644 "$APNSCP_ROOT/lib/modules/antivirus360.php"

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
