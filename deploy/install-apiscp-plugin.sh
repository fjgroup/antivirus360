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
install -m 0644 "$SRC/apps/antivirus360/views/index.blade.php" "$APNSCP_ROOT/apps/antivirus360/views/"
install -m 0644 "$SRC/modules/antivirus360.php" "$APNSCP_ROOT/lib/modules/antivirus360.php"

MENU="$APNSCP_ROOT/config/custom/templates/menu/site.php"
if [ -f "$MENU" ] && ! grep -q antivirus360 "$MENU"; then
  cp -a "$MENU" "$MENU.bak-a360"
  printf '\n$templateClass->create_link(%s, %s, true, null, %s);\n' \
    "'Antivirus360'" "'/apps/antivirus360'" "''" >> "$MENU"
fi

php -l "$APNSCP_ROOT/lib/modules/antivirus360.php"
php -l "$APNSCP_ROOT/apps/antivirus360/antivirus360.php"

echo "Plugin instalado. Verifica con: cpcmd -d <dominio> antivirus360_status"
