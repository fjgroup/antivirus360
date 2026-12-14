#!/usr/bin/env bash
# Quita Antivirus360 del panel ApisCP (app, módulo y entrada del menú).
# Uso: sudo ./deploy/uninstall-apiscp-plugin.sh
set -euo pipefail

APNSCP_ROOT=${APNSCP_ROOT:-/usr/local/apnscp}

rm -rf "$APNSCP_ROOT/apps/antivirus360"
rm -f "$APNSCP_ROOT/lib/modules/antivirus360.php"

# Entrada del menú en las plantillas custom de cada rol.
TEMPLATES="$APNSCP_ROOT/config/custom/templates"
for ROLE in site admin; do
  FILE="$TEMPLATES/$ROLE.php"
  [ -f "$FILE" ] || continue
  sed -i '/antivirus360/d' "$FILE"
  rm -f "$FILE.bak-a360"
done

# Cachés compiladas (vistas Blade y plantillas de menú).
grep -al antivirus360 "$APNSCP_ROOT/storage/framework/cache/"*.php 2>/dev/null | xargs -r rm -f || true
grep -al antivirus360 "$APNSCP_ROOT/storage/cache/"*.php 2>/dev/null | xargs -r rm -f || true
find "$APNSCP_ROOT/storage/cache" -name '*.php.bin' \
  \( -path '*antivirus360*' -o -path '*custom/templates*' \) -delete 2>/dev/null || true
# Entradas de caché indexadas por la ruta de la app (el contenido puede no nombrarla).
find "$APNSCP_ROOT/storage/cache" -type d -path '*/apps/antivirus360' -prune \
  -exec rm -rf {} + 2>/dev/null || true

echo "Plugin Antivirus360 eliminado del panel."
