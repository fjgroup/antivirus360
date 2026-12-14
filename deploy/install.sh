#!/usr/bin/env bash
# Instala Antivirus360 completo: daemon + integración con el panel ApisCP.
# Uso: sudo ./deploy/install.sh
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SRC=$(cd "$HERE/.." && pwd)
ROOT=${A360_ROOT:-/opt/antivirus360}

# En una instalación real el proyecto vive en A360_ROOT; en el laboratorio
# (repo == instalación) no se copia nada.
if [ "$SRC" != "$ROOT" ]; then
  for ITEM in daemon php-ast-worker rules apiscp-plugin deploy corpus; do
    [ -e "$SRC/$ITEM" ] || continue
    install -d -m 0755 "$ROOT/$ITEM"
    cp -a "$SRC/$ITEM/." "$ROOT/$ITEM/"
  done
fi

"$ROOT/deploy/install-daemon.sh" "$@"
"$ROOT/deploy/install-apiscp-plugin.sh" "$@"
echo "Antivirus360 instalado. Prueba: a360 status"
