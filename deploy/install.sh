#!/usr/bin/env bash
# Instala Antivirus360 completo: daemon + integración con el panel ApisCP.
# Uso: sudo ./deploy/install.sh [--admin-email correo@dominio]
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SRC=$(cd "$HERE/.." && pwd)
ROOT=${A360_ROOT:-/opt/antivirus360}
CONFIG_DIR=${A360_CONFIG_DIR:-/etc/antivirus360}
NOTIFY_FILE="$CONFIG_DIR/notify.json"
ADMIN_EMAIL=${A360_ADMIN_EMAIL:-}
PASS_ARGS=()

while [ $# -gt 0 ]; do
  case "$1" in
    --admin-email)
      ADMIN_EMAIL=${2:-}
      shift 2 || shift
      ;;
    --admin-email=*)
      ADMIN_EMAIL=${1#*=}
      shift
      ;;
    *)
      PASS_ARGS+=("$1")
      shift
      ;;
  esac
done

# Correo del administrador para los avisos de detecciones. En una terminal se
# pregunta una sola vez; si ya hay uno configurado se propone conservarlo.
CURRENT_EMAIL=""
if [ -r "$NOTIFY_FILE" ]; then
  CURRENT_EMAIL=$(python3 - "$NOTIFY_FILE" <<'PY' 2>/dev/null || true
import json, sys
try:
    print(json.load(open(sys.argv[1], encoding="utf-8")).get("admin_email", ""))
except Exception:
    pass
PY
)
fi
if [ -z "$ADMIN_EMAIL" ] && [ -t 0 ]; then
  if [ -n "$CURRENT_EMAIL" ]; then
    read -r -p "Correo para avisos de Antivirus360 [$CURRENT_EMAIL] (Enter para conservar): " ANSWER || true
    ADMIN_EMAIL=${ANSWER:-$CURRENT_EMAIL}
  else
    read -r -p "Correo del administrador para avisos de Antivirus360 (Enter para omitir): " ANSWER || true
    ADMIN_EMAIL=${ANSWER:-}
  fi
fi

if [ -n "$ADMIN_EMAIL" ]; then
  if ! printf '%s' "$ADMIN_EMAIL" | grep -Eq '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$'; then
    echo "a360: aviso: correo inválido '$ADMIN_EMAIL'; se omite (podrás configurarlo en el panel)." >&2
    ADMIN_EMAIL=""
  fi
fi
if [ -n "$ADMIN_EMAIL" ]; then
  export A360_ADMIN_EMAIL="$ADMIN_EMAIL"
else
  unset A360_ADMIN_EMAIL || true
fi

# En una instalación real el proyecto vive en A360_ROOT; en el laboratorio
# (repo == instalación) no se copia nada.
if [ "$SRC" != "$ROOT" ]; then
  for ITEM in daemon php-ast-worker rules apiscp-plugin deploy; do
    [ -e "$SRC/$ITEM" ] || continue
    install -d -m 0755 "$ROOT/$ITEM"
    cp -a "$SRC/$ITEM/." "$ROOT/$ITEM/"
  done
fi

"$ROOT/deploy/install-daemon.sh" "${PASS_ARGS[@]}"
"$ROOT/deploy/install-apiscp-plugin.sh" "${PASS_ARGS[@]}"
echo "Antivirus360 instalado. Prueba: a360 status"
