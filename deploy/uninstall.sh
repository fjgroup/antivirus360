#!/usr/bin/env bash
# Desinstala Antivirus360 (panel + daemon). Conserva datos salvo --purge.
# Uso: sudo ./deploy/uninstall.sh [--yes] [--purge]
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PURGE=0
ASSUME_YES=0
for ARG in "$@"; do
  case "$ARG" in
    --purge) PURGE=1 ;;
    --yes|-y) ASSUME_YES=1 ;;
  esac
done

if [ "$ASSUME_YES" -eq 0 ] && [ -t 0 ]; then
  read -r -p "¿Desinstalar Antivirus360? [s/N] " ANSWER
  case "$ANSWER" in
    s|S|si|sí|y|Y) ;;
    *) echo "cancelado"; exit 0 ;;
  esac
fi

ARGS=()
[ "$PURGE" -eq 1 ] && ARGS+=(--purge)
"$HERE/uninstall-apiscp-plugin.sh" "${ARGS[@]}"
"$HERE/uninstall-daemon.sh" "${ARGS[@]}"

if [ "$PURGE" -eq 1 ]; then
  echo "Antivirus360 desinstalado (datos eliminados)."
else
  echo "Antivirus360 desinstalado. Datos conservados en ${A360_STATE_DIR:-/var/lib/antivirus360}."
fi
