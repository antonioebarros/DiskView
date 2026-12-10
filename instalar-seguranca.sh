#!/usr/bin/env bash
# ==============================================================================
# instalar-seguranca.sh: Instala o helper privilegiado LUKS em local root-owned
# (/usr/libexec/diskview/luks_helper.py), o helper SMART e a política Polkit.
# ==============================================================================
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Execute com sudo: sudo $0" >&2
  exit 1
fi

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_HELPER="$DIR/core/luks_helper.py"
SRC_POLICY="$DIR/packaging/org.diskview.luks.policy"
DEST_DIR="/usr/libexec/diskview"
DEST_HELPER="$DEST_DIR/luks_helper.py"
DEST_POLICY="/usr/share/polkit-1/actions/org.diskview.luks.policy"

if [ ! -f "$SRC_HELPER" ]; then
  echo "Erro: $SRC_HELPER não encontrado." >&2
  exit 1
fi

install -d -o root -g root -m 0755 "$DEST_DIR"
install -o root -g root -m 0755 "$SRC_HELPER" "$DEST_HELPER"
install -o root -g root -m 0755 "$DIR/packaging/smart-helper.sh" "$DEST_DIR/smart-helper"
echo "✔ Helper LUKS instalado em $DEST_HELPER (root:root 0755)"

if [ -f "$SRC_POLICY" ] && [ -d "/usr/share/polkit-1/actions" ]; then
  install -o root -g root -m 0644 "$SRC_POLICY" "$DEST_POLICY"
  echo "✔ Política Polkit instalada em $DEST_POLICY"
fi

echo "Pronto! Agora o DiskView pode abrir, montar e desmontar discos LUKS com segurança."
