#!/usr/bin/env bash
# ==============================================================================
# desinstalar.sh: Remove o DiskView instalado no sistema (não apaga dados do usuário)
# ==============================================================================
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Execute com sudo: sudo $0" >&2
  exit 1
fi

B=$'\e[1m'; G=$'\e[32m'; Z=$'\e[0m'

printf '\n%s=== Removendo DiskView do sistema ===%s\n\n' "$B" "$Z"

rm -rf /opt/diskview
rm -rf /usr/libexec/diskview
rm -f /usr/local/bin/diskview
rm -f /usr/share/polkit-1/actions/org.diskview.luks.policy
rm -f /usr/share/applications/diskview.desktop
rm -f /usr/share/icons/hicolor/512x512/apps/diskview.png
rm -f /usr/share/pixmaps/diskview.png

if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -d "/usr/share/icons/hicolor" ]; then
  gtk-update-icon-cache -q -f -t /usr/share/icons/hicolor 2>/dev/null || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications 2>/dev/null || true
fi

printf '%s✔ DiskView removido do sistema.%s (Suas configurações em ~/.config/diskview e logs não foram apagados.)\n' "$G" "$Z"
