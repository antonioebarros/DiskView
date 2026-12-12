#!/usr/bin/env bash
# ==============================================================================
# instalar.sh: Instala o DiskView completo no sistema Linux:
#   - App em /opt/diskview (root:root)
#   - Comando global em /usr/local/bin/diskview
#   - Helper LUKS isolado em /usr/libexec/diskview/luks_helper.py (S-01)
#   - Política Polkit em /usr/share/polkit-1/actions/org.diskview.luks.policy
#   - Ícone e atalho no menu do sistema (/usr/share/applications/diskview.desktop)
# ==============================================================================
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Execute com sudo: sudo $0" >&2
  exit 1
fi

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

APP_DEST="/opt/diskview"
BIN_DEST="/usr/local/bin/diskview"
HELPER_DIR="/usr/libexec/diskview"
HELPER_DEST="$HELPER_DIR/luks_helper.py"
POLICY_DEST="/usr/share/polkit-1/actions/org.diskview.luks.policy"
DESKTOP_DEST="/usr/share/applications/diskview.desktop"
ICON_SOURCE="$DIR/icone.png"
ICON_HICOLOR="/usr/share/icons/hicolor/512x512/apps/diskview.png"
ICON_PIXMAPS="/usr/share/pixmaps/diskview.png"

B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; Z=$'\e[0m'

printf '\n%s=== Instalando DiskView no sistema ===%s\n\n' "$B" "$Z"

# 1. Verifica dependências essenciais
MISSING=0
for dep in python3 lsblk findmnt; do
  if ! command -v "$dep" >/dev/null 2>&1; then
    printf '%s✗ Dependência obrigatória ausente: %s%s\n' "$R" "$dep" "$Z" >&2
    MISSING=1
  fi
done
if ! python3 -c "import PyQt5" >/dev/null 2>&1; then
  printf '%s✗ PyQt5 não encontrado para python3 (instale: sudo apt install python3-pyqt5)%s\n' "$R" "$Z" >&2
  MISSING=1
fi
if [ "$MISSING" -ne 0 ]; then
  exit 1
fi

# 2. Instala arquivos da aplicação em /opt/diskview (somente leitura para usuários)
rm -rf "$APP_DEST"
install -d -o root -g root -m 0755 "$APP_DEST" "$APP_DEST/core" "$APP_DEST/ui"

install -o root -g root -m 0755 "$DIR/main.py" "$APP_DEST/main.py"
for f in "$DIR"/core/*.py; do
  [ -f "$f" ] || continue
  base="$(basename "$f")"
  # luks_helper.py vai apenas para /usr/libexec/diskview/
  if [ "$base" = "luks_helper.py" ]; then
    continue
  fi
  install -o root -g root -m 0644 "$f" "$APP_DEST/core/$base"
done
for f in "$DIR"/ui/*.py; do
  [ -f "$f" ] || continue
  install -o root -g root -m 0644 "$f" "$APP_DEST/ui/$(basename "$f")"
done

if [ -f "$ICON_SOURCE" ]; then
  install -o root -g root -m 0644 "$ICON_SOURCE" "$APP_DEST/hd.png"
fi
printf '%s✔ Aplicativo instalado em %s (root:root)%s\n' "$G" "$APP_DEST" "$Z"

# 3. Comando executável global /usr/local/bin/diskview
cat <<'EOF' > "$BIN_DEST"
#!/usr/bin/env bash
set -euo pipefail
exec /usr/bin/python3 /opt/diskview/main.py "$@"
EOF
chown root:root "$BIN_DEST"
chmod 0755 "$BIN_DEST"
printf '%s✔ Comando global instalado em %s%s\n' "$G" "$BIN_DEST" "$Z"

# 4. Camada de segurança LUKS + Polkit (S-01)
install -d -o root -g root -m 0755 "$HELPER_DIR"
install -o root -g root -m 0755 "$DIR/core/luks_helper.py" "$HELPER_DEST"
install -o root -g root -m 0755 "$DIR/packaging/smart-helper.sh" "$HELPER_DIR/smart-helper"
printf '%s✔ Helper LUKS seguro instalado em %s (root:root 0755)%s\n' "$G" "$HELPER_DEST" "$Z"

if [ -f "$DIR/packaging/org.diskview.luks.policy" ] && [ -d "/usr/share/polkit-1/actions" ]; then
  install -o root -g root -m 0644 "$DIR/packaging/org.diskview.luks.policy" "$POLICY_DEST"
  printf '%s✔ Política Polkit instalada em %s%s\n' "$G" "$POLICY_DEST" "$Z"
fi

# 5. Ícone no tema hicolor e pixmaps
if [ -f "$ICON_SOURCE" ]; then
  install -d -o root -g root -m 0755 "$(dirname "$ICON_HICOLOR")"
  install -o root -g root -m 0644 "$ICON_SOURCE" "$ICON_HICOLOR"
  if [ -d "/usr/share/pixmaps" ]; then
    install -o root -g root -m 0644 "$ICON_SOURCE" "$ICON_PIXMAPS"
  fi
  printf '%s✔ Ícone instalado em %s%s\n' "$G" "$ICON_HICOLOR" "$Z"
else
  printf '%s⚠ Arquivo icone.png não encontrado na pasta; o atalho usará ícone padrão.%s\n' "$Y" "$Z"
fi

# 6. Entrada no menu do sistema (.desktop)
if [ -f "$DIR/packaging/diskview.desktop" ]; then
  install -d -o root -g root -m 0755 "/usr/share/applications"
  install -o root -g root -m 0644 "$DIR/packaging/diskview.desktop" "$DESKTOP_DEST"
  printf '%s✔ Atalho do menu instalado em %s%s\n' "$G" "$DESKTOP_DEST" "$Z"
fi

# 7. Atualiza caches de ícones e menu do desktop
if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -d "/usr/share/icons/hicolor" ]; then
  gtk-update-icon-cache -q -f -t /usr/share/icons/hicolor 2>/dev/null || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications 2>/dev/null || true
fi

# 8. Checagem rápida das ferramentas opcionais recomendadas
echo
printf '%sFerramentas nativas detectadas:%s\n' "$B" "$Z"
for tool in cryptsetup pkexec gio smartctl udisksctl fuser ffmpeg xdg-open; do
  if command -v "$tool" >/dev/null 2>&1; then
    printf '  %s✔%s %s\n' "$G" "$Z" "$tool"
  else
    printf '  %s○%s %s (opcional não encontrado)\n' "$Y" "$Z" "$tool"
  fi
done

echo
printf '%s✔ Instalação concluída!%s Procure por %sDiskView%s no menu do sistema ou execute %sdiskview%s.\n' \
  "$G" "$Z" "$B" "$Z" "$B" "$Z"
