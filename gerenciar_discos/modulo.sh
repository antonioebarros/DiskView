#!/usr/bin/env bash
# @NOME: HD Criptografado (LUKS)
# @ORDEM: 30
# @DESCRICAO: Instala comandos globais 'montar-hd' e 'desmontar-hd' para abrir, montar e fechar HDs LUKS

set -euo pipefail

if (( EUID == 0 )); then
  echo "Execute como usuário comum. O módulo usa sudo para a instalação." >&2
  exit 1
fi

MOD_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# B-02: Carrega core/lib.sh apenas se existir; caso contrário usa fallbacks locais
if [ -f "$MOD_DIR/../core/lib.sh" ]; then
  # shellcheck disable=SC1091
  source "$MOD_DIR/../core/lib.sh"
else
  B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; Z=$'\e[0m'
  header() { printf '\n%s=== %s ===%s\n' "$B" "$*" "$Z"; }
  say()    { printf '%s\n' "$*"; }
  ok()     { printf '%s✔ %s%s\n' "$G" "$*" "$Z"; }
  info()   { printf 'ℹ %s\n' "$*"; }
  warn()   { printf '%s⚠ %s%s\n' "$Y" "$*" "$Z"; }
  need_sudo() { sudo -v; }
fi

REAL_USER="${SUDO_USER:-$(id -un)}"
BIN_MONTAR="/usr/local/bin/montar-hd"
BIN_DESMONTAR="/usr/local/bin/desmontar-hd"
CONFIG_LIB="/usr/local/libexec/diskview/hd-config.sh"
MOUNT_POINT="${DISKVIEW_MOUNT_POINT:-/media/$REAL_USER/hd2}"

hd_status() {
  header "Status dos HDs Criptografados (LUKS)"

  if command -v lsblk >/dev/null 2>&1; then
    say "  ${B}Dispositivos e partições LUKS detectados:${Z}"
    lsblk -o NAME,SIZE,FSTYPE,MOUNTPOINT 2>/dev/null | grep -E "NAME|crypto_LUKS|luks-" | sed 's/^/   /' || true
  fi
  echo

  if mountpoint -q "$MOUNT_POINT" 2>/dev/null; then
    ok "HD secundário montado em: $MOUNT_POINT"
  else
    info "HD secundário ($MOUNT_POINT) não está montado no momento."
  fi

  if [ -x "$BIN_MONTAR" ] && [ -x "$BIN_DESMONTAR" ] && [ -r "$CONFIG_LIB" ]; then
    ok "Comandos globais instalados: montar-hd e desmontar-hd (em /usr/local/bin)"
  else
    warn "Comandos globais ainda não instalados em /usr/local/bin"
  fi
}

hd_instalar() {
  header "Instalando Comandos Globais: montar-hd e desmontar-hd"
  need_sudo || return 1

  sudo install -D -o root -g root -m 0644 "$MOD_DIR/hd-config.sh" "$CONFIG_LIB"
  sudo install -o root -g root -m 0755 "$MOD_DIR/montar-hd.sh" "$BIN_MONTAR"
  sudo install -o root -g root -m 0755 "$MOD_DIR/desmontar-hd.sh" "$BIN_DESMONTAR"

  ok "Instalado: $BIN_MONTAR"
  ok "Instalado: $BIN_DESMONTAR"
  info "Agora você pode digitar 'montar-hd' ou 'desmontar-hd' em qualquer terminal."
}

hd_desmontar() {
  header "Desmontando HD Criptografado"
  need_sudo || return 1
  bash "$MOD_DIR/desmontar-hd.sh"
}

hd_remover() {
  header "Removendo Comandos Globais de HD"
  need_sudo || return 1
  sudo rm -f "$BIN_MONTAR" "$BIN_DESMONTAR" "$CONFIG_LIB"
  ok "Comandos removidos de /usr/local/bin."
}

case "${1:-status}" in
  instalar|run|executar) hd_instalar ;;
  desmontar)             hd_desmontar ;;
  remover)               hd_remover ;;
  status|*)              hd_status ;;
esac
