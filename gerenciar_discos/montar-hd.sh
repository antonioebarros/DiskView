#!/usr/bin/env bash
# Abre e monta um volume LUKS usando o helper do DiskView.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "$SCRIPT_DIR" == /usr/local/bin ]]; then
  source /usr/local/libexec/diskview/hd-config.sh
else
  source "$SCRIPT_DIR/hd-config.sh"
fi

DEV=""
if (( $# > 1 )); then
  printf 'Uso: %s [dispositivo]\n' "$0" >&2
  exit 1
fi
if [[ -n "${1:-}" ]]; then
  DEV="$(readlink -f -- "$1")"
elif [[ -n "$KNOWN_UUID" ]]; then
  if [[ ! "$KNOWN_UUID" =~ ^[A-Za-z0-9_-]+$ || ! -b "/dev/disk/by-uuid/$KNOWN_UUID" ]]; then
    echo "UUID LUKS configurado inválido ou indisponível." >&2
    exit 1
  fi
  DEV="$(readlink -f -- "/dev/disk/by-uuid/$KNOWN_UUID")"
else
  # Lista candidatos LUKS não-sistema sem abrir silenciosamente o disco errado
  CANDIDATES=()
  while IFS=' ' read -r path fstype; do
    [ "$fstype" = "crypto_LUKS" ] || continue
    if ! lsblk -no MOUNTPOINTS "$path" 2>/dev/null | grep -qE '^/(boot|$|home|var|usr|etc)'; then
      CANDIDATES+=("$path")
    fi
  done < <(lsblk -rno PATH,FSTYPE 2>/dev/null)

  if [ "${#CANDIDATES[@]}" -eq 1 ]; then
    DEV="$(readlink -f "${CANDIDATES[0]}")"
  elif [ "${#CANDIDATES[@]}" -gt 1 ]; then
    printf 'Múltiplos volumes LUKS encontrados. Informe o dispositivo explicitamente:\n' >&2
    printf '  %s\n' "${CANDIDATES[@]}" >&2
    printf 'Exemplo: %s %s\n' "$0" "${CANDIDATES[0]}" >&2
    exit 1
  fi
fi

if [ -z "$DEV" ] || [ ! -b "$DEV" ]; then
  printf 'HD criptografado indisponível. Informe o caminho (ex.: %s /dev/sdb) ou defina DISKVIEW_LUKS_UUID.\n' "$0" >&2
  exit 1
fi

# Faz a autenticação administrativa antes de ler a senha do volume.
sudo -v
IFS= read -rs -p "Senha LUKS para $DEV: " passphrase </dev/tty
printf '\n' >&2
printf '%s' "$passphrase" | sudo -n -- "$HELPER" open_mount "$DEV" "$MAPPER_NAME" "$MOUNT_POINT" "$REAL_USER"
