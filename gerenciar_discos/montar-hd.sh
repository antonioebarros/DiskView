#!/usr/bin/env bash
# ==============================================================================
# montar-hd.sh: Abre um volume LUKS e monta com segurança (nosuid,nodev)
# Configurável via variáveis de ambiente ou ~/.config/diskview/hd.conf
# ==============================================================================
set -euo pipefail

REAL_USER="${SUDO_USER:-$(id -un)}"
if [ -n "${PKEXEC_UID:-}" ] && [ "$PKEXEC_UID" != "0" ]; then
  REAL_USER="$(id -nu "$PKEXEC_UID" 2>/dev/null || echo "$REAL_USER")"
fi
REAL_HOME="$(getent passwd "$REAL_USER" | cut -d: -f6 || echo "$HOME")"
CONF_FILE="$REAL_HOME/.config/diskview/hd.conf"

MAPPER_NAME="${DISKVIEW_MAPPER_NAME:-luks-hd2}"
MOUNT_POINT="${DISKVIEW_MOUNT_POINT:-/media/$REAL_USER/hd2}"
KNOWN_UUID="${DISKVIEW_LUKS_UUID:-}"

if [ -f "$CONF_FILE" ]; then
  # shellcheck disable=SC1090
  source "$CONF_FILE"
fi

if [ -t 1 ]; then
  B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; Z=$'\e[0m'
else
  B=; G=; Y=; R=; Z=
fi

OPENED_BY_US=0
cleanup_on_err() {
  if [ "$OPENED_BY_US" -eq 1 ] && [ -e "/dev/mapper/$MAPPER_NAME" ] && ! mountpoint -q "$MOUNT_POINT" 2>/dev/null; then
    sudo cryptsetup close "$MAPPER_NAME" 2>/dev/null || true
  fi
}
trap cleanup_on_err ERR

if mountpoint -q "$MOUNT_POINT" 2>/dev/null; then
  printf '%sℹ O HD já está montado em: %s%s%s\n' "$G" "$B" "$MOUNT_POINT" "$Z"
  exit 0
fi

DEV=""
if [ -n "$KNOWN_UUID" ] && [ -e "/dev/disk/by-uuid/$KNOWN_UUID" ]; then
  DEV="$(readlink -f "/dev/disk/by-uuid/$KNOWN_UUID")"
elif [ -n "${1:-}" ] && [ -b "$1" ]; then
  DEV="$(readlink -f "$1")"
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
    printf '%s⚠ Múltiplos volumes LUKS encontrados. Informe o dispositivo explicitamente:%s\n' "$Y" "$Z" >&2
    printf '  %s\n' "${CANDIDATES[@]}" >&2
    printf 'Exemplo: %s %s\n' "$0" "${CANDIDATES[0]}" >&2
    exit 1
  fi
fi

if [ -z "$DEV" ] || [ ! -b "$DEV" ]; then
  printf '%s✗ Não encontrei o HD criptografado. Informe o caminho (ex.: %s /dev/sdb) ou defina DISKVIEW_LUKS_UUID.%s\n' "$R" "$0" "$Z" >&2
  exit 1
fi

# Verifica colisão de mapper (B-01 / S-09)
if [ -e "/dev/mapper/$MAPPER_NAME" ]; then
  EXISTING_DEV="$(sudo cryptsetup status "$MAPPER_NAME" 2>/dev/null | awk '/^\s*device:/{print $2}')"
  EXISTING_REAL="$(readlink -f "${EXISTING_DEV:-}" 2>/dev/null || true)"
  if [ -z "$EXISTING_REAL" ] || [ "$EXISTING_REAL" != "$DEV" ]; then
    printf '%s✗ Colisão de mapper: /dev/mapper/%s pertence a %s, não a %s.%s\n' \
      "$R" "$MAPPER_NAME" "${EXISTING_DEV:-outro dispositivo}" "$DEV" "$Z" >&2
    exit 1
  fi
  printf '%sℹ Volume /dev/mapper/%s já estava aberto para %s.%s\n' "$Y" "$MAPPER_NAME" "$DEV" "$Z"
else
  printf '%s🔐 Digite a senha para descriptografar o HD (%s):%s\n' "$B" "$DEV" "$Z"
  sudo cryptsetup open --type luks "$DEV" "$MAPPER_NAME"
  OPENED_BY_US=1
  printf '%s✔ Volume /dev/mapper/%s aberto com sucesso.%s\n' "$G" "$MAPPER_NAME" "$Z"
fi

sudo mkdir -p "$MOUNT_POINT"
sudo mount -o nosuid,nodev "/dev/mapper/$MAPPER_NAME" "$MOUNT_POINT"
sudo chown "$REAL_USER:$REAL_USER" "$MOUNT_POINT" 2>/dev/null || true
printf '%s✔ HD montado com segurança (nosuid,nodev) em: %s%s%s\n' "$G" "$B" "$MOUNT_POINT" "$Z"
