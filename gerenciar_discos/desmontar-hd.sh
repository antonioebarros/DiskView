#!/usr/bin/env bash
# ==============================================================================
# desmontar-hd.sh: Sincroniza, desmonta sem forçar e fecha o volume LUKS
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

if [ -f "$CONF_FILE" ]; then
  # shellcheck disable=SC1090
  source "$CONF_FILE"
fi

if [ -t 1 ]; then
  B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; Z=$'\e[0m'
else
  B=; G=; Y=; R=; Z=
fi

# 1. Verifica processos usando o volume e sincroniza antes de desmontar (S-09)
if mountpoint -q "$MOUNT_POINT" 2>/dev/null; then
  if command -v fuser >/dev/null 2>&1 && fuser -m "$MOUNT_POINT" >/dev/null 2>&1; then
    printf '%s✗ O disco em %s está em uso por processos abertos. Feche-os antes de desmontar.%s\n' "$R" "$MOUNT_POINT" "$Z" >&2
    fuser -mv "$MOUNT_POINT" 2>&1 || true
    exit 1
  fi
  printf 'Sincronizando cache de escrita em %s...\n' "$MOUNT_POINT"
  sync -f "$MOUNT_POINT" 2>/dev/null || sync
  printf 'Desmontando %s...\n' "$MOUNT_POINT"
  sudo umount "$MOUNT_POINT"
  printf '%s✔ %s desmontado com sucesso.%s\n' "$G" "$MOUNT_POINT" "$Z"
else
  printf '%sℹ %s não estava montado.%s\n' "$Y" "$MOUNT_POINT" "$Z"
fi

# 2. Fecha o volume criptografado apenas se for LUKS ativo e sem montagens
if [ -e "/dev/mapper/$MAPPER_NAME" ]; then
  if findmnt -rn -S "/dev/mapper/$MAPPER_NAME" >/dev/null 2>&1; then
    printf '%s✗ Ainda existem montagens ativas em /dev/mapper/%s. Abortando fechamento.%s\n' "$R" "$MAPPER_NAME" "$Z" >&2
    exit 1
  fi
  udevadm settle --timeout=5 2>/dev/null || true
  printf 'Fechando volume criptográfico /dev/mapper/%s...\n' "$MAPPER_NAME"
  sudo cryptsetup close "$MAPPER_NAME"
  printf '%s✔ Volume fechado e protegido com sucesso. O HD pode ser desconectado em segurança.%s\n' "$G" "$Z"
else
  printf '%sℹ O volume /dev/mapper/%s já está fechado.%s\n' "$Y" "$MAPPER_NAME" "$Z"
fi
