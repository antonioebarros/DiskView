#!/usr/bin/env bash
# Desmonta e fecha um volume LUKS usando o helper do DiskView.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "$SCRIPT_DIR" == /usr/local/bin ]]; then
  source /usr/local/libexec/diskview/hd-config.sh
else
  source "$SCRIPT_DIR/hd-config.sh"
fi

exec sudo -- "$HELPER" unmount_close "$MAPPER_NAME" "$REAL_USER"
