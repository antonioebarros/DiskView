# Configuração literal KEY=VALUE usada pelos comandos de HD LUKS.
if (( EUID == 0 )); then
  echo "Execute este comando como usuário comum. Ele pede autorização quando necessário." >&2
  exit 1
fi

REAL_USER="$(id -un)"
CONF_FILE="${XDG_CONFIG_HOME:-$HOME/.config}/diskview/hd.conf"
HELPER=/usr/libexec/diskview/luks_helper.py
MAPPER_NAME="${DISKVIEW_MAPPER_NAME:-luks-hd2}"
MOUNT_POINT="${DISKVIEW_MOUNT_POINT:-/media/$REAL_USER/hd2}"
KNOWN_UUID="${DISKVIEW_LUKS_UUID:-}"

if [[ -f "$CONF_FILE" ]]; then
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?(MAPPER_NAME|MOUNT_POINT|KNOWN_UUID)[[:space:]]*=(.*)$ ]] || continue
    key="${BASH_REMATCH[2]}"
    value="${BASH_REMATCH[3]}"
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"
    case "$value" in
      \"*\") value="${value:1:-1}" ;;
      \'*\') value="${value:1:-1}" ;;
    esac
    printf -v "$key" '%s' "$value"
  done < "$CONF_FILE"
fi

if [[ ! "$MAPPER_NAME" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ || "$MAPPER_NAME" == *..* ]]; then
  echo "Nome de mapper LUKS inválido." >&2
  exit 1
fi
if [[ ! -x "$HELPER" ]]; then
  echo "Helper LUKS ausente. Instale a camada de segurança do DiskView." >&2
  exit 1
fi
