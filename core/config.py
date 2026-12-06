"""Configuração local do usuário (sem PII/UUIDs fixos no código-fonte)."""

from __future__ import annotations

import json
import os
from typing import Any, Dict, Tuple


def config_path() -> str:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "diskview", "config.json")


def load_config() -> Dict[str, Any]:
    path = config_path()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict):
                return data
    except (OSError, json.JSONDecodeError):
        pass
    return {}


def get_luks_alias(uuid: str) -> Tuple[str, str]:
    """Retorna (mapper_name, mount_dir_name) configurados pelo usuário para um UUID, se houver."""
    if not uuid:
        return "", ""
    cfg = load_config()
    aliases = cfg.get("luks_aliases")
    if isinstance(aliases, dict):
        entry = aliases.get(uuid)
        if isinstance(entry, dict):
            return str(entry.get("mapper") or ""), str(entry.get("mount_name") or "")
    return "", ""
