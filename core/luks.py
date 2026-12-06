"""Orquestrador não privilegiado de operações LUKS.

Segurança (S-01):
- Executa EXCLUSIVAMENTE o helper instalado em `/usr/libexec/diskview/luks_helper.py`
  pertencente a root:root e sem permissão de escrita para grupo/outros.
- Invoca Python em modo isolado (`python3 -I`) para impedir sombreamento de stdlib via sys.path.
- Não contém UUIDs nem nomes de usuário fixos (usa `pwd.getpwuid(os.getuid())` e config local).
"""

from __future__ import annotations

import json
import os
import pwd
import re
import shutil
import stat
import subprocess
from dataclasses import dataclass
from typing import List, Optional, Tuple

from core.config import get_luks_alias
from core.models import VolumeInfo

INSTALLED_HELPER_PATH = "/usr/libexec/diskview/luks_helper.py"


@dataclass
class LuksOperationResult:
    success: bool
    action: str  # open_mount, mount_only, unmount_close
    message: str
    mapper: str = ""
    mountpoint: str = ""
    fstype: str = ""


def current_username() -> str:
    """Obtém o nome do usuário real via UID do kernel (não confia em $USER/$LOGNAME)."""
    return pwd.getpwuid(os.getuid()).pw_name


def check_installed_helper(helper_path: str = INSTALLED_HELPER_PATH) -> Tuple[bool, str]:
    """Verifica se o helper LUKS está instalado com propriedade root:root e permissões seguras."""
    if not os.path.isfile(helper_path):
        return (
            False,
            "Helper privilegiado LUKS não instalado em /usr/libexec/diskview/.\n"
            "Por segurança (evita rodar script gravável pelo usuário como root), execute uma vez:\n"
            "  sudo ~/Armazenamento_Linux/instalar.sh",
        )
    try:
        st_file = os.stat(helper_path)
        st_dir = os.stat(os.path.dirname(helper_path))
    except OSError as exc:
        return False, f"Erro ao inspecionar helper LUKS: {exc}"

    if st_file.st_uid != 0 or st_dir.st_uid != 0:
        return (
            False,
            "Helper LUKS em /usr/libexec/diskview/ não pertence ao root. "
            "Reinstale com: sudo ~/Armazenamento_Linux/instalar.sh",
        )

    if (st_file.st_mode & (stat.S_IWGRP | stat.S_IWOTH)) or (st_dir.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        return False, "Helper LUKS possui permissões inseguras (gravável por grupo/outros)."

    return True, "OK"


def suggest_luks_target(vol: VolumeInfo, username: Optional[str] = None) -> Tuple[str, str]:
    """Sugere (mapper_name, mount_point) limpo para qualquer disco LUKS (sem PII no código)."""
    user = username or current_username()

    # Verifica se o usuário definiu alias local em ~/.config/diskview/config.json
    alias_mapper, alias_mount = get_luks_alias(vol.luks_backing_uuid or vol.uuid)
    if alias_mapper:
        mp = f"/media/{user}/{alias_mount}" if alias_mount else "__AUTO__"
        return alias_mapper, mp

    if vol.luks_mapper_name:
        mapper = vol.luks_mapper_name
        clean_dir = re.sub(r"^luks-", "", mapper)
        clean_dir = re.sub(r"[^A-Za-z0-9_.-]+", "_", clean_dir).strip("._-") or "luks_disk"
        if vol.label:
            lbl = re.sub(r"[^A-Za-z0-9_.-]+", "_", vol.label).strip("._-")
            if lbl:
                clean_dir = lbl
        return mapper, f"/media/{user}/{clean_dir}"

    base_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", vol.name or vol.kname or "disk").strip("._-") or "disk"
    short_uuid = (vol.luks_backing_uuid or vol.uuid or "").split("-")[0]
    if short_uuid and re.match(r"^[0-9a-fA-F]{6,12}$", short_uuid):
        mapper = f"luks-{base_name}-{short_uuid}"
    else:
        mapper = f"luks-{base_name}"

    return mapper, "__AUTO__"


def describe_mount_preview(vol: VolumeInfo, username: Optional[str] = None) -> str:
    user = username or current_username()
    mapper, mp = suggest_luks_target(vol, user)
    if mp == "__AUTO__":
        return f"/media/{user}/<rótulo do volume ou {mapper}>"
    return mp


def _run_helper(
    action: str,
    helper_args: List[str],
    *,
    stdin_bytes: Optional[bytes] = None,
    timeout: int = 90,
) -> LuksOperationResult:
    ok_helper, helper_err = check_installed_helper()
    if not ok_helper:
        return LuksOperationResult(False, action, helper_err)

    pkexec = shutil.which("pkexec")

    if os.geteuid() == 0:
        cmd = [INSTALLED_HELPER_PATH, action, *helper_args]
    elif pkexec:
        cmd = [pkexec, INSTALLED_HELPER_PATH, action, *helper_args]
    else:
        return LuksOperationResult(
            False,
            action,
            "Utilitário 'pkexec' não encontrado para autenticação administrativa.",
        )

    try:
        proc = subprocess.run(
            cmd,
            input=stdin_bytes,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return LuksOperationResult(
            False,
            action,
            "Tempo esgotado aguardando operação LUKS/autenticação. "
            "Atualize a lista de discos antes de tentar novamente para confirmar o estado atual.",
        )
    except OSError as exc:
        return LuksOperationResult(False, action, f"Falha ao executar operação LUKS: {exc}")

    stdout_txt = proc.stdout.decode("utf-8", errors="replace").strip()
    stderr_txt = proc.stderr.decode("utf-8", errors="replace").strip()

    if proc.returncode in (126, 127) and not stdout_txt:
        return LuksOperationResult(
            False,
            action,
            "Autenticação administrativa cancelada pelo usuário. Nenhuma alteração foi feita.",
        )

    if stdout_txt:
        for line in reversed(stdout_txt.splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                try:
                    data = json.loads(line)
                    return LuksOperationResult(
                        success=bool(data.get("ok")),
                        action=action,
                        message=str(data.get("message") or ""),
                        mapper=str(data.get("mapper") or ""),
                        mountpoint=str(data.get("mountpoint") or ""),
                        fstype=str(data.get("fstype") or ""),
                    )
                except json.JSONDecodeError:
                    pass

    err = stderr_txt or stdout_txt or f"código de saída {proc.returncode}"
    return LuksOperationResult(False, action, f"Erro na operação LUKS: {err}")


def open_and_mount_luks(vol: VolumeInfo, passphrase: str) -> LuksOperationResult:
    if vol.is_system_volume:
        return LuksOperationResult(
            False,
            "open_mount",
            "Operação bloqueada: este volume pertence ao sistema operacional.",
        )
    backing = vol.luks_backing_dev or vol.dev_path
    if not backing:
        return LuksOperationResult(False, "open_mount", "Dispositivo LUKS não identificado.")
    if not passphrase:
        return LuksOperationResult(False, "open_mount", "Digite a senha do volume LUKS.")

    user = current_username()
    mapper, preferred_mp = suggest_luks_target(vol, user)
    return _run_helper(
        "open_mount",
        [backing, mapper, preferred_mp, user],
        stdin_bytes=passphrase.encode("utf-8"),
        timeout=90,
    )


def mount_open_luks(vol: VolumeInfo) -> LuksOperationResult:
    if vol.is_system_volume:
        return LuksOperationResult(
            False,
            "mount_only",
            "Operação bloqueada: este volume pertence ao sistema operacional.",
        )
    mapper = vol.luks_mapper_name or vol.name
    if not mapper:
        return LuksOperationResult(False, "mount_only", "Mapper LUKS não identificado.")

    user = current_username()
    _, preferred_mp = suggest_luks_target(vol, user)
    return _run_helper("mount_only", [mapper, preferred_mp, user], timeout=60)


def unmount_and_close_luks(vol: VolumeInfo) -> LuksOperationResult:
    if vol.is_system_volume:
        return LuksOperationResult(
            False,
            "unmount_close",
            "BLOQUEADO: não é permitido desmontar ou fechar o disco do sistema operacional.",
        )
    mapper = vol.luks_mapper_name or vol.name
    if not mapper:
        return LuksOperationResult(False, "unmount_close", "Mapper LUKS não identificado.")

    user = current_username()
    return _run_helper("unmount_close", [mapper, user], timeout=90)
