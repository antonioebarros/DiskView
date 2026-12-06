#!/usr/bin/python3 -I
"""Helper privilegiado (executado via pkexec em /usr/libexec/diskview/luks_helper.py).

Regras estritas de segurança e anti-corrupção:
- Verifica que roda como root e que o próprio arquivo pertence a root sem escrita para grupo/outros (S-01).
- Deriva o usuário exclusivamente de PKEXEC_UID/SUDO_UID e valida contra o argumento (S-02).
- Monta sempre com `nosuid,nodev` (+ `umask=077` em FAT/NTFS/exFAT) (S-03).
- Confirma `CRYPT-LUKS` via cryptsetup/sysfs e bloqueia caminhos do sistema por prefixo (S-04).
- Impede colisão de nome de mapper verificando `cryptsetup status` contra o backing device (B-01).
- Envolve toda execução em try/except global para sempre retornar JSON estruturado (B-07).
- Na desmontagem: `fuser` + `sync` + `umount` normal (NUNCA `-f`/`-l`) + `udevadm settle` + `cryptsetup close`.
"""

from __future__ import annotations

import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

VALID_DEV_RE = re.compile(r"^/dev/[A-Za-z0-9_.-]+$")
VALID_MAPPER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
SAFE_DIR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_. -]{0,63}$")

# Lista unificada de raízes críticas do sistema (alinhada com core/disks.py e core/safety.py)
SYSTEM_MOUNT_PREFIXES = (
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/usr",
    "/var",
    "[SWAP]",
)


def _emit(ok: bool, message: str, **extra: Any) -> int:
    payload: Dict[str, Any] = {"ok": ok, "message": message}
    payload.update(extra)
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0 if ok else 1


def _find_bin(name: str, fallbacks: Tuple[str, ...]) -> Optional[str]:
    for cand in fallbacks:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return shutil.which(name)


def _verify_helper_security() -> Tuple[bool, str]:
    """Garante S-01: o helper só roda como root se estiver instalado em local pertencente a root."""
    if os.geteuid() != 0:
        return False, "Este helper precisa ser executado com privilégios administrativos (pkexec)."

    try:
        st_file = os.stat(os.path.realpath(__file__))
        st_dir = os.stat(os.path.dirname(os.path.realpath(__file__)))
    except OSError as exc:
        return False, f"Não foi possível verificar permissões do helper: {exc}"

    if st_file.st_uid != 0 or st_dir.st_uid != 0:
        return (
            False,
            "BLOQUEADO (S-01): o helper LUKS não pertence ao root. "
            "Execute 'sudo ./instalar-seguranca.sh' para instalar em /usr/libexec/diskview/.",
        )

    if (st_file.st_mode & (stat.S_IWGRP | stat.S_IWOTH)) or (st_dir.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        return (
            False,
            "BLOQUEADO (S-01): permissões inseguras no helper/diretório (gravável por grupo/outros).",
        )

    return True, "OK"


def _is_system_mountpoint(mp: str) -> bool:
    """Bloqueia raízes críticas do sistema por prefixo (ex.: /var/lib/docker, /boot/grub, /home/x)."""
    if not mp:
        return False
    if mp == "[SWAP]":
        return True
    norm = os.path.normpath(mp)
    if norm == "/":
        return True
    for root in SYSTEM_MOUNT_PREFIXES:
        if root in ("/", "[SWAP]"):
            continue
        if norm == root or norm.startswith(root + "/"):
            # Permite /run/media/<user>/<vol> (mídias removíveis), bloqueia todo o resto de /run
            if root == "/run":
                parts = norm.strip("/").split("/")
                if len(parts) >= 4 and parts[0] == "run" and parts[1] == "media":
                    continue
            return True
    return False


def _is_allowed_user_unmount_path(mp: str, username: str) -> bool:
    """No unmount_close, só permite desmontar pontos sob /media/<user>/ ou /run/media/<user>/."""
    norm = os.path.normpath(mp)
    allowed_bases = (
        os.path.normpath(f"/media/{username}") + "/",
        os.path.normpath(f"/run/media/{username}") + "/",
    )
    return any(norm.startswith(base) for base in allowed_bases)


def _validate_block_device(dev_path: str) -> Tuple[bool, str]:
    if not dev_path or not VALID_DEV_RE.match(dev_path):
        return False, f"Caminho de dispositivo inválido: {dev_path!r}"
    try:
        st = os.stat(dev_path)
    except OSError as exc:
        return False, f"Dispositivo inacessível ({dev_path}): {exc}"
    if not stat.S_ISBLK(st.st_mode):
        return False, f"O caminho '{dev_path}' não é um dispositivo de bloco."
    return True, "OK"


def _validate_mapper_name(name: str) -> Tuple[bool, str]:
    if not name or not VALID_MAPPER_RE.match(name) or ".." in name:
        return False, f"Nome de mapper LUKS inválido: {name!r}"
    return True, "OK"


def _resolve_authenticated_user(
    arg_username: str,
    env: Optional[Dict[str, str]] = None,
) -> Tuple[Optional[pwd.struct_passwd], str]:
    """Deriva o usuário exclusivamente de PKEXEC_UID / SUDO_UID e rejeita divergências (S-02)."""
    env_map = env if env is not None else os.environ
    uid_str = env_map.get("PKEXEC_UID") or env_map.get("SUDO_UID")
    if not uid_str:
        return None, "BLOQUEADO (S-02): PKEXEC_UID/SUDO_UID ausente no ambiente."
    try:
        uid = int(uid_str)
    except ValueError:
        return None, f"PKEXEC_UID inválido: {uid_str!r}"
    if uid < 1000:
        return None, "Operação permitida apenas para usuários comuns (UID >= 1000)."
    try:
        pw = pwd.getpwuid(uid)
    except KeyError:
        return None, f"UID autenticado inexistente: {uid}"
    if arg_username and arg_username != pw.pw_name:
        return (
            None,
            f"BLOQUEADO (S-02): usuário solicitado ({arg_username!r}) diverge do usuário autenticado ({pw.pw_name!r}).",
        )
    return pw, "OK"


def _sanitize_mount_label(raw: str, fallback: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", (raw or "").strip()).strip("._-")
    if not cleaned or cleaned in (".", ".."):
        cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", fallback).strip("._-") or "luks_disk"
    return cleaned[:48]


def _validate_mount_point_for_mount(mount_point: str, username: str) -> Tuple[bool, str]:
    norm = os.path.normpath(mount_point)
    allowed_prefix = os.path.normpath(f"/media/{username}")
    if _is_system_mountpoint(norm) or norm == allowed_prefix:
        return False, f"Ponto de montagem não permitido: {norm}"
    if not norm.startswith(allowed_prefix + "/"):
        return False, f"Por segurança, montagens só são permitidas dentro de '{allowed_prefix}/'."
    rel = norm[len(allowed_prefix) + 1 :]
    if "/" in rel or rel in ("", ".", "..") or not SAFE_DIR_RE.match(rel):
        return False, f"Nome de pasta de montagem inválido: {rel!r}"
    return True, "OK"


def _run_cmd(
    cmd: List[str],
    *,
    input_bytes: Optional[bytes] = None,
    timeout: int = 30,
) -> Tuple[Optional[subprocess.CompletedProcess], Optional[str]]:
    try:
        if input_bytes is not None:
            proc = subprocess.run(cmd, input=input_bytes, capture_output=True, timeout=timeout, check=False)
        else:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return proc, None
    except subprocess.TimeoutExpired:
        return None, f"Tempo esgotado executando '{os.path.basename(cmd[0])}'."
    except OSError as exc:
        return None, f"Falha ao executar '{os.path.basename(cmd[0])}': {exc}"


def _cryptsetup_status_info(mapper_name: str) -> Tuple[bool, str, str]:
    """Consulta `cryptsetup status <mapper>` e retorna (eh_luks, tipo, backing_device)."""
    cryptsetup = _find_bin("cryptsetup", ("/usr/sbin/cryptsetup", "/sbin/cryptsetup", "/usr/bin/cryptsetup"))
    if not cryptsetup:
        return False, "", ""
    proc, err = _run_cmd([cryptsetup, "status", mapper_name], timeout=10)
    if err or proc is None or proc.returncode != 0:
        return False, "", ""

    luks_type = ""
    backing = ""
    for raw in (proc.stdout or "").splitlines():
        line = raw.strip()
        if line.startswith("type:"):
            luks_type = line.split(":", 1)[1].strip()
        elif line.startswith("device:"):
            backing = line.split(":", 1)[1].strip()

    is_luks = luks_type.upper().startswith("LUKS")
    return is_luks, luks_type, backing


def _verify_mapper_is_luks(mapper_name: str, expected_backing_dev: Optional[str] = None) -> Tuple[bool, str]:
    """Confirma que o mapper é genuinamente LUKS (S-04) e pertence ao dispositivo esperado (B-01)."""
    mapper_dev = f"/dev/mapper/{mapper_name}"
    if not os.path.exists(mapper_dev):
        return False, f"Mapper LUKS não encontrado: {mapper_dev}"

    is_luks, luks_type, actual_backing = _cryptsetup_status_info(mapper_name)
    if not is_luks:
        return False, f"BLOQUEADO (S-04): '/dev/mapper/{mapper_name}' não é um volume LUKS ativo (tipo: {luks_type or 'desconhecido'})."

    if expected_backing_dev:
        exp_real = os.path.realpath(expected_backing_dev)
        act_real = os.path.realpath(actual_backing) if actual_backing else ""
        if not act_real or act_real != exp_real:
            return (
                False,
                f"BLOQUEADO (B-01): colisão de nome — '/dev/mapper/{mapper_name}' pertence a '{actual_backing}', "
                f"não a '{expected_backing_dev}'.",
            )

    return True, "OK"


def _find_free_mapper_name(base_name: str) -> Optional[str]:
    if not os.path.exists(f"/dev/mapper/{base_name}"):
        return base_name
    for idx in range(2, 20):
        cand = f"{base_name}-{idx}"
        if len(cand) <= 64 and not os.path.exists(f"/dev/mapper/{cand}"):
            return cand
    return None


def _find_mounts_for_source(source_dev: str) -> List[str]:
    findmnt = _find_bin("findmnt", ("/usr/bin/findmnt", "/bin/findmnt"))
    if not findmnt:
        return []
    real_src = os.path.realpath(source_dev) if os.path.exists(source_dev) else source_dev
    mounts: List[str] = []
    for candidate in {source_dev, real_src}:
        proc, err = _run_cmd([findmnt, "-rn", "-o", "TARGET", "-S", candidate], timeout=10)
        if not err and proc and proc.returncode == 0:
            for line in proc.stdout.splitlines():
                mp = line.strip()
                if mp and mp not in mounts:
                    mounts.append(mp)
    return mounts


def _is_mountpoint_active(path: str) -> bool:
    findmnt = _find_bin("findmnt", ("/usr/bin/findmnt", "/bin/findmnt"))
    if not findmnt:
        return os.path.ismount(path)
    proc, err = _run_cmd([findmnt, "-rn", "--mountpoint", path], timeout=5)
    return bool(not err and proc and proc.returncode == 0 and proc.stdout.strip())


def _lsblk_subtree_info(dev_path: str) -> Tuple[List[str], List[str], List[str]]:
    lsblk = _find_bin("lsblk", ("/usr/bin/lsblk", "/bin/lsblk"))
    if not lsblk:
        return [], [], []
    proc, err = _run_cmd([lsblk, "-J", "-o", "NAME,TYPE,MOUNTPOINTS,FSTYPE", dev_path], timeout=10)
    if err or proc is None or proc.returncode != 0 or not proc.stdout.strip():
        return [], [], []

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return [], [], []

    mounts: List[str] = []
    crypt_mappers: List[str] = []
    extra_children: List[str] = []

    def walk(node: Dict[str, Any], is_root: bool) -> None:
        ntype = str(node.get("type") or "")
        name = str(node.get("name") or "")
        for mp in node.get("mountpoints") or []:
            if mp and isinstance(mp, str) and mp not in mounts:
                mounts.append(mp)
        if ntype == "crypt" and name:
            crypt_mappers.append(name)
        elif not is_root and ntype in ("lvm", "part") and name:
            extra_children.append(f"{name} ({ntype})")
        for ch in node.get("children") or []:
            walk(ch, False)

    for b in data.get("blockdevices") or []:
        walk(b, True)

    return mounts, crypt_mappers, extra_children


def _udev_settle() -> None:
    udevadm = _find_bin("udevadm", ("/usr/bin/udevadm", "/sbin/udevadm", "/usr/sbin/udevadm"))
    if udevadm:
        _run_cmd([udevadm, "settle", "--timeout=5"], timeout=8)


def _blkid_field(dev_path: str, field: str) -> str:
    blkid = _find_bin("blkid", ("/usr/sbin/blkid", "/sbin/blkid", "/usr/bin/blkid"))
    if not blkid:
        return ""
    proc, err = _run_cmd([blkid, "-o", "value", "-s", field, dev_path], timeout=8)
    return proc.stdout.strip() if (not err and proc and proc.returncode == 0) else ""


def _describe_busy_processes(mount_point: str) -> List[str]:
    fuser = _find_bin("fuser", ("/usr/bin/fuser", "/bin/fuser", "/sbin/fuser"))
    if not fuser:
        return []
    proc, err = _run_cmd([fuser, "-m", mount_point], timeout=8)
    if err or proc is None:
        return []
    pids = re.findall(r"\b\d+\b", proc.stdout or "")
    if not pids:
        return []

    names: List[str] = []
    seen = set()
    for pid in pids[:12]:
        try:
            with open(f"/proc/{pid}/comm", "r", encoding="utf-8") as f:
                comm = f.read().strip()
        except OSError:
            comm = f"pid:{pid}"
        label = f"{comm} ({pid})"
        if label not in seen:
            seen.add(label)
            names.append(label)
    return names


def _pick_free_mountpoint(preferred: str, username: str) -> Tuple[Optional[str], str]:
    ok, reason = _validate_mount_point_for_mount(preferred, username)
    if not ok:
        return None, reason

    if not _is_mountpoint_active(preferred):
        return preferred, "OK"

    for suffix in range(2, 10):
        cand = f"{preferred}-{suffix}"
        ok_c, _ = _validate_mount_point_for_mount(cand, username)
        if ok_c and not _is_mountpoint_active(cand):
            return cand, "OK"

    return None, f"O ponto de montagem '{preferred}' já está ocupado por outro disco."


def _mount_decrypted_mapper(
    mapper_dev: str,
    preferred_mount: str,
    username: str,
    pw: pwd.struct_passwd,
) -> Tuple[bool, str, str, str]:
    existing = _find_mounts_for_source(mapper_dev)
    if existing:
        fstype = _blkid_field(mapper_dev, "TYPE")
        return True, existing[0], fstype, f"Volume já estava montado em {existing[0]}."

    fstype = _blkid_field(mapper_dev, "TYPE")
    label = _blkid_field(mapper_dev, "LABEL")

    if not fstype:
        return (
            False,
            "",
            "",
            "Volume LUKS foi descriptografado, mas nenhum sistema de arquivos montável foi "
            "detectado diretamente no mapper (pode conter partições ou LVM interno).",
        )

    if fstype == "LVM2_member":
        return (
            False,
            "",
            fstype,
            "Volume LUKS contém um grupo LVM2 interno. Ele foi aberto, mas volumes lógicos "
            "LVM internos devem ser montados individualmente.",
        )

    if preferred_mount == "__AUTO__":
        dir_name = _sanitize_mount_label(label, os.path.basename(mapper_dev))
        preferred_mount = f"/media/{username}/{dir_name}"

    mount_point, mp_reason = _pick_free_mountpoint(preferred_mount, username)
    if not mount_point:
        return False, "", fstype, mp_reason

    os.makedirs(mount_point, mode=0o750, exist_ok=True)

    mount_bin = _find_bin("mount", ("/usr/bin/mount", "/bin/mount"))
    if not mount_bin:
        return False, "", fstype, "Utilitário 'mount' não encontrado."

    # S-03: sempre nosuid,nodev (+ uid/gid/umask=077 em FAT/exFAT/NTFS)
    opts = ["nosuid", "nodev"]
    if fstype in ("vfat", "exfat", "ntfs", "ntfs3", "msdos"):
        opts.extend([f"uid={pw.pw_uid}", f"gid={pw.pw_gid}", "umask=077"])
    cmd = [mount_bin, "-o", ",".join(opts), mapper_dev, mount_point]

    proc, err_run = _run_cmd(cmd, timeout=30)
    if err_run or proc is None or proc.returncode != 0:
        err = err_run or (proc.stderr.strip() if proc else "") or (proc.stdout.strip() if proc else "") or "erro desconhecido"
        try:
            if os.path.isdir(mount_point) and not os.listdir(mount_point):
                os.rmdir(mount_point)
        except OSError:
            pass
        return False, "", fstype, f"Falha ao montar {mapper_dev}: {err}"

    if fstype in ("ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs"):
        try:
            os.chown(mount_point, pw.pw_uid, pw.pw_gid)
        except OSError:
            pass

    return True, mount_point, fstype, f"Montado com segurança em {mount_point} ({fstype}, nosuid/nodev)."


def cmd_open_mount(args: List[str]) -> int:
    if len(args) != 4:
        return _emit(False, "Uso interno inválido para open_mount.")
    backing_dev, mapper_name, preferred_mount, arg_username = args

    ok_d, msg_d = _validate_block_device(backing_dev)
    if not ok_d:
        return _emit(False, msg_d)
    ok_m, msg_m = _validate_mapper_name(mapper_name)
    if not ok_m:
        return _emit(False, msg_m)
    pw, msg_u = _resolve_authenticated_user(arg_username)
    if pw is None:
        return _emit(False, msg_u)
    username = pw.pw_name

    sub_mounts, existing_mappers, _ = _lsblk_subtree_info(backing_dev)
    if any(_is_system_mountpoint(m) for m in sub_mounts):
        return _emit(False, "Operação bloqueada: este dispositivo pertence ao sistema operacional.")

    cryptsetup = _find_bin("cryptsetup", ("/usr/sbin/cryptsetup", "/sbin/cryptsetup", "/usr/bin/cryptsetup"))
    if not cryptsetup:
        return _emit(False, "Utilitário 'cryptsetup' não encontrado no sistema.")

    check_luks, err_chk = _run_cmd([cryptsetup, "isLuks", backing_dev], timeout=10)
    if err_chk or check_luks is None or check_luks.returncode != 0:
        return _emit(False, err_chk or f"O dispositivo {backing_dev} não é um volume LUKS válido.")

    passphrase_bytes = sys.stdin.buffer.read()

    opened_now = False
    if existing_mappers:
        actual_mapper = existing_mappers[0]
        ok_verify, v_msg = _verify_mapper_is_luks(actual_mapper, expected_backing_dev=backing_dev)
        if not ok_verify:
            return _emit(False, v_msg)
    else:
        # B-01: evita colisão com um mapper de OUTRO disco já existente
        free_mapper = _find_free_mapper_name(mapper_name)
        if not free_mapper:
            return _emit(False, f"Nome de mapper '{mapper_name}' já está em uso por outro dispositivo.")
        actual_mapper = free_mapper

        if not passphrase_bytes:
            return _emit(False, "Senha LUKS vazia.")

        proc_open, err_open = _run_cmd(
            [cryptsetup, "open", "--type", "luks", "--key-file=-", backing_dev, actual_mapper],
            input_bytes=passphrase_bytes,
            timeout=45,
        )
        del passphrase_bytes

        if err_open:
            # Verifica se o mapper chegou a abrir apesar do timeout (B-07)
            if os.path.exists(f"/dev/mapper/{actual_mapper}"):
                return _emit(
                    False,
                    f"{err_open} O mapper '{actual_mapper}' pode ter sido aberto — atualize os discos antes de repetir.",
                    mapper=actual_mapper,
                )
            return _emit(False, err_open)

        if proc_open is None or proc_open.returncode != 0:
            err_txt = proc_open.stderr.decode("utf-8", errors="replace").strip() if proc_open else ""
            if proc_open and (proc_open.returncode == 2 or "no key available" in err_txt.lower()):
                return _emit(False, "Senha incorreta para este volume LUKS.")
            return _emit(False, f"Falha ao descriptografar LUKS: {err_txt or 'erro desconhecido'}")
        opened_now = True
        _udev_settle()

    mapper_dev = f"/dev/mapper/{actual_mapper}"
    ok_mnt, mp, fstype, msg_mnt = _mount_decrypted_mapper(mapper_dev, preferred_mount, username, pw)
    if not ok_mnt:
        return _emit(False, msg_mnt, mapper=actual_mapper, opened=True, opened_now=opened_now)

    return _emit(
        True,
        f"Volume LUKS aberto ({actual_mapper}) e montado em {mp}.",
        mapper=actual_mapper,
        mountpoint=mp,
        fstype=fstype,
    )


def cmd_mount_only(args: List[str]) -> int:
    if len(args) != 3:
        return _emit(False, "Uso interno inválido para mount_only.")
    mapper_name, preferred_mount, arg_username = args

    ok_m, msg_m = _validate_mapper_name(mapper_name)
    if not ok_m:
        return _emit(False, msg_m)
    pw, msg_u = _resolve_authenticated_user(arg_username)
    if pw is None:
        return _emit(False, msg_u)
    username = pw.pw_name

    # S-04: confirma que o mapper é realmente LUKS
    ok_luks, l_msg = _verify_mapper_is_luks(mapper_name)
    if not ok_luks:
        return _emit(False, l_msg)

    mapper_dev = f"/dev/mapper/{mapper_name}"
    sub_mounts, _, _ = _lsblk_subtree_info(mapper_dev)
    if any(_is_system_mountpoint(m) for m in sub_mounts):
        return _emit(False, "Operação bloqueada: volume do sistema operacional.")

    ok_mnt, mp, fstype, msg_mnt = _mount_decrypted_mapper(mapper_dev, preferred_mount, username, pw)
    if not ok_mnt:
        return _emit(False, msg_mnt, mapper=mapper_name)

    return _emit(True, msg_mnt, mapper=mapper_name, mountpoint=mp, fstype=fstype)


def cmd_unmount_close(args: List[str]) -> int:
    if len(args) != 2:
        return _emit(False, "Uso interno inválido para unmount_close.")
    mapper_name, arg_username = args

    ok_m, msg_m = _validate_mapper_name(mapper_name)
    if not ok_m:
        return _emit(False, msg_m)
    pw, msg_u = _resolve_authenticated_user(arg_username)
    if pw is None:
        return _emit(False, msg_u)
    username = pw.pw_name

    mapper_dev = f"/dev/mapper/{mapper_name}"
    if not os.path.exists(mapper_dev):
        return _emit(True, f"O volume /dev/mapper/{mapper_name} já estava fechado.", mapper=mapper_name)

    # S-04: confirma que é um volume LUKS real (recusa LVM/dm-raid arbitrários)
    ok_luks, l_msg = _verify_mapper_is_luks(mapper_name)
    if not ok_luks:
        return _emit(False, l_msg)

    sub_mounts, _, extra_children = _lsblk_subtree_info(mapper_dev)
    direct_mounts = _find_mounts_for_source(mapper_dev)
    all_mounts: List[str] = []
    for mp in sub_mounts + direct_mounts:
        if mp and mp not in all_mounts:
            all_mounts.append(mp)

    for mp in all_mounts:
        if _is_system_mountpoint(mp):
            return _emit(
                False,
                f"BLOQUEADO POR SEGURANÇA: ponto de montagem do sistema ({mp}).",
            )
        if not _is_allowed_user_unmount_path(mp, username):
            return _emit(
                False,
                f"BLOQUEADO POR SEGURANÇA (S-04): ponto de montagem '{mp}' está fora de /media/{username}/ ou /run/media/{username}/.",
            )

    if extra_children:
        return _emit(
            False,
            f"Este contêiner LUKS possui volumes internos ({', '.join(extra_children)}). "
            "Desmonte os volumes internos separadamente para evitar qualquer risco.",
        )

    for mp in all_mounts:
        busy = _describe_busy_processes(mp)
        if busy:
            return _emit(
                False,
                f"O disco em '{mp}' está em uso por: {', '.join(busy)}.\n"
                "Feche arquivos, terminais ou gerenciadores abertos nesta pasta e tente novamente. "
                "Nada foi forçado para evitar corrupção.",
            )

    sync_bin = _find_bin("sync", ("/usr/bin/sync", "/bin/sync"))
    if sync_bin:
        for mp in all_mounts:
            _run_cmd([sync_bin, "-f", mp], timeout=60)
        _run_cmd([sync_bin], timeout=60)

    umount_bin = _find_bin("umount", ("/usr/bin/umount", "/bin/umount"))
    if not umount_bin:
        return _emit(False, "Utilitário 'umount' não encontrado.")

    media_prefix = os.path.normpath(f"/media/{username}") + "/"
    unmounted_paths: List[str] = []
    for mp in all_mounts:
        proc_u, err_u = _run_cmd([umount_bin, mp], timeout=30)
        if err_u or proc_u is None or proc_u.returncode != 0:
            err = err_u or (proc_u.stderr.strip() if proc_u else "") or "erro desconhecido"
            return _emit(
                False,
                f"Não foi possível desmontar '{mp}' com segurança ({err}). "
                "O volume LUKS NÃO foi fechado para proteger seus dados contra corrupção.",
            )
        unmounted_paths.append(mp)

    remaining = _find_mounts_for_source(mapper_dev)
    if remaining:
        return _emit(
            False,
            f"Ainda existem montagens ativas em {mapper_dev}: {', '.join(remaining)}. "
            "Fechamento LUKS abortado por segurança.",
        )

    _udev_settle()

    cryptsetup = _find_bin("cryptsetup", ("/usr/sbin/cryptsetup", "/sbin/cryptsetup", "/usr/bin/cryptsetup"))
    if not cryptsetup:
        return _emit(False, "Utilitário 'cryptsetup' não encontrado.")

    proc_close, err_c = _run_cmd([cryptsetup, "close", mapper_name], timeout=30)
    if err_c or proc_close is None or proc_close.returncode != 0:
        err = err_c or (proc_close.stderr.strip() if proc_close else "") or "erro desconhecido"
        return _emit(
            False,
            f"Partição desmontada, mas 'cryptsetup close {mapper_name}' falhou: {err}",
        )

    for mp in unmounted_paths:
        norm_mp = os.path.normpath(mp)
        if norm_mp.startswith(media_prefix):
            try:
                if os.path.isdir(norm_mp) and not os.listdir(norm_mp):
                    os.rmdir(norm_mp)
            except OSError:
                pass

    return _emit(
        True,
        f"Volume desmontado com segurança e contêiner LUKS '{mapper_name}' fechado. "
        "O disco está protegido.",
        mapper=mapper_name,
        unmounted=unmounted_paths,
    )


def main() -> int:
    try:
        ok_sec, sec_msg = _verify_helper_security()
        if not ok_sec:
            return _emit(False, sec_msg)

        if len(sys.argv) < 2:
            return _emit(False, "Ação não especificada.")
        action = sys.argv[1]
        rest = sys.argv[2:]
        if action == "open_mount":
            return cmd_open_mount(rest)
        if action == "mount_only":
            return cmd_mount_only(rest)
        if action == "unmount_close":
            return cmd_unmount_close(rest)
        return _emit(False, f"Ação desconhecida: {action}")
    except Exception as exc:  # B-07: garante JSON mesmo em erro inesperado
        return _emit(False, f"Erro interno inesperado no helper LUKS: {exc}")


if __name__ == "__main__":
    raise SystemExit(main())
