"""Descoberta nativa de discos e volumes Linux via lsblk, findmnt e statvfs."""

from __future__ import annotations

import json
import os
import subprocess
from typing import Any, Dict, List, Optional, Set, Tuple

from core.models import DiskInfo, VolumeInfo


IGNORED_DISK_PREFIXES = ("zram", "loop", "ram", "fd", "nbd")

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


def is_system_mountpoint(mp: str) -> bool:
    """Verifica por prefixo se o ponto de montagem pertence ao sistema (alinhado com luks_helper.py)."""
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
            if root == "/run":
                parts = norm.strip("/").split("/")
                if len(parts) >= 4 and parts[0] == "run" and parts[1] == "media":
                    continue
            return True
    return False


def _subtree_has_system_mount(node: Dict[str, Any]) -> bool:
    """Verifica recursivamente se algum nó na subárvore contém ponto de montagem do sistema."""
    for mp in _extract_mountpoints(node):
        if is_system_mountpoint(mp):
            return True
    if str(node.get("fstype") or "").strip() == "swap":
        return True
    for child in node.get("children") or []:
        if _subtree_has_system_mount(child):
            return True
    return False


def _safe_int(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _safe_bool(value: Any) -> Optional[bool]:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("1", "true", "yes"):
            return True
        if low in ("0", "false", "no"):
            return False
    return None


def _extract_mountpoints(node: Dict[str, Any]) -> List[str]:
    mounts: List[str] = []
    mps = node.get("mountpoints")
    if isinstance(mps, list):
        for mp in mps:
            if mp and isinstance(mp, str):
                mounts.append(mp)
    mp = node.get("mountpoint")
    if mp and isinstance(mp, str) and mp not in mounts:
        mounts.append(mp)
    return mounts


def _pick_primary_mountpoint(mountpoints: List[str]) -> Tuple[str, bool]:
    """Escolhe o ponto de montagem principal e informa se é swap."""
    if not mountpoints:
        return "", False
    real_mounts = [m for m in mountpoints if m != "[SWAP]"]
    if not real_mounts:
        return "[SWAP]", True
    # Prefere '/' se existir, senão o caminho mais curto (menos específico/bind)
    if "/" in real_mounts:
        return "/", False
    real_mounts.sort(key=lambda p: (len(p), p))
    return real_mounts[0], False


def _statvfs_usage(path: str) -> Tuple[Optional[int], Optional[int], Optional[int], Optional[float]]:
    """Consulta espaço total, usado e livre via os.statvfs (syscall nativa Linux)."""
    try:
        st = os.statvfs(path)
        frsize = st.f_frsize or st.f_bsize
        total = st.f_blocks * frsize
        free_root = st.f_bfree * frsize
        avail = st.f_bavail * frsize
        used = max(0, total - free_root)
        pct = (used / total * 100.0) if total > 0 else 0.0
        return total, used, avail, pct
    except OSError:
        return None, None, None, None


def _resolve_dev_path(node: Dict[str, Any]) -> str:
    vol_type = str(node.get("type") or "")
    name = str(node.get("name") or "")
    kname = str(node.get("kname") or name)
    if vol_type in ("crypt", "lvm") and name:
        mapper_path = f"/dev/mapper/{name}"
        if os.path.exists(mapper_path):
            return mapper_path
    return f"/dev/{kname}" if kname else ""


def _read_sysfs_rotational(disk_name: str) -> Optional[bool]:
    sys_path = f"/sys/block/{disk_name}/queue/rotational"
    try:
        with open(sys_path, "r", encoding="utf-8") as f:
            raw = f.read().strip()
        if raw == "0":
            return False
        if raw == "1":
            return True
    except OSError:
        pass
    return None


def parse_lsblk_json(data: Dict[str, Any], use_statvfs: bool = True) -> List[DiskInfo]:
    """Converte a saída JSON do lsblk em lista estruturada de DiskInfo + VolumeInfo."""
    disks: List[DiskInfo] = []
    blockdevices = data.get("blockdevices") or []

    for dev in blockdevices:
        dev_type = str(dev.get("type") or "")
        name = str(dev.get("name") or "")
        if dev_type != "disk" or not name:
            continue
        if any(name.startswith(pref) for pref in IGNORED_DISK_PREFIXES):
            continue

        kname = str(dev.get("kname") or name)
        dev_path = f"/dev/{kname}"
        size_bytes = _safe_int(dev.get("size")) or 0
        model = str(dev.get("model") or "").strip() or f"Disco {name}"
        serial = str(dev.get("serial") or "").strip()
        transport = str(dev.get("tran") or "").strip()
        rota = _safe_bool(dev.get("rota"))
        if rota is None:
            rota = _read_sysfs_rotational(kname)
        removable = bool(_safe_bool(dev.get("rm")) or _safe_bool(dev.get("hotplug")))

        disk = DiskInfo(
            name=name,
            kname=kname,
            dev_path=dev_path,
            size_bytes=size_bytes,
            model=model,
            serial=serial,
            transport=transport,
            is_rotational=rota,
            is_removable=removable,
        )

        volumes: List[VolumeInfo] = []

        def walk(
            node: Dict[str, Any],
            encrypted_ancestor: bool,
            luks_backing_dev: str,
            luks_backing_uuid: str,
            luks_mapper_name: str,
            luks_is_system: bool,
        ) -> None:
            node_type = str(node.get("type") or "")
            fstype = str(node.get("fstype") or "").strip()
            node_uuid = str(node.get("uuid") or "").strip()
            node_dev_path = _resolve_dev_path(node)
            children = node.get("children") or []
            mountpoints = _extract_mountpoints(node)
            primary_mp, is_swap = _pick_primary_mountpoint(mountpoints)
            if fstype == "swap":
                is_swap = True

            is_luks_container = (fstype == "crypto_LUKS")
            cur_backing_dev = luks_backing_dev
            cur_backing_uuid = luks_backing_uuid
            cur_mapper_name = luks_mapper_name
            cur_luks_sys = luks_is_system

            if is_luks_container:
                cur_backing_dev = node_dev_path
                cur_backing_uuid = node_uuid
                cur_luks_sys = cur_luks_sys or _subtree_has_system_mount(node)

            if node_type == "crypt":
                cur_mapper_name = str(node.get("name") or "")
                if not cur_backing_dev:
                    pk = str(node.get("pkname") or "")
                    cur_backing_dev = f"/dev/{pk}" if pk else disk.dev_path
                cur_luks_sys = cur_luks_sys or _subtree_has_system_mount(node)

            is_enc = encrypted_ancestor or is_luks_container or (node_type == "crypt")

            # Um nó folha (ou qualquer nó montado, ou disco inteiro LUKS fechado) vira um VolumeInfo relevante
            is_leaf = len(children) == 0
            include_node = (
                (node is not dev and (bool(mountpoints) or is_leaf))
                or (node is dev and (bool(mountpoints) or (is_luks_container and is_leaf)))
            )

            if include_node and not is_swap:
                # Ignora partições estendidas minúsculas (ex.: sda2 de 1 KB que só contém lógicas)
                node_size = _safe_int(node.get("size")) or 0
                is_tiny_extended = (
                    node_type == "part"
                    and node_size <= 4096
                    and not mountpoints
                    and not fstype
                )
                if not is_tiny_extended:
                    fs_size = _safe_int(node.get("fssize"))
                    fs_used = _safe_int(node.get("fsused"))
                    fs_avail = _safe_int(node.get("fsavail"))
                    fs_pct: Optional[float] = None

                    raw_pct = node.get("fsuse%")
                    if isinstance(raw_pct, str) and raw_pct.endswith("%"):
                        try:
                            fs_pct = float(raw_pct[:-1].strip())
                        except ValueError:
                            fs_pct = None

                    if use_statvfs and primary_mp and primary_mp != "[SWAP]" and os.path.isdir(primary_mp):
                        sv_size, sv_used, sv_avail, sv_pct = _statvfs_usage(primary_mp)
                        if sv_size is not None:
                            fs_size, fs_used, fs_avail, fs_pct = sv_size, sv_used, sv_avail, sv_pct
                    elif fs_size and fs_used is not None and fs_pct is None and fs_size > 0:
                        fs_pct = (fs_used / fs_size) * 100.0

                    # Determina estado LUKS exato
                    luks_state = "NONE"
                    if is_luks_container and is_leaf:
                        luks_state = "CLOSED"
                    elif is_enc:
                        luks_state = "OPEN_MOUNTED" if (primary_mp and not is_swap) else "OPEN_UNMOUNTED"

                    node_is_system = (
                        cur_luks_sys
                        or any(is_system_mountpoint(m) for m in mountpoints)
                    )

                    vol = VolumeInfo(
                        name=str(node.get("name") or ""),
                        kname=str(node.get("kname") or node.get("name") or ""),
                        dev_path=node_dev_path,
                        vol_type=node_type,
                        size_bytes=node_size,
                        fstype=fstype,
                        label=str(node.get("label") or "").strip(),
                        uuid=node_uuid,
                        mountpoint=primary_mp if not is_swap else "",
                        all_mountpoints=[m for m in mountpoints if m != "[SWAP]"],
                        fs_size=fs_size,
                        fs_used=fs_used,
                        fs_avail=fs_avail,
                        fs_use_pct=fs_pct,
                        is_encrypted=is_enc,
                        is_swap=is_swap,
                        parent_disk_name=disk.name,
                        parent_disk_dev=disk.dev_path,
                        is_rotational=disk.is_rotational,
                        luks_state=luks_state,
                        luks_backing_dev=cur_backing_dev,
                        luks_backing_uuid=cur_backing_uuid,
                        luks_mapper_name=cur_mapper_name,
                        is_system_volume=node_is_system,
                    )
                    volumes.append(vol)

            for child in children:
                walk(
                    child,
                    is_enc,
                    cur_backing_dev,
                    cur_backing_uuid,
                    cur_mapper_name,
                    cur_luks_sys,
                )

        walk(dev, False, "", "", "", False)

        # Ordena volumes: montados primeiro (com '/' no topo), depois os demais por tamanho desc
        volumes.sort(
            key=lambda v: (
                0 if v.is_mounted else 1,
                0 if v.mountpoint == "/" else 1,
                -v.size_bytes,
                v.name,
            )
        )
        disk.volumes = volumes
        disks.append(disk)

    return disks


def discover_disks() -> Tuple[List[DiskInfo], str]:
    """Executa lsblk nativo para descobrir discos e volumes reais.

    Retorna (lista_de_discos, mensagem_de_log).
    """
    columns_plural = (
        "NAME,KNAME,PKNAME,TYPE,SIZE,FSTYPE,LABEL,UUID,MOUNTPOINTS,"
        "MODEL,SERIAL,TRAN,ROTA,RM,HOTPLUG,FSSIZE,FSAVAIL,FSUSED,FSUSE%"
    )
    columns_singular = (
        "NAME,KNAME,PKNAME,TYPE,SIZE,FSTYPE,LABEL,UUID,MOUNTPOINT,"
        "MODEL,SERIAL,TRAN,ROTA,RM,HOTPLUG,FSSIZE,FSAVAIL,FSUSED,FSUSE%"
    )
    columns_legacy = (
        "NAME,KNAME,PKNAME,TYPE,SIZE,FSTYPE,LABEL,UUID,MOUNTPOINT,"
        "MODEL,SERIAL,ROTA,RM"
    )

    last_err = ""
    for cols in (columns_plural, columns_singular, columns_legacy):
        try:
            proc = subprocess.run(
                ["lsblk", "-J", "-b", "-o", cols],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout)
                disks = parse_lsblk_json(data, use_statvfs=True)
                total_vols = sum(len(d.mounted_volumes) for d in disks)
                return (
                    disks,
                    f"lsblk -> {len(disks)} disco(s) físico(s), {total_vols} volume(s) montado(s)",
                )
            last_err = proc.stderr.strip() or f"código {proc.returncode}"
        except Exception as exc:  # pragma: no cover
            last_err = str(exc)

    return [], f"lsblk falhou: {last_err}"


def list_active_mountpoints() -> Set[str]:
    """Retorna o conjunto de todos os pontos de montagem ativos no sistema."""
    mounts: Set[str] = {"/"}
    try:
        proc = subprocess.run(
            ["findmnt", "-rn", "-o", "TARGET"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                target = line.strip()
                if target:
                    mounts.add(os.path.normpath(target))
            return mounts
    except Exception:
        pass

    # Fallback: /proc/mounts
    try:
        with open("/proc/mounts", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    mp = parts[1].replace("\\040", " ")
                    mounts.add(os.path.normpath(mp))
    except OSError:
        pass
    return mounts
