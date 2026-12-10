"""Valida a identidade de arquivos e protege operações de remoção no Linux."""

from __future__ import annotations

import ctypes
import datetime
import errno
import os
import secrets
import stat
from contextlib import ExitStack
from typing import Optional, Set, Tuple
from urllib.parse import quote_from_bytes

from core.disks import list_active_mountpoints
from core.models import DeleteResult
from core.thumbnails import purge_file_thumbnails_on_disk

CRITICAL_SYSTEM_ROOTS = (
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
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
)

AUDIT_MAX_BYTES = 1024 * 1024  # 1 MB
AUDIT_BACKUPS = 3
DIRECTORY_FLAGS = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW

_libc = ctypes.CDLL(None, use_errno=True)
_renameat2 = getattr(_libc, "renameat2", None)
if _renameat2 is not None:
    _renameat2.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    _renameat2.restype = ctypes.c_int


def _is_under_allowed_run_media(norm_path: str) -> bool:
    parts = norm_path.strip("/").split("/")
    return len(parts) >= 5 and parts[0] == "run" and parts[1] == "media"


def _is_protected_location(norm_path: str) -> Optional[str]:
    if norm_path == "/":
        return "A raiz do sistema '/' é estritamente protegida."

    home_dir = os.path.normpath(os.path.expanduser("~"))
    if norm_path in ("/home", home_dir):
        return f"A pasta base '{norm_path}' é protegida contra exclusão."

    for root in CRITICAL_SYSTEM_ROOTS:
        if root == "/":
            continue
        if norm_path == root or norm_path.startswith(root + "/"):
            if root == "/run" and _is_under_allowed_run_media(norm_path):
                continue
            return f"Caminho protegido do sistema ({root}). Exclusão bloqueada por segurança."

    return None


def validate_path_for_deletion(
    path: str,
    *,
    allow_symlinks: bool = False,
    active_mounts: Optional[Set[str]] = None,
    expected_size: Optional[int] = None,
    expected_mtime: Optional[float] = None,
    expected_ino: Optional[int] = None,
    expected_device: Optional[int] = None,
    expected_ctime_ns: Optional[int] = None,
) -> Tuple[bool, str]:
    """Valida rigorosamente se um caminho pode ser apagado com segurança."""
    if not isinstance(path, str) or not path or "\0" in path:
        return False, "Caminho vazio ou inválido."

    if not os.path.isabs(path):
        return False, "Apenas caminhos absolutos são aceitos."

    norm_path = "/" + os.path.normpath(path).lstrip("/")

    try:
        st = os.lstat(norm_path)
    except FileNotFoundError:
        return False, "O arquivo não existe mais."
    except PermissionError:
        return False, "Sem permissão para acessar este arquivo."
    except OSError as exc:
        return False, f"Erro ao inspecionar arquivo: {exc}"

    if stat.S_ISDIR(st.st_mode):
        return False, "Exclusão de diretórios inteiros é bloqueada por segurança neste modo."

    is_link = stat.S_ISLNK(st.st_mode)
    if is_link and not allow_symlinks:
        return False, "Links simbólicos não podem ser sobrescritos/removidos neste modo."

    if not is_link and not stat.S_ISREG(st.st_mode):
        return False, "Apenas arquivos regulares podem ser apagados (dispositivos/sockets são bloqueados)."

    reason = _validate_snapshot(st, expected_size, expected_mtime, expected_ino, expected_device, expected_ctime_ns)
    if reason:
        return False, reason

    reason = _is_protected_location(norm_path)
    if reason:
        return False, reason

    real_target = os.path.realpath(norm_path)
    target_reason = _is_protected_location(real_target)
    if target_reason:
        return False, f"Destino real protegido: {target_reason}"

    mounts = active_mounts if active_mounts is not None else list_active_mountpoints()
    if norm_path in mounts or real_target in mounts:
        return False, "Pontos de montagem ativos não podem ser removidos."

    return True, "OK"


def _validate_snapshot(
    st: os.stat_result,
    expected_size: Optional[int],
    expected_mtime: Optional[float],
    expected_ino: Optional[int],
    expected_device: Optional[int],
    expected_ctime_ns: Optional[int],
) -> Optional[str]:
    if expected_device is not None and st.st_dev != expected_device:
        return "O dispositivo mudou desde a última varredura. Reescaneie antes de apagar."
    if expected_ino is not None and expected_ino > 0 and st.st_ino != expected_ino:
        return "O arquivo foi substituído desde a última varredura. Reescaneie antes de apagar."
    if expected_size is not None and st.st_size != expected_size:
        return "O tamanho do arquivo mudou desde a última varredura. Reescaneie antes de apagar."
    if (
        expected_mtime is not None and st.st_mtime != expected_mtime
        or expected_ctime_ns is not None and st.st_ctime_ns != expected_ctime_ns
    ):
        return "O arquivo foi modificado desde a última varredura. Reescaneie antes de apagar."
    return None


def _audit_log_path() -> str:
    base = os.environ.get("XDG_STATE_HOME", "")
    if not os.path.isabs(base):
        base = os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "diskview", "audit.log")


def _rotate_if_needed(log_file: str) -> None:
    try:
        if not os.path.isfile(log_file) or os.path.getsize(log_file) < AUDIT_MAX_BYTES:
            return
        for idx in range(AUDIT_BACKUPS, 0, -1):
            src = f"{log_file}.{idx - 1}" if idx > 1 else log_file
            dst = f"{log_file}.{idx}"
            if os.path.isfile(src):
                os.replace(src, dst)
    except OSError:
        pass


def write_audit_entry(
    mode: str,
    path: str,
    size_bytes: int,
    success: bool,
    message: str,
    *,
    redact_path: bool = True,
) -> None:
    """Grava registro local de auditoria com permissão 0700/0600 e rotação automática (P-02)."""
    try:
        log_file = _audit_log_path()
        log_dir = os.path.dirname(log_file)
        os.makedirs(log_dir, mode=0o700, exist_ok=True)
        st = os.lstat(log_dir)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            return
        _rotate_if_needed(log_file)

        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        status = "OK" if success else "ERRO"
        if redact_path:
            details = ""
        else:
            details = f" size={size_bytes} path={path!r} msg={message!r}"
        line = f"[{ts}] mode={mode} status={status}{details}\n"

        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(log_file, flags, 0o600)
        try:
            st = os.fstat(fd)
            if stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1:
                os.fchmod(fd, 0o600)
                os.write(fd, line.encode("utf-8", errors="replace"))
        finally:
            os.close(fd)
    except OSError:
        pass


def _open_directory(path: str) -> int:
    fd = os.open("/", DIRECTORY_FLAGS)
    try:
        for part in path.split("/"):
            if part:
                child = os.open(part, DIRECTORY_FLAGS, dir_fd=fd)
                os.close(fd)
                fd = child
        return fd
    except OSError:
        os.close(fd)
        raise


def _mkdir_at(parent_fd: int, name: str) -> int:
    try:
        os.mkdir(name, 0o700, dir_fd=parent_fd)
    except FileExistsError:
        pass
    fd = os.open(name, DIRECTORY_FLAGS, dir_fd=parent_fd)
    st = os.fstat(fd)
    if st.st_uid == os.geteuid() and not st.st_mode & 0o077:
        return fd
    os.close(fd)
    raise PermissionError(f"Diretório privado indisponível: {name}")


def _move_without_replacing(src_fd: int, src: str, dst_fd: int, dst: str) -> None:
    if _renameat2 is None:
        raise OSError(errno.ENOSYS, "Renomeação segura indisponível neste Linux.")
    if _renameat2(src_fd, os.fsencode(src), dst_fd, os.fsencode(dst), 1) != 0:  # RENAME_NOREPLACE
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def _mount_for_path(path: str, mounts: Set[str]) -> str:
    while path != "/" and path not in mounts:
        path = os.path.dirname(path)
    return path


def _open_trash(path: str, mounts: Set[str], source_device: int, stack: ExitStack) -> Tuple[int, str]:
    uid = os.geteuid()
    data_home = os.environ.get("XDG_DATA_HOME", "")
    if not os.path.isabs(data_home):
        data_home = os.path.join(os.path.expanduser("~"), ".local", "share")
    data_home = os.path.realpath(data_home)
    topdir = _mount_for_path(path, mounts)
    if _mount_for_path(data_home, mounts) == topdir:
        os.makedirs(data_home, mode=0o700, exist_ok=True)
        parent_fd = _open_directory(data_home)
        stack.callback(os.close, parent_fd)
        if os.fstat(parent_fd).st_dev == source_device:
            return _mkdir_at(parent_fd, "Trash"), path

    # A lixeira do volume mantém dados e metadados no mesmo sistema de arquivos.
    top_fd = _open_directory(topdir)
    stack.callback(os.close, top_fd)
    if os.fstat(top_fd).st_dev != source_device or topdir == "/":
        raise OSError("A Lixeira do volume está indisponível.")
    relative = os.path.relpath(path, topdir)
    try:
        shared_fd = os.open(".Trash", DIRECTORY_FLAGS, dir_fd=top_fd)
    except OSError:
        pass
    else:
        stack.callback(os.close, shared_fd)
        if os.fstat(shared_fd).st_mode & stat.S_ISVTX:
            try:
                return _mkdir_at(shared_fd, str(uid)), relative
            except OSError:
                pass
    return _mkdir_at(top_fd, f".Trash-{uid}"), relative


def _move_to_trash(path: str, name: str, staged_fd: int, mounts: Set[str], source_device: int) -> None:
    with ExitStack() as stack:
        trash_fd, restore_path = _open_trash(path, mounts, source_device, stack)
        stack.callback(os.close, trash_fd)
        files_fd = _mkdir_at(trash_fd, "files")
        stack.callback(os.close, files_fd)
        info_fd = _mkdir_at(trash_fd, "info")
        stack.callback(os.close, info_fd)

        encoded_path = quote_from_bytes(os.fsencode(restore_path))
        date = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
        metadata = f"[Trash Info]\nPath={encoded_path}\nDeletionDate={date}\n"
        candidate = name if len(os.fsencode(name)) <= 240 else secrets.token_hex(16)
        for _ in range(8):
            info_name = f"{candidate}.trashinfo"
            try:
                fd = os.open(info_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=info_fd)
            except FileExistsError:
                candidate = secrets.token_hex(16)
                continue
            try:
                with os.fdopen(fd, "w", encoding="ascii") as info_file:
                    info_file.write(metadata)
                _move_without_replacing(staged_fd, name, files_fd, candidate)
                return
            except FileExistsError:
                os.unlink(info_name, dir_fd=info_fd)
                candidate = secrets.token_hex(16)
            except OSError:
                os.unlink(info_name, dir_fd=info_fd)
                raise
        raise OSError("Não foi possível reservar um nome na Lixeira.")


def _same_file(before: os.stat_result, after: os.stat_result) -> bool:
    # Renomear altera ctime. O descritor original permanece aberto durante a comparação.
    return (
        before.st_dev == after.st_dev
        and before.st_ino == after.st_ino
        and before.st_mtime_ns == after.st_mtime_ns
        and before.st_size == after.st_size
        and stat.S_IFMT(before.st_mode) == stat.S_IFMT(after.st_mode)
    )


def _shred_staged_file(directory_fd: int, name: str, before: os.stat_result) -> None:
    fd = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd)
    try:
        current = os.fstat(fd)
        if not _same_file(before, current) or not stat.S_ISREG(current.st_mode):
            raise OSError("O arquivo mudou antes da sobrescrita.")
        if current.st_nlink != 1:
            raise OSError("O arquivo possui múltiplos hard links e não será sobrescrito.")
        # Impede que a sobrescrita preencha os buracos de um arquivo esparso.
        if current.st_size > current.st_blocks * 512:
            raise OSError("Arquivo esparso. Use a remoção sem sobrescrita.")
        chunk_size = min(1024 * 1024, current.st_size)
        zeros = bytes(chunk_size)
        try:
            for random_pass in (True, False):
                os.lseek(fd, 0, os.SEEK_SET)
                remaining = current.st_size
                while remaining:
                    size = min(remaining, chunk_size)
                    buffer = memoryview(os.urandom(size) if random_pass else zeros)[:size]
                    while buffer:
                        written = os.write(fd, buffer)
                        if not written:
                            raise OSError("Gravação interrompida.")
                        buffer = buffer[written:]
                    remaining -= size
                os.fsync(fd)
        except OSError as exc:
            raise OSError(f"Falha durante a sobrescrita. O conteúdo pode ter sido alterado: {exc}") from exc
    finally:
        os.close(fd)


def _remove_file(
    path: str,
    mode: str,
    mounts: Set[str],
    expected_size: Optional[int],
    expected_mtime: Optional[float],
    expected_ino: Optional[int],
    expected_device: Optional[int],
    expected_ctime_ns: Optional[int],
    redact_audit: bool,
) -> DeleteResult:
    size = 0
    before = None
    success = False
    try:
        allowed, reason = validate_path_for_deletion(path, allow_symlinks=mode != "shred", active_mounts=mounts)
        if not allowed:
            raise OSError(reason)

        norm = "/" + os.path.normpath(path).lstrip("/")
        parent, name = os.path.split(norm)
        with ExitStack() as stack:
            parent_fd = _open_directory(parent)
            stack.callback(os.close, parent_fd)
            file_fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent_fd)
            stack.callback(os.close, file_fd)
            before = os.fstat(file_fd)
            size = before.st_size
            reason = _validate_snapshot(
                before, expected_size, expected_mtime, expected_ino, expected_device, expected_ctime_ns,
            )
            if reason:
                raise OSError(reason)
            if not (stat.S_ISREG(before.st_mode) or mode != "shred" and stat.S_ISLNK(before.st_mode)):
                raise OSError("O destino deixou de ser um arquivo válido.")
            if mode == "shred" and before.st_nlink != 1:
                raise OSError("O arquivo possui múltiplos hard links e não será sobrescrito.")
            if stat.S_ISLNK(before.st_mode):
                target = os.readlink("", dir_fd=file_fd)
                reason = _is_protected_location(os.path.realpath(os.path.join(parent, target)))
                if reason:
                    raise OSError(reason)

            stage_name = f".diskview-{secrets.token_hex(12)}"
            os.mkdir(stage_name, 0o700, dir_fd=parent_fd)
            try:
                staged_fd = _mkdir_at(parent_fd, stage_name)
                stack.callback(os.close, staged_fd)
                _move_without_replacing(parent_fd, name, staged_fd, name)
                try:
                    staged = os.stat(name, dir_fd=staged_fd, follow_symlinks=False)
                    if not _same_file(before, staged):
                        raise OSError("O arquivo mudou enquanto era preparado para a remoção.")
                    if mode == "trash":
                        _move_to_trash(norm, name, staged_fd, mounts, before.st_dev)
                        message = "Movido para a Lixeira do sistema."
                    else:
                        if mode == "shred":
                            _shred_staged_file(staged_fd, name, before)
                        os.unlink(name, dir_fd=staged_fd)
                        message = "Arquivo removido permanentemente."
                    success = True
                except OSError as exc:
                    try:
                        _move_without_replacing(staged_fd, name, parent_fd, name)
                    except OSError:
                        recovery = os.path.join(parent, stage_name, name)
                        raise OSError(f"{exc} Verifique o arquivo preservado em {recovery!r}.") from exc
                    raise
            finally:
                try:
                    os.rmdir(stage_name, dir_fd=parent_fd)
                except OSError:
                    pass
    except OSError as exc:
        message = str(exc)

    if success and before is not None:
        purge_file_thumbnails_on_disk(path, file_stat=before)
    write_audit_entry(mode, path, size, success, message, redact_path=redact_audit)
    return DeleteResult(path=path, size_bytes=size, mode=mode, success=success, message=message)


def delete_to_trash(
    path: str,
    active_mounts: Optional[Set[str]] = None,
    *,
    expected_size: Optional[int] = None,
    expected_mtime: Optional[float] = None,
    expected_ino: Optional[int] = None,
    expected_device: Optional[int] = None,
    expected_ctime_ns: Optional[int] = None,
    redact_audit: bool = True,
) -> DeleteResult:
    mounts = active_mounts if active_mounts is not None else list_active_mountpoints()
    return _remove_file(
        path, "trash", mounts, expected_size, expected_mtime, expected_ino,
        expected_device, expected_ctime_ns, redact_audit,
    )


def delete_permanently(
    path: str,
    *,
    use_shred: bool = False,
    active_mounts: Optional[Set[str]] = None,
    expected_size: Optional[int] = None,
    expected_mtime: Optional[float] = None,
    expected_ino: Optional[int] = None,
    expected_device: Optional[int] = None,
    expected_ctime_ns: Optional[int] = None,
    redact_audit: bool = True,
) -> DeleteResult:
    mode = "shred" if use_shred else "unlink"
    mounts = active_mounts if active_mounts is not None else list_active_mountpoints()
    return _remove_file(
        path, mode, mounts, expected_size, expected_mtime, expected_ino,
        expected_device, expected_ctime_ns, redact_audit,
    )
