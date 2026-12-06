"""Camada de segurança para exclusão de arquivos no Linux.

Garantias:
1. Bloqueio absoluto de pastas/arquivos críticos do sistema, pontos de montagem e symlinks perigosos.
2. Verificação de identidade do arquivo (`expected_size`, `expected_mtime`, `expected_ino`) para impedir
   exclusão de arquivo substituído após o scan (S-07).
3. Verificação com `O_NOFOLLOW` + `fstat` antes de `shred` para mitigar TOCTOU (S-06).
4. Modo padrão reversível via Lixeira nativa FreeDesktop (`gio trash`).
5. Log de auditoria local com permissão 0700/0600, rotação automática e opção de ofuscação para LUKS (P-02).
6. Limpeza de miniaturas em disco ao excluir arquivos (P-01).
"""

from __future__ import annotations

import datetime
import hashlib
import os
import shutil
import stat
import subprocess
from typing import Optional, Set, Tuple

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
) -> Tuple[bool, str]:
    """Valida rigorosamente se um caminho pode ser apagado com segurança."""
    if not path or not isinstance(path, str):
        return False, "Caminho vazio ou inválido."

    if not os.path.isabs(path):
        return False, "Apenas caminhos absolutos são aceitos."

    norm_path = os.path.normpath(path)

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

    # S-07: garante que o arquivo não foi substituído nem alterado desde a varredura
    if expected_ino is not None and expected_ino > 0 and st.st_ino != expected_ino:
        return False, "O arquivo foi substituído desde a última varredura (inode divergente). Re-escaneie antes de apagar."
    if expected_size is not None and st.st_size != expected_size:
        return False, "O tamanho do arquivo mudou desde a última varredura. Re-escaneie antes de apagar."
    if expected_mtime is not None and int(st.st_mtime) != int(expected_mtime):
        return False, "O arquivo foi modificado desde a última varredura. Re-escaneie antes de apagar."

    reason = _is_protected_location(norm_path)
    if reason:
        return False, reason

    parent_real = os.path.normpath(os.path.realpath(os.path.dirname(norm_path)))
    parent_reason = _is_protected_location(parent_real)
    if parent_reason and parent_real != os.path.normpath(os.path.expanduser("~")) and parent_real != "/home":
        return False, f"Diretório pai resolvido está protegido: {parent_reason}"

    real_target = os.path.normpath(os.path.realpath(norm_path))
    target_reason = _is_protected_location(real_target)
    if target_reason:
        return False, f"Destino real protegido: {target_reason}"

    mounts = active_mounts if active_mounts is not None else list_active_mountpoints()
    if norm_path in mounts or real_target in mounts:
        return False, "Pontos de montagem ativos não podem ser removidos."

    parent_dir = os.path.dirname(norm_path)
    if not os.access(parent_dir, os.W_OK):
        return False, f"Sem permissão de escrita na pasta '{parent_dir}'."

    return True, "OK"


def _audit_log_path() -> str:
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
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
    redact_path: bool = False,
) -> None:
    """Grava registro local de auditoria com permissão 0700/0600 e rotação automática (P-02)."""
    try:
        log_file = _audit_log_path()
        log_dir = os.path.dirname(log_file)
        os.makedirs(log_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(log_dir, 0o700)
        except OSError:
            pass
        _rotate_if_needed(log_file)

        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        status = "OK" if success else "ERRO"
        if redact_path:
            digest = hashlib.sha256(path.encode("utf-8", errors="replace")).hexdigest()[:16]
            logged_path = f"<LUKS:{digest}>"
        else:
            logged_path = repr(path)
        line = f"[{ts}] mode={mode} status={status} size={size_bytes} path={logged_path} msg={message}\n"

        fd = os.open(log_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.chmod(log_file, 0o600)
        except OSError:
            pass
        try:
            os.write(fd, line.encode("utf-8", errors="replace"))
        finally:
            os.close(fd)
    except OSError:
        pass


def delete_to_trash(
    path: str,
    active_mounts: Optional[Set[str]] = None,
    *,
    expected_size: Optional[int] = None,
    expected_mtime: Optional[float] = None,
    expected_ino: Optional[int] = None,
    redact_audit: bool = False,
) -> DeleteResult:
    """Move o arquivo com segurança para a Lixeira nativa do Linux (`gio trash`)."""
    allowed, reason = validate_path_for_deletion(
        path,
        allow_symlinks=True,
        active_mounts=active_mounts,
        expected_size=expected_size,
        expected_mtime=expected_mtime,
        expected_ino=expected_ino,
    )
    size_bytes = 0
    mtime = 0.0
    try:
        st = os.lstat(path)
        size_bytes = st.st_size
        mtime = st.st_mtime
    except OSError:
        pass

    if not allowed:
        write_audit_entry("trash", path, size_bytes, False, reason, redact_path=redact_audit)
        return DeleteResult(path=path, size_bytes=size_bytes, mode="trash", success=False, message=reason)

    gio_bin = shutil.which("gio")
    if not gio_bin:
        msg = "Comando nativo 'gio' não encontrado no sistema."
        write_audit_entry("trash", path, size_bytes, False, msg, redact_path=redact_audit)
        return DeleteResult(path=path, size_bytes=size_bytes, mode="trash", success=False, message=msg)

    try:
        proc = subprocess.run(
            [gio_bin, "trash", "--", path],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if proc.returncode == 0:
            purge_file_thumbnails_on_disk(path, mtime=mtime, size_bytes=size_bytes)
            msg = "Movido para a Lixeira com segurança (reversível)."
            write_audit_entry("trash", path, size_bytes, True, msg, redact_path=redact_audit)
            return DeleteResult(path=path, size_bytes=size_bytes, mode="trash", success=True, message=msg)
        err = proc.stderr.strip() or proc.stdout.strip() or f"código {proc.returncode}"
        write_audit_entry("trash", path, size_bytes, False, err, redact_path=redact_audit)
        return DeleteResult(path=path, size_bytes=size_bytes, mode="trash", success=False, message=err)
    except Exception as exc:
        msg = f"Falha ao mover para Lixeira: {exc}"
        write_audit_entry("trash", path, size_bytes, False, msg, redact_path=redact_audit)
        return DeleteResult(path=path, size_bytes=size_bytes, mode="trash", success=False, message=msg)


def _shred_fd_and_unlink(path: str, expected_ino: Optional[int]) -> Tuple[bool, str]:
    """Sobrescreve via descritor aberto com O_NOFOLLOW (mitiga TOCTOU S-06) e depois remove."""
    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        return False, f"Não foi possível abrir arquivo com segurança (O_NOFOLLOW): {exc}"

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return False, "Destino não é um arquivo regular (bloqueado por O_NOFOLLOW)."
        if expected_ino is not None and expected_ino > 0 and fst.st_ino != expected_ino:
            return False, "Inode mudou durante verificação (possível substituição concorrente)."

        size = fst.st_size
        chunk_size = 1024 * 1024
        # Passo 1: dados aleatórios
        os.lseek(fd, 0, os.SEEK_SET)
        rem = size
        while rem > 0:
            n = min(chunk_size, rem)
            os.write(fd, os.urandom(n))
            rem -= n
        os.fsync(fd)

        # Passo 2: zeragem
        os.lseek(fd, 0, os.SEEK_SET)
        zero_buf = b"\x00" * min(chunk_size, max(1, size))
        rem = size
        while rem > 0:
            n = min(len(zero_buf), rem)
            os.write(fd, zero_buf[:n])
            rem -= n
        os.fsync(fd)
    except OSError as exc:
        return False, f"Erro ao sobrescrever arquivo: {exc}"
    finally:
        os.close(fd)

    try:
        os.unlink(path)
    except OSError as exc:
        return False, f"Arquivo sobrescrito, mas falha ao remover entrada: {exc}"

    return True, "Sobrescrito (O_NOFOLLOW + fsync) e apagado permanentemente."


def delete_permanently(
    path: str,
    *,
    use_shred: bool = False,
    active_mounts: Optional[Set[str]] = None,
    expected_size: Optional[int] = None,
    expected_mtime: Optional[float] = None,
    expected_ino: Optional[int] = None,
    redact_audit: bool = False,
) -> DeleteResult:
    """Remove arquivo permanentemente (`unlink` ou sobrescrita atômica com O_NOFOLLOW)."""
    mode = "shred" if use_shred else "unlink"
    allowed, reason = validate_path_for_deletion(
        path,
        allow_symlinks=not use_shred,
        active_mounts=active_mounts,
        expected_size=expected_size,
        expected_mtime=expected_mtime,
        expected_ino=expected_ino,
    )
    size_bytes = 0
    mtime = 0.0
    ino = expected_ino
    try:
        st = os.lstat(path)
        size_bytes = st.st_size
        mtime = st.st_mtime
        if ino is None:
            ino = st.st_ino
    except OSError:
        pass

    if not allowed:
        write_audit_entry(mode, path, size_bytes, False, reason, redact_path=redact_audit)
        return DeleteResult(path=path, size_bytes=size_bytes, mode=mode, success=False, message=reason)

    if use_shred:
        ok, msg = _shred_fd_and_unlink(path, expected_ino=ino)
        if ok:
            purge_file_thumbnails_on_disk(path, mtime=mtime, size_bytes=size_bytes)
        write_audit_entry(mode, path, size_bytes, ok, msg, redact_path=redact_audit)
        return DeleteResult(path=path, size_bytes=size_bytes, mode=mode, success=ok, message=msg)

    try:
        os.unlink(path)
        purge_file_thumbnails_on_disk(path, mtime=mtime, size_bytes=size_bytes)
        msg = "Arquivo apagado permanentemente."
        write_audit_entry(mode, path, size_bytes, True, msg, redact_path=redact_audit)
        return DeleteResult(path=path, size_bytes=size_bytes, mode=mode, success=True, message=msg)
    except OSError as exc:
        msg = f"Falha ao apagar arquivo: {exc}"
        write_audit_entry(mode, path, size_bytes, False, msg, redact_path=redact_audit)
        return DeleteResult(path=path, size_bytes=size_bytes, mode=mode, success=False, message=msg)
