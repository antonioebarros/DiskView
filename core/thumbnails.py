"""Motor assíncrono e privado de miniaturas para imagens e vídeos.

Garantias de privacidade, segurança e desempenho:
- P-01: Volumes criptografados (LUKS) ou removíveis usam cache SOMENTE EM RAM (nunca gravam em ~/.cache).
- P-01: Limpeza imediata de miniaturas da RAM ao desmontar LUKS e do disco ao excluir arquivos.
- S-05: ffmpeg restrito a `-protocol_whitelist file,pipe -threads 1 -nostdin`; limite contra decompression bombs.
- B-03: Itens descartados da fila em rolagem rápida são removidos de `_pending` (zero spinner eterno).
- B-04: Cache negativo para arquivos corrompidos (evita reprocessar ffmpeg repetidamente).
- B-05: Referência ao Popen ativo do ffmpeg permite encerramento instantâneo no `shutdown()`.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
import urllib.parse
from collections import OrderedDict, deque
from typing import Deque, Optional, Set, Tuple

from PyQt5.QtCore import QMutex, QMutexLocker, QObject, QSize, Qt, QThread, QWaitCondition, pyqtSignal
from PyQt5.QtGui import QImage, QImageReader, QPixmap

THUMB_W = 200
THUMB_H = 128
MAX_IMAGE_FILE_BYTES = 100 * 1024 * 1024  # 100 MB (proteção S-05)
MAX_IMAGE_PIXELS = 100_000_000            # 100 MP (proteção decompression bomb)
MAX_DISK_CACHE_BYTES = 150 * 1024 * 1024  # 150 MB

_QT_SUPPORTED_EXTS: Optional[Set[str]] = None


def _qt_supported_exts() -> Set[str]:
    global _QT_SUPPORTED_EXTS
    if _QT_SUPPORTED_EXTS is None:
        _QT_SUPPORTED_EXTS = {
            "." + bytes(fmt).decode("ascii", errors="ignore").lower()
            for fmt in QImageReader.supportedImageFormats()
        }
    return _QT_SUPPORTED_EXTS


def _disk_cache_dir() -> str:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "diskview", "thumbs")


def freedesktop_thumb_paths(file_path: str) -> Tuple[str, ...]:
    """Retorna os caminhos possíveis no cache FreeDesktop (~/.cache/thumbnails) para um arquivo."""
    try:
        abs_path = os.path.abspath(file_path)
        uri = "file://" + urllib.parse.quote(abs_path, safe="/")
        md5 = hashlib.md5(uri.encode("utf-8")).hexdigest() + ".png"
        base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
        return (
            os.path.join(base, "thumbnails", "large", md5),
            os.path.join(base, "thumbnails", "normal", md5),
        )
    except Exception:
        return ()


def _app_cache_key_hash(file_path: str, mtime: float, size_bytes: int) -> str:
    try:
        st = os.stat(file_path)
        raw = f"{st.st_dev}|{st.st_ino}|{int(mtime)}|{size_bytes}".encode("utf-8", errors="replace")
    except OSError:
        raw = f"{file_path}|{int(mtime)}|{size_bytes}".encode("utf-8", errors="replace")
    return hashlib.sha256(raw).hexdigest()


def _app_cache_paths(file_path: str, mtime: float, size_bytes: int) -> Tuple[str, str]:
    digest = _app_cache_key_hash(file_path, mtime, size_bytes)
    d = _disk_cache_dir()
    return os.path.join(d, f"{digest}.jpg"), os.path.join(d, f"{digest}.fail")


def purge_file_thumbnails_on_disk(file_path: str, mtime: float = 0.0, size_bytes: int = 0) -> None:
    """Remove miniaturas em disco (DiskView e FreeDesktop) após exclusão de arquivo (P-01)."""
    if mtime or size_bytes:
        jpg_p, fail_p = _app_cache_paths(file_path, mtime, size_bytes)
        for p in (jpg_p, fail_p):
            try:
                if os.path.isfile(p):
                    os.unlink(p)
            except OSError:
                pass

    for fd_p in freedesktop_thumb_paths(file_path):
        try:
            if os.path.isfile(fd_p):
                os.unlink(fd_p)
        except OSError:
            pass


def _save_cache_atomic_0600(img: QImage, dest_path: str) -> None:
    cache_dir = os.path.dirname(dest_path)
    os.makedirs(cache_dir, mode=0o700, exist_ok=True)
    try:
        os.chmod(cache_dir, 0o700)
    except OSError:
        pass

    fd, tmp_path = tempfile.mkstemp(prefix=".thumb_", suffix=".jpg", dir=cache_dir)
    os.close(fd)
    try:
        os.chmod(tmp_path, 0o600)
        if img.save(tmp_path, "JPEG", 82):
            os.replace(tmp_path, dest_path)
        else:
            os.unlink(tmp_path)
    except OSError:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass


def _write_negative_marker_0600(fail_path: str) -> None:
    cache_dir = os.path.dirname(fail_path)
    try:
        os.makedirs(cache_dir, mode=0o700, exist_ok=True)
        fd = os.open(fail_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        os.close(fd)
    except OSError:
        pass


def _prune_disk_cache_if_needed() -> None:
    """Mantém o cache em disco dentro de MAX_DISK_CACHE_BYTES (LRU simples)."""
    cache_dir = _disk_cache_dir()
    if not os.path.isdir(cache_dir):
        return
    try:
        entries = []
        total = 0
        with os.scandir(cache_dir) as it:
            for e in it:
                if not e.is_file(follow_symlinks=False):
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                total += st.st_size
                entries.append((st.st_mtime, st.st_size, e.path))
        if total <= MAX_DISK_CACHE_BYTES:
            return
        entries.sort(key=lambda x: x[0])  # mais antigos primeiro
        target = int(MAX_DISK_CACHE_BYTES * 0.8)
        for _mt, sz, p in entries:
            if total <= target:
                break
            try:
                os.unlink(p)
                total -= sz
            except OSError:
                pass
    except OSError:
        pass


def _load_scaled_qimage(img_path: str, target_w: int = THUMB_W, target_h: int = THUMB_H) -> Optional[QImage]:
    try:
        if os.path.getsize(img_path) > MAX_IMAGE_FILE_BYTES:
            return None
    except OSError:
        return None

    reader = QImageReader(img_path)
    reader.setAutoTransform(True)
    orig_size = reader.size()
    if orig_size.isValid() and orig_size.width() > 0 and orig_size.height() > 0:
        if orig_size.width() * orig_size.height() > MAX_IMAGE_PIXELS:
            return None
        scaled = orig_size.scaled(QSize(target_w, target_h), Qt.KeepAspectRatio)
        reader.setScaledSize(scaled)
    img = reader.read()
    if img.isNull():
        return None
    if img.width() > target_w or img.height() > target_h:
        img = img.scaled(target_w, target_h, Qt.KeepAspectRatio, Qt.SmoothTransformation)
    return img


class _ThumbnailWorkerThread(QThread):
    """Thread dedicada LIFO com cancelamento imediato de ffmpeg e sinal `dropped` (B-03/B-05)."""

    imageReady = pyqtSignal(str, int, object)  # path, generation, QImage | None
    dropped = pyqtSignal(str)                  # path descartado por limite da fila

    def __init__(self, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self._mutex = QMutex()
        self._cond = QWaitCondition()
        self._queue: Deque[Tuple[str, str, float, int, int, bool]] = deque()
        self._queued_paths: Set[str] = set()
        self._generation: int = 0
        self._stop: bool = False
        self._current_proc: Optional[subprocess.Popen] = None
        self._writes_since_prune: int = 0

    def enqueue(
        self,
        path: str,
        category: str,
        mtime: float,
        size_bytes: int,
        generation: int,
        allow_disk_cache: bool,
    ) -> None:
        evicted_path: Optional[str] = None
        with QMutexLocker(self._mutex):
            if self._stop or path in self._queued_paths:
                return
            if len(self._queue) >= 120:
                old = self._queue.popleft()
                self._queued_paths.discard(old[0])
                evicted_path = old[0]
            self._queue.append((path, category, mtime, size_bytes, generation, allow_disk_cache))
            self._queued_paths.add(path)
            self._cond.wakeOne()

        if evicted_path is not None:
            self.dropped.emit(evicted_path)

    def clear_for_new_generation(self, generation: int) -> None:
        with QMutexLocker(self._mutex):
            self._generation = generation
            self._queue.clear()
            self._queued_paths.clear()
            if self._current_proc is not None:
                try:
                    self._current_proc.kill()
                except OSError:
                    pass

    def shutdown(self) -> None:
        with QMutexLocker(self._mutex):
            self._stop = True
            self._queue.clear()
            self._queued_paths.clear()
            if self._current_proc is not None:
                try:
                    self._current_proc.kill()
                except OSError:
                    pass
            self._cond.wakeAll()
        self.wait(3000)

    def _ffmpeg_extract_image(self, file_path: str, is_video: bool) -> Optional[QImage]:
        ffmpeg_bin = shutil.which("ffmpeg")
        if not ffmpeg_bin:
            return None

        seek_attempts = ("3", "0") if is_video else (None,)
        for seek in seek_attempts:
            with QMutexLocker(self._mutex):
                if self._stop:
                    return None

            cmd = [
                ffmpeg_bin,
                "-nostdin",
                "-hide_banner",
                "-loglevel", "error",
                "-protocol_whitelist", "file,pipe",
                "-threads", "1",
            ]
            if seek is not None:
                cmd.extend(["-ss", seek])
            cmd.extend([
                "-i", file_path,
                "-frames:v", "1",
                "-vf", f"scale={THUMB_W}:-2:force_original_aspect_ratio=decrease",
                "-q:v", "5",
                "-f", "image2pipe",
                "-vcodec", "mjpeg",
                "pipe:1",
            ])
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                )
            except OSError:
                return None

            with QMutexLocker(self._mutex):
                self._current_proc = proc

            try:
                stdout_data, _ = proc.communicate(timeout=4)
                rc = proc.returncode
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.communicate(timeout=1)
                except Exception:
                    pass
                stdout_data = b""
                rc = -1
            finally:
                with QMutexLocker(self._mutex):
                    if self._current_proc is proc:
                        self._current_proc = None

            if rc == 0 and stdout_data:
                img = QImage()
                if img.loadFromData(stdout_data, "JPEG") and not img.isNull():
                    if img.width() > THUMB_W or img.height() > THUMB_H:
                        img = img.scaled(THUMB_W, THUMB_H, Qt.KeepAspectRatio, Qt.SmoothTransformation)
                    return img
        return None

    def _generate_one(
        self,
        file_path: str,
        category: str,
        mtime: float,
        size_bytes: int,
        allow_disk_cache: bool,
    ) -> Optional[QImage]:
        if category not in ("images", "videos") or not os.path.isfile(file_path):
            return None

        jpg_cache = fail_cache = ""
        if allow_disk_cache:
            jpg_cache, fail_cache = _app_cache_paths(file_path, mtime, size_bytes)
            if os.path.isfile(fail_cache):
                return None
            if os.path.isfile(jpg_cache):
                cached = _load_scaled_qimage(jpg_cache)
                if cached is not None:
                    return cached

            # Reaproveita cache FreeDesktop somente em volumes NÃO criptografados
            for fd_p in freedesktop_thumb_paths(file_path):
                if os.path.isfile(fd_p):
                    try:
                        if os.path.getmtime(fd_p) >= mtime:
                            fd_img = _load_scaled_qimage(fd_p)
                            if fd_img is not None:
                                return fd_img
                    except OSError:
                        pass

        img: Optional[QImage] = None
        if category == "images":
            _, ext = os.path.splitext(file_path.lower())
            if ext in _qt_supported_exts():
                img = _load_scaled_qimage(file_path)
            if img is None:
                img = self._ffmpeg_extract_image(file_path, is_video=False)
        elif category == "videos":
            img = self._ffmpeg_extract_image(file_path, is_video=True)

        if allow_disk_cache:
            if img is not None:
                _save_cache_atomic_0600(img, jpg_cache)
                self._writes_since_prune += 1
                if self._writes_since_prune >= 50:
                    self._writes_since_prune = 0
                    _prune_disk_cache_if_needed()
            else:
                _write_negative_marker_0600(fail_cache)

        return img

    def run(self) -> None:
        # Reduz prioridade de CPU da thread de miniaturas (D-05)
        try:
            os.nice(10)
        except OSError:
            pass

        while True:
            with QMutexLocker(self._mutex):
                while not self._stop and not self._queue:
                    self._cond.wait(self._mutex)
                if self._stop:
                    return
                item = self._queue.pop()
                self._queued_paths.discard(item[0])
                cur_gen = self._generation

            path, category, mtime, size_bytes, gen, allow_disk_cache = item
            if gen != cur_gen:
                continue

            img = self._generate_one(path, category, mtime, size_bytes, allow_disk_cache)
            with QMutexLocker(self._mutex):
                if self._stop or gen != self._generation:
                    continue
            self.imageReady.emit(path, gen, img)


class ThumbnailManager(QObject):
    """Gerencia cache LRU em RAM + geração assíncrona com modo privado para volumes LUKS."""

    thumbnailReady = pyqtSignal(str)  # path

    def __init__(self, max_ram_items: int = 400, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self._max_ram_items = max_ram_items
        self._cache: OrderedDict[str, Optional[QPixmap]] = OrderedDict()
        self._pending: Set[str] = set()
        self._generation: int = 0
        self._disk_cache_enabled: bool = False  # Conservador por padrão até confirmar volume não criptografado

        self._worker = _ThumbnailWorkerThread(self)
        self._worker.imageReady.connect(self._on_image_ready)
        self._worker.dropped.connect(self._on_dropped)
        self._worker.start()

    @property
    def disk_cache_enabled(self) -> bool:
        return self._disk_cache_enabled

    def set_disk_cache_enabled(self, enabled: bool) -> None:
        """Desativa cache em disco para volumes criptografados (LUKS) ou removíveis (P-01)."""
        self._disk_cache_enabled = bool(enabled)

    def reset_queue(self) -> None:
        self._generation += 1
        self._pending.clear()
        self._worker.clear_for_new_generation(self._generation)

    def purge_prefix(self, mount_prefix: str) -> None:
        """Remove imediatamente da RAM todas as miniaturas sob um ponto de montagem (ao desmontar LUKS)."""
        if not mount_prefix:
            return
        norm = os.path.normpath(mount_prefix)
        pref = norm if norm.endswith("/") else norm + "/"
        for key in list(self._cache.keys()):
            if key == norm or key.startswith(pref):
                self._cache.pop(key, None)
        for key in list(self._pending):
            if key == norm or key.startswith(pref):
                self._pending.discard(key)

    def get_pixmap(self, path: str, category: str, mtime: float, size_bytes: int) -> Tuple[Optional[QPixmap], bool]:
        if path in self._cache:
            pix = self._cache[path]
            self._cache.move_to_end(path)
            return pix, False

        if category not in ("images", "videos"):
            return None, False

        if path not in self._pending:
            self._pending.add(path)
            self._worker.enqueue(
                path,
                category,
                mtime,
                size_bytes,
                self._generation,
                self._disk_cache_enabled,
            )
        return None, True

    def invalidate_path(self, path: str, mtime: float = 0.0, size_bytes: int = 0) -> None:
        self._cache.pop(path, None)
        self._pending.discard(path)
        purge_file_thumbnails_on_disk(path, mtime=mtime, size_bytes=size_bytes)

    def _on_dropped(self, path: str) -> None:
        self._pending.discard(path)

    def _on_image_ready(self, path: str, gen: int, img: Optional[QImage]) -> None:
        self._pending.discard(path)
        if gen != self._generation:
            return
        pix = QPixmap.fromImage(img) if (img is not None and not img.isNull()) else None
        self._cache[path] = pix
        self._cache.move_to_end(path)
        while len(self._cache) > self._max_ram_items:
            self._cache.popitem(last=False)
        self.thumbnailReady.emit(path)

    def shutdown(self) -> None:
        self._worker.shutdown()
