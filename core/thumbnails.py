"""Gera miniaturas em segundo plano e as mantém em um cache limitado em RAM."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import urllib.parse
from collections import OrderedDict, deque
from typing import Deque, Optional, Set, Tuple

from PyQt5.QtCore import QMutex, QMutexLocker, QObject, QSize, Qt, QThread, QWaitCondition, pyqtSignal
from PyQt5.QtGui import QImage, QImageReader, QPixmap

THUMB_W = 200
THUMB_H = 128
MAX_IMAGE_FILE_BYTES = 100 * 1024 * 1024  # 100 MB (proteção S-05)
MAX_IMAGE_PIXELS = 100_000_000            # 100 MP (proteção decompression bomb)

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
        uri = "file://" + urllib.parse.quote_from_bytes(os.fsencode(abs_path), safe="/")
        md5 = hashlib.md5(uri.encode("utf-8")).hexdigest() + ".png"
        base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
        return (
            os.path.join(base, "thumbnails", "large", md5),
            os.path.join(base, "thumbnails", "normal", md5),
        )
    except Exception:
        return ()


def purge_file_thumbnails_on_disk(file_path: str, *, file_stat: os.stat_result) -> None:
    """Limpa entradas persistentes do desktop e de versões anteriores do DiskView."""
    apparent = file_stat.st_size
    allocated = min(apparent, file_stat.st_blocks * 512)
    paths = list(freedesktop_thumb_paths(file_path))
    for size in {apparent, allocated}:
        key = f"{file_stat.st_dev}|{file_stat.st_ino}|{int(file_stat.st_mtime)}|{size}"
        digest = hashlib.sha256(key.encode("ascii")).hexdigest()
        paths.extend(os.path.join(_disk_cache_dir(), digest + ext) for ext in (".jpg", ".fail"))
    for path in paths:
        try:
            os.unlink(path)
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
        self._queue: Deque[Tuple[str, str, int]] = deque()
        self._queued_paths: Set[str] = set()
        self._generation: int = 0
        self._stop: bool = False
        self._current_proc: Optional[subprocess.Popen] = None

    def enqueue(
        self,
        path: str,
        category: str,
        generation: int,
    ) -> None:
        evicted_path: Optional[str] = None
        with QMutexLocker(self._mutex):
            if self._stop or path in self._queued_paths:
                return
            if len(self._queue) >= 120:
                old = self._queue.popleft()
                self._queued_paths.discard(old[0])
                evicted_path = old[0]
            self._queue.append((path, category, generation))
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
                "-max_alloc", str(128 * 1024 * 1024),
                "-filter_threads", "1",
                "-protocol_whitelist", "file,pipe",
                "-threads", "1",
                "-max_pixels", str(MAX_IMAGE_PIXELS),
            ]
            if seek is not None:
                cmd.extend(["-ss", seek])
            cmd.extend([
                "-i", file_path,
                "-frames:v", "1",
                "-vf", f"scale={THUMB_W}:{THUMB_H}:force_original_aspect_ratio=decrease",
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
    ) -> Optional[QImage]:
        if category not in ("images", "videos") or not os.path.isfile(file_path):
            return None

        img: Optional[QImage] = None
        if category == "images":
            _, ext = os.path.splitext(file_path.lower())
            if ext in _qt_supported_exts():
                img = _load_scaled_qimage(file_path)
            if img is None:
                img = self._ffmpeg_extract_image(file_path, is_video=False)
        elif category == "videos":
            img = self._ffmpeg_extract_image(file_path, is_video=True)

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

            path, category, gen = item
            if gen != cur_gen:
                continue

            img = self._generate_one(path, category)
            with QMutexLocker(self._mutex):
                if self._stop or gen != self._generation:
                    continue
            self.imageReady.emit(path, gen, img)


class ThumbnailManager(QObject):
    """Gerencia a fila e o cache de miniaturas em memória."""

    thumbnailReady = pyqtSignal(str)  # path

    def __init__(self, max_ram_items: int = 400, parent: Optional[QObject] = None) -> None:
        super().__init__(parent)
        self._max_ram_items = max_ram_items
        self._cache: OrderedDict[str, Optional[QPixmap]] = OrderedDict()
        self._pending: Set[str] = set()
        self._generation: int = 0

        self._worker = _ThumbnailWorkerThread(self)
        self._worker.imageReady.connect(self._on_image_ready)
        self._worker.dropped.connect(self._on_dropped)
        self._worker.start()

    def reset_queue(self) -> None:
        self._generation += 1
        self._pending.clear()
        self._worker.clear_for_new_generation(self._generation)

    def clear(self) -> None:
        self.reset_queue()
        self._cache.clear()

    def get_pixmap(self, path: str, category: str) -> Tuple[Optional[QPixmap], bool]:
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
                self._generation,
            )
        return None, True

    def invalidate_path(self, path: str) -> None:
        self._cache.pop(path, None)
        self._pending.discard(path)

    def _on_dropped(self, path: str) -> None:
        self._pending.discard(path)

    def _on_image_ready(self, path: str, gen: int, img: Optional[QImage]) -> None:
        if gen != self._generation or path not in self._pending:
            return
        self._pending.discard(path)
        pix = QPixmap.fromImage(img) if (img is not None and not img.isNull()) else None
        self._cache[path] = pix
        self._cache.move_to_end(path)
        while len(self._cache) > self._max_ram_items:
            self._cache.popitem(last=False)
        self.thumbnailReady.emit(path)

    def shutdown(self) -> None:
        self._worker.shutdown()
