#!/usr/bin/env python3
"""DiskView — Visualizador de Discos e Armazenamento Linux em estética de terminal."""

from __future__ import annotations

import datetime
import os
import sys
import traceback

# S-05: limita alocação de imagem do Qt contra decompression bombs (256 MB)
os.environ.setdefault("QT_IMAGEIO_MAXALLOC", "256")

from PyQt5.QtGui import QIcon
from PyQt5.QtWidgets import QApplication

from ui.main_window import MainWindow
from ui.theme import build_stylesheet, get_mono_font

ERROR_LOG_MAX_BYTES = 1024 * 1024
ERROR_LOG_BACKUPS = 3


def _rotate_error_log(log_path: str) -> None:
    try:
        if not os.path.isfile(log_path) or os.path.getsize(log_path) < ERROR_LOG_MAX_BYTES:
            return
        for idx in range(ERROR_LOG_BACKUPS, 0, -1):
            src = f"{log_path}.{idx - 1}" if idx > 1 else log_path
            dst = f"{log_path}.{idx}"
            if os.path.isfile(src):
                os.replace(src, dst)
    except OSError:
        pass


def _install_exception_logger() -> None:
    """Registra exceções inesperadas em log local 0600 com rotação (P-02)."""
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    log_path = os.path.join(base, "diskview", "error.log")

    def _hook(exc_type, exc_value, exc_tb) -> None:
        tb_text = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        sys.stderr.write(tb_text)
        try:
            log_dir = os.path.dirname(log_path)
            os.makedirs(log_dir, mode=0o700, exist_ok=True)
            try:
                os.chmod(log_dir, 0o700)
            except OSError:
                pass
            _rotate_error_log(log_path)
            ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            entry = f"\n=== [{ts}] ===\n{tb_text}"
            fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, entry.encode("utf-8", errors="replace"))
            finally:
                os.close(fd)
        except OSError:
            pass

    sys.excepthook = _hook


def _load_app_icon() -> QIcon:
    """Carrega o ícone do projeto ou o recurso da instalação."""
    local_dir = os.path.dirname(os.path.abspath(__file__))
    candidates = (
        os.path.join(local_dir, "icone.png"),
        os.path.join(local_dir, "hd.png"),
        "/usr/share/icons/hicolor/512x512/apps/diskview.png",
        "/usr/share/pixmaps/diskview.png",
    )
    for path in candidates:
        if os.path.isfile(path):
            icon = QIcon(path)
            if not icon.isNull():
                return icon
    return QIcon.fromTheme("diskview")


def main() -> int:
    if os.geteuid() == 0:
        print("Execute o DiskView como usuário comum. As operações de disco solicitam autorização.", file=sys.stderr)
        return 1
    _install_exception_logger()
    app = QApplication(sys.argv)
    app.setApplicationName("DiskView")
    app.setDesktopFileName("diskview")
    icon = _load_app_icon()
    if not icon.isNull():
        app.setWindowIcon(icon)
    app.setFont(get_mono_font(10))
    app.setStyleSheet(build_stylesheet())

    window = MainWindow()
    if not icon.isNull():
        window.setWindowIcon(icon)
    window.show()
    return app.exec_()


if __name__ == "__main__":
    raise SystemExit(main())
