"""Modelos virtualizados (QAbstractTableModel) para tabelas instantâneas mesmo com 100k+ arquivos."""

from __future__ import annotations

import datetime
from typing import Any, List, Optional, Set

from PyQt5.QtCore import QAbstractTableModel, QModelIndex, Qt, pyqtSignal
from PyQt5.QtGui import QColor

from core.models import CATEGORY_META, FileEntry, FolderStats, ascii_bar, format_bytes
from ui.theme import ACCENT_BLUE, TEXT_PRIMARY, TEXT_SECONDARY


def safe_format_mtime(ts: float) -> str:
    """Formata timestamp com segurança (evita crash em datas inválidas de arquivos NTFS/Wine)."""
    try:
        return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, ValueError):
        return "—"


class FileTableModel(QAbstractTableModel):
    """Modelo virtualizado para listagem de arquivos com checkboxes O(1) e ordenação em Python."""

    checkedChanged = pyqtSignal()

    HEADERS = ("✓", "Tamanho", "Nome", "Modificado", "Caminho")

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._all_files: List[FileEntry] = []
        self._visible_files: List[FileEntry] = []
        self._path_to_row: dict[str, int] = {}
        self._checked_paths: Set[str] = set()
        self._filter_text: str = ""
        self._sort_col: int = 1
        self._sort_order: Qt.SortOrder = Qt.DescendingOrder

        # Cache de cores por categoria (evita recriar QColor em cada célula pintada)
        self._cat_colors = {
            k: QColor(meta["color"]) for k, meta in CATEGORY_META.items()
        }
        self._color_primary = QColor(TEXT_PRIMARY)
        self._color_secondary = QColor(TEXT_SECONDARY)

    def set_files(self, files: List[FileEntry], *, reset_checks: bool = True) -> None:
        self._all_files = list(files)
        if reset_checks:
            self._checked_paths.clear()
        else:
            valid = {f.path for f in self._all_files}
            self._checked_paths.intersection_update(valid)
        self._rebuild_visible()

    def set_filter(self, text: str) -> None:
        cleaned = text.strip().lower()
        if cleaned == self._filter_text:
            return
        self._filter_text = cleaned
        self._rebuild_visible()

    def _rebuild_visible(self) -> None:
        self.beginResetModel()
        if self._filter_text:
            needle = self._filter_text
            self._visible_files = [
                f for f in self._all_files
                if needle in f.name.lower() or needle in f.directory.lower()
            ]
        else:
            self._visible_files = list(self._all_files)
        self._apply_sort_inplace()
        self._rebuild_index_map()
        self.endResetModel()
        self.checkedChanged.emit()

    def _rebuild_index_map(self) -> None:
        self._path_to_row = {fe.path: idx for idx, fe in enumerate(self._visible_files)}

    def _apply_sort_inplace(self) -> None:
        reverse = self._sort_order == Qt.DescendingOrder
        col = self._sort_col
        if col == 0:
            self._visible_files.sort(
                key=lambda f: (1 if f.path in self._checked_paths else 0, f.size_bytes),
                reverse=reverse,
            )
        elif col == 1:
            self._visible_files.sort(key=lambda f: f.size_bytes, reverse=reverse)
        elif col == 2:
            self._visible_files.sort(key=lambda f: f.name.lower(), reverse=reverse)
        elif col == 3:
            self._visible_files.sort(key=lambda f: f.mtime, reverse=reverse)
        elif col == 4:
            self._visible_files.sort(key=lambda f: f.directory.lower(), reverse=reverse)

    def sort(self, column: int, order: Qt.SortOrder = Qt.AscendingOrder) -> None:  # noqa: N802
        self._sort_col = column
        self._sort_order = order
        self.layoutAboutToBeChanged.emit()
        self._apply_sort_inplace()
        self._rebuild_index_map()
        self.layoutChanged.emit()

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        if parent.isValid():
            return 0
        return len(self._visible_files)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        if parent.isValid():
            return 0
        return 5

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.DisplayRole) -> Any:  # noqa: N802
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            if 0 <= section < len(self.HEADERS):
                return self.HEADERS[section]
        return None

    def flags(self, index: QModelIndex) -> Qt.ItemFlags:
        if not index.isValid():
            return Qt.NoItemFlags
        base = Qt.ItemIsEnabled | Qt.ItemIsSelectable
        if index.column() == 0:
            return base | Qt.ItemIsUserCheckable
        return base

    def data(self, index: QModelIndex, role: int = Qt.DisplayRole) -> Any:
        if not index.isValid():
            return None
        row = index.row()
        if row < 0 or row >= len(self._visible_files):
            return None

        fe = self._visible_files[row]
        col = index.column()

        if role == Qt.CheckStateRole and col == 0:
            return Qt.Checked if fe.path in self._checked_paths else Qt.Unchecked

        if role == Qt.DisplayRole:
            if col == 0:
                return ""
            if col == 1:
                return format_bytes(fe.size_bytes)
            if col == 2:
                return fe.name
            if col == 3:
                return safe_format_mtime(fe.mtime)
            if col == 4:
                return fe.directory

        if role == Qt.TextAlignmentRole:
            if col == 1:
                return int(Qt.AlignRight | Qt.AlignVCenter)
            if col == 0:
                return int(Qt.AlignCenter)

        if role == Qt.ForegroundRole:
            if col == 1:
                return self._cat_colors.get(fe.category, self._color_primary)
            if col in (3, 4):
                return self._color_secondary
            return self._color_primary

        if role == Qt.ToolTipRole and col in (2, 4):
            return fe.path

        if role == Qt.UserRole:
            return fe

        return None

    def setData(self, index: QModelIndex, value: Any, role: int = Qt.EditRole) -> bool:  # noqa: N802
        if not index.isValid() or index.column() != 0 or role != Qt.CheckStateRole:
            return False
        row = index.row()
        if row < 0 or row >= len(self._visible_files):
            return False

        path = self._visible_files[row].path
        if value == Qt.Checked:
            self._checked_paths.add(path)
        else:
            self._checked_paths.discard(path)

        self.dataChanged.emit(index, index, [Qt.CheckStateRole])
        self.checkedChanged.emit()
        return True

    def entry_at(self, row: int) -> Optional[FileEntry]:
        if 0 <= row < len(self._visible_files):
            return self._visible_files[row]
        return None

    def is_checked(self, path: str) -> bool:
        return path in self._checked_paths

    def toggle_checked(self, row: int) -> None:
        if 0 <= row < len(self._visible_files):
            path = self._visible_files[row].path
            if path in self._checked_paths:
                self._checked_paths.discard(path)
            else:
                self._checked_paths.add(path)
            idx = self.index(row, 0)
            self.dataChanged.emit(idx, idx, [Qt.CheckStateRole])
            self.checkedChanged.emit()

    def notify_path_updated(self, path: str) -> None:
        row = self._path_to_row.get(path)
        if row is not None and 0 <= row < len(self._visible_files):
            idx = self.index(row, 0)
            self.dataChanged.emit(idx, idx, [Qt.DecorationRole])

    def set_all_visible_checked(self, checked: bool) -> None:
        if not self._visible_files:
            return
        if checked:
            for fe in self._visible_files:
                self._checked_paths.add(fe.path)
        else:
            self._checked_paths.clear()
        top_left = self.index(0, 0)
        bottom_right = self.index(len(self._visible_files) - 1, 0)
        self.dataChanged.emit(top_left, bottom_right, [Qt.CheckStateRole])
        self.checkedChanged.emit()

    def checked_entries(self) -> List[FileEntry]:
        if not self._checked_paths:
            return []
        return [f for f in self._visible_files if f.path in self._checked_paths]

    def total_count(self) -> int:
        return len(self._all_files)

    def visible_count(self) -> int:
        return len(self._visible_files)


class FolderTableModel(QAbstractTableModel):
    """Modelo virtualizado para a aba de Pastas por tamanho."""

    HEADERS = ("Uso", "Tamanho", "%", "Arquivos", "Caminho da Pasta")

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._all_folders: List[FolderStats] = []
        self._visible_folders: List[FolderStats] = []
        self._total_ref_bytes: int = 1
        self._filter_text: str = ""
        self._sort_col: int = 1
        self._sort_order: Qt.SortOrder = Qt.DescendingOrder

        self._color_blue = QColor(ACCENT_BLUE)
        self._color_primary = QColor(TEXT_PRIMARY)
        self._color_secondary = QColor(TEXT_SECONDARY)

    def set_folders(self, folders: List[FolderStats], total_ref_bytes: int) -> None:
        self._all_folders = list(folders)
        self._total_ref_bytes = max(1, total_ref_bytes)
        self._rebuild_visible()

    def set_filter(self, text: str) -> None:
        cleaned = text.strip().lower()
        if cleaned == self._filter_text:
            return
        self._filter_text = cleaned
        self._rebuild_visible()

    def _rebuild_visible(self) -> None:
        self.beginResetModel()
        if self._filter_text:
            needle = self._filter_text
            self._visible_folders = [f for f in self._all_folders if needle in f.path.lower()]
        else:
            self._visible_folders = list(self._all_folders)
        self._apply_sort_inplace()
        self.endResetModel()

    def _apply_sort_inplace(self) -> None:
        reverse = self._sort_order == Qt.DescendingOrder
        col = self._sort_col
        if col in (0, 1, 2):
            self._visible_folders.sort(key=lambda f: f.total_bytes, reverse=reverse)
        elif col == 3:
            self._visible_folders.sort(key=lambda f: f.file_count, reverse=reverse)
        elif col == 4:
            self._visible_folders.sort(key=lambda f: f.path.lower(), reverse=reverse)

    def sort(self, column: int, order: Qt.SortOrder = Qt.AscendingOrder) -> None:  # noqa: N802
        self._sort_col = column
        self._sort_order = order
        self.layoutAboutToBeChanged.emit()
        self._apply_sort_inplace()
        self.layoutChanged.emit()

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        if parent.isValid():
            return 0
        return len(self._visible_folders)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: N802
        if parent.isValid():
            return 0
        return 5

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.DisplayRole) -> Any:  # noqa: N802
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            if 0 <= section < len(self.HEADERS):
                return self.HEADERS[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.DisplayRole) -> Any:
        if not index.isValid():
            return None
        row = index.row()
        if row < 0 or row >= len(self._visible_folders):
            return None

        fld = self._visible_folders[row]
        col = index.column()
        pct = (fld.total_bytes / self._total_ref_bytes) * 100.0

        if role == Qt.DisplayRole:
            if col == 0:
                return f"[{ascii_bar(pct, 10)}]"
            if col == 1:
                return format_bytes(fld.total_bytes)
            if col == 2:
                return f"{pct:.1f}%"
            if col == 3:
                return f"{fld.file_count:,}".replace(",", ".")
            if col == 4:
                return fld.path

        if role == Qt.TextAlignmentRole and col in (1, 2, 3):
            return int(Qt.AlignRight | Qt.AlignVCenter)

        if role == Qt.ForegroundRole:
            if col == 0:
                return self._color_blue
            if col in (2, 3):
                return self._color_secondary
            return self._color_primary

        if role == Qt.ToolTipRole and col == 4:
            return fld.path

        if role == Qt.UserRole:
            return fld

        return None

    def folder_at(self, row: int) -> Optional[FolderStats]:
        if 0 <= row < len(self._visible_folders):
            return self._visible_folders[row]
        return None
