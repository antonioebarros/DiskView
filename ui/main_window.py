"""Janela principal do DiskView — estética de terminal, virtualizada e sem travamentos."""

from __future__ import annotations

import datetime
import getpass
import os
import shutil
import socket
import subprocess
from typing import Dict, List, Optional, Set

from PyQt5.QtCore import QItemSelectionModel, QModelIndex, Qt, QThread, QTimer, pyqtSignal
from PyQt5.QtGui import QColor, QKeySequence
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QShortcut,
    QSplitter,
    QStackedWidget,
    QTabWidget,
    QTableView,
    QTableWidget,
    QTableWidgetItem,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.disks import discover_disks, list_active_mountpoints
from core.health import get_full_smart_health, get_quick_health
from core.luks import (
    LuksOperationResult,
    describe_mount_preview,
    mount_open_luks,
    open_and_mount_luks,
    suggest_luks_target,
    unmount_and_close_luks,
)
from core.models import (
    CATEGORY_META,
    CATEGORY_ORDER,
    DeleteResult,
    DiskInfo,
    FileEntry,
    FolderStats,
    HealthReport,
    ScanResult,
    VolumeInfo,
    ascii_bar,
    format_bytes,
)
from core.safety import delete_permanently, delete_to_trash
from core.scanner import scan_directory
from core.thumbnails import ThumbnailManager
from ui.table_models import FileTableModel, FolderTableModel
from ui.thumbnails_ui import ThumbnailListView
from ui.theme import (
    ACCENT_AMBER,
    ACCENT_BLUE,
    ACCENT_CYAN,
    ACCENT_GREEN,
    ACCENT_RED,
    BORDER_SUBTLE,
    TEXT_DIM,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    get_mono_font,
)
from ui.widgets import (
    CategoryCard,
    ConfirmPermanentDeleteDialog,
    ConfirmTrashDialog,
    ConfirmUnmountLuksDialog,
    HelpDialog,
    StorageBarWidget,
    UnlockLuksDialog,
)

EXECUTABLE_EXTENSIONS = {
    ".exe", ".msi", ".bat", ".cmd", ".com", ".scr", ".ps1", ".vbs", ".js",
    ".sh", ".bash", ".zsh", ".bin", ".run", ".command", ".desktop",
    ".appimage", ".deb", ".rpm", ".flatpak", ".snap", ".so", ".dll",
    ".jar", ".py", ".pyw", ".pl", ".rb", ".php",
}


class DiskDiscoveryWorker(QThread):
    finished_disks = pyqtSignal(int, object, str)

    def __init__(self, seq: int) -> None:
        super().__init__()
        self.seq = seq

    def run(self) -> None:
        disks, log_msg = discover_disks()
        self.finished_disks.emit(self.seq, disks, log_msg)


class ScanWorker(QThread):
    progress = pyqtSignal(int, int, int, str)
    finished_scan = pyqtSignal(int, object)

    def __init__(self, seq: int, root_path: str) -> None:
        super().__init__()
        self.seq = seq
        self.root_path = root_path
        self._cancel = False

    def cancel(self) -> None:
        self._cancel = True

    def run(self) -> None:
        res = scan_directory(
            self.root_path,
            is_cancelled=lambda: self._cancel,
            on_progress=lambda files, total_b, cur: self.progress.emit(self.seq, files, total_b, cur),
        )
        self.finished_scan.emit(self.seq, res)


class QuickHealthWorker(QThread):
    finished_health = pyqtSignal(str, object)

    def __init__(self, disk: DiskInfo) -> None:
        super().__init__()
        self.disk = disk

    def run(self) -> None:
        report = get_quick_health(self.disk)
        self.finished_health.emit(self.disk.dev_path, report)


class FullSmartWorker(QThread):
    finished_smart = pyqtSignal(str, object, str)

    def __init__(self, disk: DiskInfo) -> None:
        super().__init__()
        self.disk = disk

    def run(self) -> None:
        report, log_msg = get_full_smart_health(self.disk)
        self.finished_smart.emit(self.disk.dev_path, report, log_msg)


class DeleteWorker(QThread):
    progress = pyqtSignal(int, int, str)
    finished_delete = pyqtSignal(str, object)

    def __init__(
        self,
        entries: List[FileEntry],
        mode: str,
        use_shred: bool = False,
        redact_audit: bool = False,
    ) -> None:
        super().__init__()
        self.entries = list(entries)
        self.mode = mode  # "trash" ou "permanent"
        self.use_shred = use_shred
        self.redact_audit = redact_audit

    def run(self) -> None:
        mounts = list_active_mountpoints()
        results: List[DeleteResult] = []
        total = len(self.entries)
        for idx, fe in enumerate(self.entries, start=1):
            self.progress.emit(idx, total, fe.name)
            exp_size = fe.apparent_bytes if fe.apparent_bytes > 0 else fe.size_bytes
            if self.mode == "trash":
                res = delete_to_trash(
                    fe.path,
                    active_mounts=mounts,
                    expected_size=exp_size,
                    expected_mtime=fe.mtime,
                    expected_ino=fe.ino if fe.ino > 0 else None,
                    redact_audit=self.redact_audit,
                )
            else:
                res = delete_permanently(
                    fe.path,
                    use_shred=self.use_shred,
                    active_mounts=mounts,
                    expected_size=exp_size,
                    expected_mtime=fe.mtime,
                    expected_ino=fe.ino if fe.ino > 0 else None,
                    redact_audit=self.redact_audit,
                )
            results.append(res)
        self.finished_delete.emit(self.mode, results)


class LuksWorker(QThread):
    finished_luks = pyqtSignal(object)

    def __init__(self, action: str, vol: VolumeInfo, passphrase: str = "") -> None:
        super().__init__()
        self.action = action  # open_mount, mount_only, unmount_close
        self.vol = vol
        self.passphrase = passphrase

    def run(self) -> None:
        if self.action == "open_mount":
            res = open_and_mount_luks(self.vol, self.passphrase)
            self.passphrase = ""
        elif self.action == "mount_only":
            res = mount_open_luks(self.vol)
        else:
            res = unmount_and_close_luks(self.vol)
        self.finished_luks.emit(res)


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("DiskView — Terminal de Discos & Armazenamento")
        self.resize(1320, 820)
        self.setMinimumSize(980, 640)

        self.disks: List[DiskInfo] = []
        self.selected_disk: Optional[DiskInfo] = None
        self.selected_volume: Optional[VolumeInfo] = None
        self.current_scan: Optional[ScanResult] = None
        self.active_category: str = "images"
        self.media_view_mode: str = "list"  # "list" ou "thumbs" (lembrado para Imagens e Vídeos)
        self.health_cache: Dict[str, HealthReport] = {}
        self.thumb_manager = ThumbnailManager(parent=self)

        # Controle não bloqueante de threads em segundo plano
        self._active_workers: Set[QThread] = set()
        self._scan_worker: Optional[ScanWorker] = None
        self._delete_worker: Optional[DeleteWorker] = None
        self._luks_worker: Optional[LuksWorker] = None
        self._full_smart_running: bool = False
        self._disk_seq: int = 0
        self._scan_seq: int = 0
        self._auto_scan_after_discovery: bool = True
        self._custom_scope_path: Optional[str] = None

        self._build_ui()
        self._setup_debounce_timers()
        self._setup_shortcuts()
        self.refresh_disks(auto_scan=True)

    # ------------------------------------------------------------------
    # Gerenciamento seguro de QThreads (nunca chama .wait() na GUI!)
    # ------------------------------------------------------------------
    def _track_worker(self, worker: QThread) -> None:
        self._active_workers.add(worker)
        worker.finished.connect(lambda w=worker: self._release_worker(w))

    def _release_worker(self, worker: QThread) -> None:
        self._active_workers.discard(worker)
        if self._scan_worker is worker:
            self._scan_worker = None
        if self._delete_worker is worker:
            self._delete_worker = None
        if self._luks_worker is worker:
            self._luks_worker = None
        worker.deleteLater()

    @staticmethod
    def _worker_running(worker: Optional[QThread]) -> bool:
        if worker is None:
            return False
        try:
            return worker.isRunning()
        except RuntimeError:
            return False

    # ------------------------------------------------------------------
    # Construção da Interface
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        root_layout.addWidget(self._build_prompt_bar())

        splitter = QSplitter(Qt.Horizontal)
        splitter.setHandleWidth(2)
        splitter.addWidget(self._build_left_sidebar())
        splitter.addWidget(self._build_right_workspace())
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([310, 1010])
        root_layout.addWidget(splitter, 1)

        root_layout.addWidget(self._build_log_panel())

    def _make_hairline(self) -> QFrame:
        line = QFrame()
        line.setObjectName("Hairline")
        line.setFrameShape(QFrame.NoFrame)
        line.setFixedHeight(1)
        return line

    def _build_prompt_bar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("PromptBar")
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(18, 10, 18, 10)
        layout.setSpacing(12)

        user = getpass.getuser()
        host = socket.gethostname()
        cwd = os.getcwd()
        home = os.path.expanduser("~")
        if cwd.startswith(home):
            cwd = "~" + cwd[len(home):]

        prompt_html = (
            f'<span style="color:{ACCENT_GREEN}; font-weight:bold;">{user}@{host}</span>'
            f'<span style="color:{TEXT_DIM};">:</span>'
            f'<span style="color:{ACCENT_BLUE}; font-weight:bold;">{cwd}</span>'
            f'<span style="color:{TEXT_PRIMARY};">$ diskview</span>'
        )
        self.prompt_label = QLabel(prompt_html)
        self.prompt_label.setFont(get_mono_font(10))
        layout.addWidget(self.prompt_label, 1)

        self.refresh_btn = QPushButton("↻ Atualizar")
        self.refresh_btn.setObjectName("SubtleButton")
        self.refresh_btn.setCursor(Qt.PointingHandCursor)
        self.refresh_btn.clicked.connect(lambda: self.refresh_disks(auto_scan=False))

        self.help_btn = QPushButton("? Ajuda")
        self.help_btn.setCursor(Qt.PointingHandCursor)
        self.help_btn.clicked.connect(self._show_help)

        layout.addWidget(self.refresh_btn)
        layout.addWidget(self.help_btn)
        return bar

    def _build_left_sidebar(self) -> QFrame:
        panel = QFrame()
        panel.setObjectName("SidebarPanel")
        panel.setMinimumWidth(260)
        panel.setMaximumWidth(400)
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(16, 18, 14, 16)
        layout.setSpacing(12)

        hdr = QLabel("DISCOS & VOLUMES")
        hdr.setObjectName("SectionHeader")
        hdr.setFont(get_mono_font(8, bold=True))
        layout.addWidget(hdr)

        self.disk_tree = QTreeWidget()
        self.disk_tree.setHeaderHidden(True)
        self.disk_tree.setIndentation(14)
        self.disk_tree.setFont(get_mono_font(9))
        self.disk_tree.setCursor(Qt.PointingHandCursor)
        self.disk_tree.itemClicked.connect(self._on_disk_tree_clicked)
        self.disk_tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.disk_tree.customContextMenuRequested.connect(self._show_disk_context_menu)
        layout.addWidget(self.disk_tree, 1)

        layout.addWidget(self._make_hairline())

        hw_hdr = QLabel("HARDWARE")
        hw_hdr.setObjectName("SectionHeader")
        hw_hdr.setFont(get_mono_font(8, bold=True))
        layout.addWidget(hw_hdr)

        self.hw_info_label = QLabel("Detectando discos...")
        self.hw_info_label.setFont(get_mono_font(8))
        self.hw_info_label.setStyleSheet(f"color: {TEXT_SECONDARY}; line-height: 1.4;")
        self.hw_info_label.setWordWrap(True)
        self.hw_info_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(self.hw_info_label)

        return panel

    def _build_right_workspace(self) -> QWidget:
        container = QWidget()
        container.setObjectName("RightWorkspace")
        container.setAttribute(Qt.WA_StyledBackground, True)
        outer = QVBoxLayout(container)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        content = QWidget()
        content.setObjectName("WorkspaceContent")
        content.setAttribute(Qt.WA_StyledBackground, True)
        layout = QVBoxLayout(content)
        layout.setContentsMargins(24, 18, 24, 12)
        layout.setSpacing(16)

        layout.addWidget(self._build_disk_header_box())
        layout.addWidget(self._make_hairline())
        layout.addWidget(self._build_categories_box())

        self.tabs = QTabWidget()
        self.tabs.setFont(get_mono_font(9))
        self.tabs.addTab(self._build_category_files_tab(), "Por Categoria")
        self.tabs.addTab(self._build_largest_files_tab(), "Maiores Arquivos")
        self.tabs.addTab(self._build_folders_tab(), "Pastas")
        self.tabs.addTab(self._build_health_tab(), "Saúde / SMART")
        self.tabs.currentChanged.connect(self._on_tab_changed)
        layout.addWidget(self.tabs, 1)

        outer.addWidget(content, 1)
        outer.addWidget(self._build_action_bar())
        return container

    def _build_disk_header_box(self) -> QWidget:
        box = QWidget()
        vbox = QVBoxLayout(box)
        vbox.setContentsMargins(0, 0, 0, 0)
        vbox.setSpacing(12)

        top = QHBoxLayout()
        top.setSpacing(10)

        self.disk_title_label = QLabel("Detectando discos...")
        self.disk_title_label.setFont(get_mono_font(12, bold=True))
        top.addWidget(self.disk_title_label, 1)

        self.luks_primary_btn = QPushButton("Abrir / Montar")
        self.luks_primary_btn.setObjectName("PrimaryButton")
        self.luks_primary_btn.setCursor(Qt.PointingHandCursor)
        self.luks_primary_btn.setVisible(False)
        self.luks_primary_btn.clicked.connect(self._on_luks_primary_clicked)
        top.addWidget(self.luks_primary_btn)

        self.luks_secondary_btn = QPushButton("Fechar LUKS")
        self.luks_secondary_btn.setObjectName("SubtleButton")
        self.luks_secondary_btn.setCursor(Qt.PointingHandCursor)
        self.luks_secondary_btn.setVisible(False)
        self.luks_secondary_btn.clicked.connect(self._on_luks_secondary_clicked)
        top.addWidget(self.luks_secondary_btn)

        self.scope_combo = QComboBox()
        self.scope_combo.setFont(get_mono_font(9))
        self.scope_combo.setMinimumWidth(210)
        self.scope_combo.activated.connect(self._on_scope_changed)
        top.addWidget(self.scope_combo)

        self.scan_btn = QPushButton("⟳ Escanear")
        self.scan_btn.setObjectName("PrimaryButton")
        self.scan_btn.setCursor(Qt.PointingHandCursor)
        self.scan_btn.clicked.connect(self.start_scan)
        top.addWidget(self.scan_btn)

        self.stop_scan_btn = QPushButton("■ Parar")
        self.stop_scan_btn.setObjectName("DangerButton")
        self.stop_scan_btn.setCursor(Qt.PointingHandCursor)
        self.stop_scan_btn.setVisible(False)
        self.stop_scan_btn.clicked.connect(self.stop_scan)
        top.addWidget(self.stop_scan_btn)

        vbox.addLayout(top)

        # Faixa limpa de métricas tipográficas (sem caixas pesadas)
        metrics_row = QHBoxLayout()
        metrics_row.setSpacing(28)

        self.metric_total = self._make_metric_box("TOTAL", "—")
        self.metric_used = self._make_metric_box("EM USO", "—")
        self.metric_free = self._make_metric_box("LIVRE", "—")
        self.metric_health = self._make_metric_box("SAÚDE", "—")
        self.metric_health.setMinimumWidth(190)

        metrics_row.addWidget(self.metric_total)
        metrics_row.addWidget(self.metric_used)
        metrics_row.addWidget(self.metric_free)
        metrics_row.addWidget(self.metric_health)
        metrics_row.addStretch(1)

        self.smart_btn = QPushButton("SMART ↗")
        self.smart_btn.setCursor(Qt.PointingHandCursor)
        self.smart_btn.setToolTip("Abrir aba de Saúde e consultar relatório SMART completo (pkexec)")
        self.smart_btn.clicked.connect(self._open_and_query_smart)
        metrics_row.addWidget(self.smart_btn)

        vbox.addLayout(metrics_row)

        self.scan_status_row = QHBoxLayout()
        self.scan_status_row.setSpacing(10)
        self.scan_progress = QProgressBar()
        self.scan_progress.setRange(0, 0)
        self.scan_progress.setVisible(False)
        self.scan_progress.setMaximumWidth(150)

        self.scan_status_label = QLabel("")
        self.scan_status_label.setFont(get_mono_font(8))
        self.scan_status_label.setStyleSheet(f"color: {TEXT_DIM};")

        self.scan_status_row.addWidget(self.scan_progress)
        self.scan_status_row.addWidget(self.scan_status_label, 1)
        vbox.addLayout(self.scan_status_row)

        return box

    def _make_metric_box(self, title: str, value: str, *, boxed: bool = False) -> QFrame:
        frame = QFrame()
        if boxed:
            frame.setStyleSheet(
                f"background-color: #14171d; border: 1px solid {BORDER_SUBTLE}; border-radius: 4px;"
            )
            margins = (12, 8, 12, 8)
        else:
            frame.setStyleSheet("background: transparent; border: none;")
            margins = (0, 0, 0, 0)

        v = QVBoxLayout(frame)
        v.setContentsMargins(*margins)
        v.setSpacing(3)

        t_lbl = QLabel(title)
        t_lbl.setFont(get_mono_font(8))
        t_lbl.setStyleSheet(f"color: {TEXT_DIM}; border: none;")

        v_lbl = QLabel(value)
        v_lbl.setFont(get_mono_font(10, bold=True))
        v_lbl.setStyleSheet(f"color: {TEXT_PRIMARY}; border: none;")

        v.addWidget(t_lbl)
        v.addWidget(v_lbl)
        frame.value_label = v_lbl  # type: ignore[attr-defined]
        return frame

    def _build_categories_box(self) -> QWidget:
        box = QWidget()
        vbox = QVBoxLayout(box)
        vbox.setContentsMargins(0, 0, 0, 0)
        vbox.setSpacing(10)

        top = QHBoxLayout()
        hdr = QLabel("ARMAZENAMENTO POR TIPO")
        hdr.setObjectName("SectionHeader")
        hdr.setFont(get_mono_font(8, bold=True))
        top.addWidget(hdr)

        self.scanned_summary_label = QLabel("Aguardando varredura...")
        self.scanned_summary_label.setFont(get_mono_font(8))
        self.scanned_summary_label.setStyleSheet(f"color: {TEXT_DIM};")
        self.scanned_summary_label.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        top.addWidget(self.scanned_summary_label, 1)
        vbox.addLayout(top)

        self.storage_bar = StorageBarWidget()
        self.storage_bar.categoryClicked.connect(self._select_category)
        vbox.addWidget(self.storage_bar)

        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(8)
        self.category_cards: Dict[str, CategoryCard] = {}
        for idx, key in enumerate(CATEGORY_ORDER):
            card = CategoryCard(key)
            card.clicked.connect(self._select_category)
            self.category_cards[key] = card
            grid.addWidget(card, idx // 4, idx % 4)
        vbox.addLayout(grid)

        return box

    def _build_file_table_view(self, model: FileTableModel) -> QTableView:
        """Cria QTableView virtualizado com linhas confortáveis (32px)."""
        view = QTableView()
        view.setModel(model)
        view.setFont(get_mono_font(9))
        view.setAlternatingRowColors(True)
        view.setSelectionBehavior(QAbstractItemView.SelectRows)
        view.setSelectionMode(QAbstractItemView.ExtendedSelection)
        view.setEditTriggers(QAbstractItemView.NoEditTriggers)
        view.setSortingEnabled(True)
        view.setWordWrap(False)
        view.setShowGrid(False)
        view.verticalHeader().setVisible(False)
        view.verticalHeader().setSectionResizeMode(QHeaderView.Fixed)
        view.verticalHeader().setDefaultSectionSize(32)

        header = view.horizontalHeader()
        header.setHighlightSections(False)
        header.setSectionResizeMode(0, QHeaderView.Fixed)
        header.resizeSection(0, 38)
        header.setSectionResizeMode(1, QHeaderView.Interactive)
        header.resizeSection(1, 110)
        header.setSectionResizeMode(2, QHeaderView.Interactive)
        header.resizeSection(2, 270)
        header.setSectionResizeMode(3, QHeaderView.Interactive)
        header.resizeSection(3, 172)
        header.setSectionResizeMode(4, QHeaderView.Stretch)
        header.setSortIndicator(1, Qt.DescendingOrder)

        view.setContextMenuPolicy(Qt.CustomContextMenu)
        view.customContextMenuRequested.connect(lambda pos, v=view: self._show_file_context_menu(v, pos))
        view.doubleClicked.connect(lambda idx, v=view: self._on_file_double_clicked(v, idx))
        view.selectionModel().selectionChanged.connect(self._update_selection_summary)
        model.checkedChanged.connect(self._update_selection_summary)
        return view

    def _build_category_files_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 12, 0, 0)
        layout.setSpacing(10)

        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.cat_tab_title = QLabel("Imagens")
        self.cat_tab_title.setFont(get_mono_font(9, bold=True))
        bar.addWidget(self.cat_tab_title)

        self.cat_filter_input = QLineEdit()
        self.cat_filter_input.setPlaceholderText("Filtrar por nome ou pasta…")
        self.cat_filter_input.setClearButtonEnabled(True)
        bar.addWidget(self.cat_filter_input, 1)

        # Seletor de ordenação (visível no modo Miniaturas onde não há cabeçalho de colunas)
        self.thumb_sort_combo = QComboBox()
        self.thumb_sort_combo.setFont(get_mono_font(8))
        self.thumb_sort_combo.addItem("Maior tamanho", (1, Qt.DescendingOrder))
        self.thumb_sort_combo.addItem("Menor tamanho", (1, Qt.AscendingOrder))
        self.thumb_sort_combo.addItem("Nome A–Z", (2, Qt.AscendingOrder))
        self.thumb_sort_combo.addItem("Mais recente", (3, Qt.DescendingOrder))
        self.thumb_sort_combo.currentIndexChanged.connect(self._on_thumb_sort_changed)
        self.thumb_sort_combo.setVisible(False)
        bar.addWidget(self.thumb_sort_combo)

        # Alternância Lista | Miniaturas (visível para Imagens e Vídeos)
        self.view_mode_container = QWidget()
        vm_layout = QHBoxLayout(self.view_mode_container)
        vm_layout.setContentsMargins(0, 0, 0, 0)
        vm_layout.setSpacing(4)

        self.view_list_btn = QPushButton("≡ Lista")
        self.view_list_btn.setCursor(Qt.PointingHandCursor)
        self.view_list_btn.clicked.connect(lambda: self._set_media_view_mode("list"))

        self.view_thumbs_btn = QPushButton("⊞ Miniaturas")
        self.view_thumbs_btn.setCursor(Qt.PointingHandCursor)
        self.view_thumbs_btn.clicked.connect(lambda: self._set_media_view_mode("thumbs"))

        vm_layout.addWidget(self.view_list_btn)
        vm_layout.addWidget(self.view_thumbs_btn)
        bar.addWidget(self.view_mode_container)

        mark_all_btn = QPushButton("Marcar todos")
        mark_all_btn.setCursor(Qt.PointingHandCursor)
        mark_all_btn.clicked.connect(lambda: self.cat_model.set_all_visible_checked(True))

        clear_btn = QPushButton("Limpar")
        clear_btn.setCursor(Qt.PointingHandCursor)
        clear_btn.clicked.connect(lambda: self.cat_model.set_all_visible_checked(False))

        bar.addWidget(mark_all_btn)
        bar.addWidget(clear_btn)
        layout.addLayout(bar)

        self.cat_model = FileTableModel(self)
        self.thumb_manager.thumbnailReady.connect(self.cat_model.notify_path_updated)

        self.cat_table = self._build_file_table_view(self.cat_model)
        self.cat_thumbs = ThumbnailListView(self.cat_model, self.thumb_manager, self)
        self.cat_thumbs.setContextMenuPolicy(Qt.CustomContextMenu)
        self.cat_thumbs.customContextMenuRequested.connect(
            lambda pos: self._show_file_context_menu(self.cat_thumbs, pos)
        )
        self.cat_thumbs.doubleClicked.connect(
            lambda idx: self._on_file_double_clicked(self.cat_thumbs, idx)
        )
        self.cat_thumbs.selectionModel().selectionChanged.connect(self._update_selection_summary)

        self.cat_view_stack = QStackedWidget()
        self.cat_view_stack.addWidget(self.cat_table)   # index 0: Lista
        self.cat_view_stack.addWidget(self.cat_thumbs)  # index 1: Miniaturas
        layout.addWidget(self.cat_view_stack, 1)

        self.cat_table_note = QLabel("")
        self.cat_table_note.setFont(get_mono_font(8))
        self.cat_table_note.setStyleSheet(f"color: {TEXT_DIM};")
        layout.addWidget(self.cat_table_note)
        return tab

    def _build_largest_files_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 12, 0, 0)
        layout.setSpacing(10)

        bar = QHBoxLayout()
        bar.setSpacing(10)
        self.largest_filter_input = QLineEdit()
        self.largest_filter_input.setPlaceholderText("Filtrar maiores arquivos…")
        self.largest_filter_input.setClearButtonEnabled(True)
        bar.addWidget(self.largest_filter_input, 1)

        clear_btn = QPushButton("Limpar seleção")
        clear_btn.setCursor(Qt.PointingHandCursor)
        clear_btn.clicked.connect(lambda: self.largest_model.set_all_visible_checked(False))
        bar.addWidget(clear_btn)
        layout.addLayout(bar)

        self.largest_model = FileTableModel(self)
        self.largest_table = self._build_file_table_view(self.largest_model)
        layout.addWidget(self.largest_table, 1)
        return tab

    def _build_folders_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 12, 0, 0)
        layout.setSpacing(10)

        bar = QHBoxLayout()
        bar.setSpacing(10)
        self.folder_filter_input = QLineEdit()
        self.folder_filter_input.setPlaceholderText("Filtrar pastas por caminho…")
        self.folder_filter_input.setClearButtonEnabled(True)
        bar.addWidget(self.folder_filter_input, 1)

        self.zoom_folder_btn = QPushButton("Escanear pasta")
        self.zoom_folder_btn.setObjectName("SubtleButton")
        self.zoom_folder_btn.setCursor(Qt.PointingHandCursor)
        self.zoom_folder_btn.clicked.connect(self._scan_selected_folder)
        bar.addWidget(self.zoom_folder_btn)

        self.open_folder_tab_btn = QPushButton("Abrir no gerenciador")
        self.open_folder_tab_btn.setCursor(Qt.PointingHandCursor)
        self.open_folder_tab_btn.clicked.connect(self._open_selected_folder_from_tab)
        bar.addWidget(self.open_folder_tab_btn)

        layout.addLayout(bar)

        self.folders_model = FolderTableModel(self)
        self.folders_table = QTableView()
        self.folders_table.setModel(self.folders_model)
        self.folders_table.setFont(get_mono_font(9))
        self.folders_table.setAlternatingRowColors(True)
        self.folders_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.folders_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.folders_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.folders_table.setSortingEnabled(True)
        self.folders_table.setWordWrap(False)
        self.folders_table.setShowGrid(False)
        self.folders_table.verticalHeader().setVisible(False)
        self.folders_table.verticalHeader().setSectionResizeMode(QHeaderView.Fixed)
        self.folders_table.verticalHeader().setDefaultSectionSize(32)
        self.folders_table.doubleClicked.connect(lambda _idx: self._open_selected_folder_from_tab())

        fh = self.folders_table.horizontalHeader()
        fh.setHighlightSections(False)
        fh.setSectionResizeMode(0, QHeaderView.Fixed)
        fh.resizeSection(0, 125)
        fh.setSectionResizeMode(1, QHeaderView.Interactive)
        fh.resizeSection(1, 110)
        fh.setSectionResizeMode(2, QHeaderView.Fixed)
        fh.resizeSection(2, 70)
        fh.setSectionResizeMode(3, QHeaderView.Interactive)
        fh.resizeSection(3, 95)
        fh.setSectionResizeMode(4, QHeaderView.Stretch)
        fh.setSortIndicator(1, Qt.DescendingOrder)

        layout.addWidget(self.folders_table, 1)
        return tab

    def _build_health_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 14, 0, 0)
        layout.setSpacing(12)

        top = QHBoxLayout()
        self.health_header_label = QLabel("Selecione um disco para ver a saúde.")
        self.health_header_label.setFont(get_mono_font(10, bold=True))
        top.addWidget(self.health_header_label, 1)

        self.run_full_smart_btn = QPushButton("Relatório SMART completo (pkexec)")
        self.run_full_smart_btn.setObjectName("PrimaryButton")
        self.run_full_smart_btn.setCursor(Qt.PointingHandCursor)
        self.run_full_smart_btn.clicked.connect(self._request_full_smart)
        top.addWidget(self.run_full_smart_btn)
        layout.addLayout(top)

        grid = QHBoxLayout()
        grid.setSpacing(10)
        self.smart_m_status = self._make_metric_box("STATUS SMART", "—", boxed=True)
        self.smart_m_temp = self._make_metric_box("TEMPERATURA", "—", boxed=True)
        self.smart_m_hours = self._make_metric_box("HORAS LIGADO", "—", boxed=True)
        self.smart_m_wear = self._make_metric_box("VIDA SSD", "—", boxed=True)
        self.smart_m_bad = self._make_metric_box("REALOC. / PEND.", "—", boxed=True)
        for m in (
            self.smart_m_status,
            self.smart_m_temp,
            self.smart_m_hours,
            self.smart_m_wear,
            self.smart_m_bad,
        ):
            grid.addWidget(m, 1)
        layout.addLayout(grid)

        self.health_summary_box = QPlainTextEdit()
        self.health_summary_box.setReadOnly(True)
        self.health_summary_box.setFont(get_mono_font(9))
        self.health_summary_box.setMaximumHeight(110)
        layout.addWidget(self.health_summary_box)

        self.smart_attrs_table = QTableWidget(0, 7)
        self.smart_attrs_table.setHorizontalHeaderLabels(
            ["ID", "Atributo", "Valor", "Pior", "Limite", "Bruto", "Status"]
        )
        self.smart_attrs_table.setFont(get_mono_font(8))
        self.smart_attrs_table.setAlternatingRowColors(True)
        self.smart_attrs_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.smart_attrs_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.smart_attrs_table.verticalHeader().setVisible(False)
        self.smart_attrs_table.verticalHeader().setDefaultSectionSize(28)

        sh = self.smart_attrs_table.horizontalHeader()
        sh.setSectionResizeMode(0, QHeaderView.Fixed)
        sh.resizeSection(0, 52)
        sh.setSectionResizeMode(1, QHeaderView.Stretch)
        sh.setSectionResizeMode(2, QHeaderView.Fixed)
        sh.resizeSection(2, 65)
        sh.setSectionResizeMode(3, QHeaderView.Fixed)
        sh.resizeSection(3, 65)
        sh.setSectionResizeMode(4, QHeaderView.Fixed)
        sh.resizeSection(4, 65)
        sh.setSectionResizeMode(5, QHeaderView.Interactive)
        sh.resizeSection(5, 110)
        sh.setSectionResizeMode(6, QHeaderView.Fixed)
        sh.resizeSection(6, 70)
        layout.addWidget(self.smart_attrs_table, 1)

        return tab

    def _build_action_bar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("ActionBar")
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(24, 10, 24, 10)
        layout.setSpacing(10)

        self.selection_label = QLabel("Nenhum arquivo selecionado")
        self.selection_label.setFont(get_mono_font(9))
        self.selection_label.setStyleSheet(f"color: {TEXT_DIM};")
        layout.addWidget(self.selection_label, 1)

        self.open_btn = QPushButton("Abrir")
        self.open_btn.setCursor(Qt.PointingHandCursor)
        self.open_btn.clicked.connect(self._open_selected_file)

        self.open_dir_btn = QPushButton("Abrir pasta")
        self.open_dir_btn.setCursor(Qt.PointingHandCursor)
        self.open_dir_btn.clicked.connect(self._open_selected_parent_dir)

        self.trash_btn = QPushButton("Enviar p/ Lixeira")
        self.trash_btn.setObjectName("TrashButton")
        self.trash_btn.setCursor(Qt.PointingHandCursor)
        self.trash_btn.setToolTip("Move com segurança para a Lixeira nativa do Linux (gio trash)")
        self.trash_btn.clicked.connect(self._delete_selected_to_trash)

        self.perm_delete_btn = QPushButton("Excluir permanente…")
        self.perm_delete_btn.setObjectName("DangerButton")
        self.perm_delete_btn.setCursor(Qt.PointingHandCursor)
        self.perm_delete_btn.setToolTip("Exclusão definitiva / shred com dupla confirmação")
        self.perm_delete_btn.clicked.connect(self._delete_selected_permanently)

        for btn in (self.open_btn, self.open_dir_btn, self.trash_btn, self.perm_delete_btn):
            btn.setEnabled(False)
            layout.addWidget(btn)

        return bar

    def _build_log_panel(self) -> QFrame:
        panel = QFrame()
        panel.setObjectName("LogPanel")
        vbox = QVBoxLayout(panel)
        vbox.setContentsMargins(18, 5, 18, 6)
        vbox.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(10)
        self.last_log_label = QLabel("> pronto")
        self.last_log_label.setFont(get_mono_font(8))
        self.last_log_label.setStyleSheet(f"color: {TEXT_DIM};")
        top.addWidget(self.last_log_label, 1)

        self.toggle_log_btn = QPushButton("Log ▴")
        self.toggle_log_btn.setFont(get_mono_font(8))
        self.toggle_log_btn.setCursor(Qt.PointingHandCursor)
        self.toggle_log_btn.clicked.connect(self._toggle_log)
        top.addWidget(self.toggle_log_btn)
        vbox.addLayout(top)

        self.log_output = QPlainTextEdit()
        self.log_output.setReadOnly(True)
        self.log_output.setMaximumBlockCount(2000)
        self.log_output.setFont(get_mono_font(8))
        self.log_output.setMaximumHeight(92)
        self.log_output.setStyleSheet(
            f"background-color: #090b0e; color: {TEXT_SECONDARY}; border: none; padding: 4px;"
        )
        self.log_output.setVisible(False)  # Recolhido por padrão para liberar espaço
        vbox.addWidget(self.log_output)
        return panel

    def _setup_debounce_timers(self) -> None:
        self._cat_filter_timer = QTimer(self)
        self._cat_filter_timer.setSingleShot(True)
        self._cat_filter_timer.setInterval(120)
        self._cat_filter_timer.timeout.connect(self._apply_category_filter)
        self.cat_filter_input.textChanged.connect(lambda _t: self._cat_filter_timer.start())

        self._largest_filter_timer = QTimer(self)
        self._largest_filter_timer.setSingleShot(True)
        self._largest_filter_timer.setInterval(120)
        self._largest_filter_timer.timeout.connect(
            lambda: self.largest_model.set_filter(self.largest_filter_input.text())
        )
        self.largest_filter_input.textChanged.connect(lambda _t: self._largest_filter_timer.start())

        self._folder_filter_timer = QTimer(self)
        self._folder_filter_timer.setSingleShot(True)
        self._folder_filter_timer.setInterval(120)
        self._folder_filter_timer.timeout.connect(
            lambda: self.folders_model.set_filter(self.folder_filter_input.text())
        )
        self.folder_filter_input.textChanged.connect(lambda _t: self._folder_filter_timer.start())

    def _setup_shortcuts(self) -> None:
        QShortcut(QKeySequence("F5"), self, activated=lambda: self.refresh_disks(auto_scan=False))
        QShortcut(QKeySequence("Ctrl+F"), self, activated=self._focus_filter)
        QShortcut(QKeySequence("Escape"), self, activated=self._clear_filter)

    # ------------------------------------------------------------------
    # Log e utilidades
    # ------------------------------------------------------------------
    def append_log(self, message: str) -> None:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {message}"
        self.log_output.appendPlainText(line)
        sb = self.log_output.verticalScrollBar()
        sb.setValue(sb.maximum())
        short = line if len(line) <= 120 else line[:119] + "…"
        self.last_log_label.setText(f"> {short}")

    def _toggle_log(self) -> None:
        visible = not self.log_output.isVisible()
        self.log_output.setVisible(visible)
        self.toggle_log_btn.setText("Log ▾" if visible else "Log ▴")

    def _focus_filter(self) -> None:
        idx = self.tabs.currentIndex()
        if idx == 0:
            self.cat_filter_input.setFocus()
        elif idx == 1:
            self.largest_filter_input.setFocus()
        elif idx == 2:
            self.folder_filter_input.setFocus()

    def _clear_filter(self) -> None:
        idx = self.tabs.currentIndex()
        if idx == 0:
            self.cat_filter_input.clear()
        elif idx == 1:
            self.largest_filter_input.clear()
        elif idx == 2:
            self.folder_filter_input.clear()

    def _show_help(self) -> None:
        HelpDialog(self).exec_()

    # ------------------------------------------------------------------
    # Discos & Volumes (assíncrono — nunca trava a GUI)
    # ------------------------------------------------------------------
    def refresh_disks(self, auto_scan: bool = False) -> None:
        self._disk_seq += 1
        self._auto_scan_after_discovery = auto_scan
        self.refresh_btn.setEnabled(False)
        self.refresh_btn.setText("↻ Atualizando…")

        worker = DiskDiscoveryWorker(self._disk_seq)
        worker.finished_disks.connect(self._on_disks_discovered)
        self._track_worker(worker)
        worker.start()

    def _on_disks_discovered(self, seq: int, disks: List[DiskInfo], log_msg: str) -> None:
        if seq != self._disk_seq:
            return

        self.refresh_btn.setEnabled(True)
        self.refresh_btn.setText("↻ Atualizar")
        self.append_log(log_msg)

        prev_disk_dev = self.selected_disk.dev_path if self.selected_disk else None
        prev_vol_dev = self.selected_volume.dev_path if self.selected_volume else None
        prev_backing_dev = self.selected_volume.luks_backing_dev if self.selected_volume else None

        self.disks = disks
        self.disk_tree.clear()
        item_to_select: Optional[QTreeWidgetItem] = None

        for disk in self.disks:
            disk_label = f"[{disk.media_type}] {disk.name} · {format_bytes(disk.size_bytes)}"
            disk_item = QTreeWidgetItem([disk_label])
            disk_item.setData(0, Qt.UserRole, ("disk", disk, None))
            disk_item.setFont(0, get_mono_font(9, bold=True))
            disk_item.setForeground(0, QColor(TEXT_PRIMARY))
            disk_item.setToolTip(0, f"{disk.dev_path} — {disk.model}")

            self.disk_tree.addTopLevelItem(disk_item)

            for vol in disk.volumes:
                enc_tag = " [LUKS]" if vol.is_encrypted else ""
                if vol.is_mounted:
                    pct = vol.fs_use_pct if vol.fs_use_pct is not None else 0.0
                    bar = ascii_bar(pct, width=8)
                    vol_text = f"└─ {vol.mountpoint}{enc_tag}\n   [{bar}] {pct:.0f}% · livre {format_bytes(vol.fs_avail)}"
                    color = ACCENT_BLUE if vol.mountpoint == "/" else TEXT_PRIMARY
                elif vol.luks_state == "CLOSED":
                    vol_text = f"└─ {vol.name} [LUKS · fechado]\n   {format_bytes(vol.size_bytes)} · clique para abrir"
                    color = ACCENT_AMBER
                elif vol.luks_state == "OPEN_UNMOUNTED":
                    vol_text = f"└─ {vol.name} [LUKS · aberto]\n   [não montado]"
                    color = ACCENT_CYAN
                else:
                    vol_text = f"└─ {vol.name}{enc_tag} ({format_bytes(vol.size_bytes)})\n   [não montado]"
                    color = TEXT_DIM

                vol_item = QTreeWidgetItem([vol_text])
                vol_item.setData(0, Qt.UserRole, ("volume", disk, vol))
                vol_item.setFont(0, get_mono_font(8))
                vol_item.setForeground(0, QColor(color))
                disk_item.addChild(vol_item)

                vol_matches_prev = (
                    (prev_vol_dev and prev_vol_dev in (vol.dev_path, vol.luks_backing_dev))
                    or (prev_backing_dev and prev_backing_dev in (vol.dev_path, vol.luks_backing_dev))
                )
                if vol_matches_prev:
                    item_to_select = vol_item
                elif item_to_select is None and prev_disk_dev is None and vol.is_mounted:
                    item_to_select = vol_item

            disk_item.setExpanded(True)
            if item_to_select is None and prev_disk_dev == disk.dev_path:
                item_to_select = disk_item

        if item_to_select is None and self.disk_tree.topLevelItemCount() > 0:
            item_to_select = self.disk_tree.topLevelItem(0)

        if item_to_select is not None:
            self.disk_tree.setCurrentItem(item_to_select)
            self._select_tree_item(item_to_select, auto_scan=self._auto_scan_after_discovery)

    def _on_disk_tree_clicked(self, item: QTreeWidgetItem, _col: int) -> None:
        self._select_tree_item(item, auto_scan=True)

    def _select_tree_item(self, item: QTreeWidgetItem, auto_scan: bool = True) -> None:
        payload = item.data(0, Qt.UserRole)
        if not payload:
            return
        kind, disk, vol = payload
        self.selected_disk = disk
        if kind == "volume":
            self.selected_volume = vol
        else:
            self.selected_volume = disk.mounted_volumes[0] if disk.mounted_volumes else (
                disk.volumes[0] if disk.volumes else None
            )

        self._custom_scope_path = None
        # P-01: cache de miniaturas em disco desativado para volumes LUKS ou removíveis
        allow_disk_thumbs = bool(
            self.selected_volume
            and not self.selected_volume.is_encrypted
            and not disk.is_removable
        )
        self.thumb_manager.set_disk_cache_enabled(allow_disk_thumbs)
        self._update_disk_header_ui()
        self._populate_scope_combo()
        self._trigger_quick_health(disk)

        if auto_scan:
            target = self._current_scope_path()
            if target and os.path.isdir(target):
                self.start_scan()
            elif self.selected_volume and self.selected_volume.luks_state == "CLOSED" and self.selected_volume.can_manage_luks:
                self._clear_scan_views(
                    "Volume LUKS fechado e protegido. Clique em 'Abrir / Montar' acima para descriptografar com segurança."
                )
            elif self.selected_volume and self.selected_volume.luks_state == "OPEN_UNMOUNTED" and self.selected_volume.can_manage_luks:
                self._clear_scan_views(
                    "Volume LUKS já descriptografado, mas não montado. Clique em 'Montar' ou 'Fechar LUKS' acima."
                )
            else:
                self._clear_scan_views(
                    "Volume não montado. Monte o volume no sistema para explorar os arquivos "
                    "(você ainda pode consultar a saúde SMART do disco físico)."
                )

    def _update_disk_header_ui(self) -> None:
        disk = self.selected_disk
        vol = self.selected_volume
        if not disk:
            return

        enc_badge = " · LUKS" if (vol and vol.is_encrypted) else ""
        tran_str = f" · {disk.transport.upper()}" if disk.transport else ""
        self.disk_title_label.setText(
            f"{disk.dev_path} — {disk.model}  [{disk.media_type}{tran_str}{enc_badge}]"
        )

        hw_lines = [
            f"Dispositivo : {disk.dev_path}",
            f"Modelo      : {disk.model}",
            f"Mídia       : {disk.media_type}",
            f"Interface   : {disk.transport or 'N/D'}",
            f"Capacidade  : {format_bytes(disk.size_bytes)}",
        ]
        if vol:
            hw_lines.append(f"Volume      : {vol.name} ({vol.vol_type})")
            hw_lines.append(f"Montagem    : {vol.mountpoint or 'Não montado'}")
            luks_desc = {
                "CLOSED": "LUKS (fechado)",
                "OPEN_UNMOUNTED": "LUKS (aberto, s/ montagem)",
                "OPEN_MOUNTED": "LUKS (aberto e montado)",
            }.get(vol.luks_state, "LUKS ativa" if vol.is_encrypted else "Não")
            if vol.is_system_volume and vol.is_encrypted:
                luks_desc += " · sistema"
            hw_lines.append(f"Criptografia: {luks_desc}")
        self.hw_info_label.setText("\n".join(hw_lines))

        self._update_luks_buttons()

        if vol and vol.is_mounted and vol.fs_size is not None:
            pct = vol.fs_use_pct if vol.fs_use_pct is not None else 0.0
            self.metric_total.value_label.setText(format_bytes(vol.fs_size))  # type: ignore[attr-defined]
            self.metric_used.value_label.setText(f"{format_bytes(vol.fs_used)} ({pct:.1f}%)")  # type: ignore[attr-defined]
            self.metric_free.value_label.setText(format_bytes(vol.fs_avail))  # type: ignore[attr-defined]
            self.metric_free.value_label.setStyleSheet(  # type: ignore[attr-defined]
                f"color: {ACCENT_GREEN if pct < 80 else (ACCENT_AMBER if pct < 92 else ACCENT_RED)}; border: none;"
            )
        else:
            self.metric_total.value_label.setText(format_bytes(disk.size_bytes))  # type: ignore[attr-defined]
            if vol and vol.luks_state == "CLOSED":
                self.metric_used.value_label.setText("LUKS fechado")  # type: ignore[attr-defined]
            elif vol and vol.luks_state == "OPEN_UNMOUNTED":
                self.metric_used.value_label.setText("LUKS aberto (não montado)")  # type: ignore[attr-defined]
            else:
                self.metric_used.value_label.setText("Não montado")  # type: ignore[attr-defined]
            self.metric_free.value_label.setText("—")  # type: ignore[attr-defined]
            self.metric_free.value_label.setStyleSheet(f"color: {TEXT_SECONDARY}; border: none;")  # type: ignore[attr-defined]

        cached = self.health_cache.get(disk.dev_path)
        if cached:
            self._render_health_report(cached)
        else:
            self.metric_health.value_label.setText("Verificando...")  # type: ignore[attr-defined]
            self.metric_health.value_label.setStyleSheet(f"color: {TEXT_SECONDARY}; border: none;")  # type: ignore[attr-defined]

    # ------------------------------------------------------------------
    # Abrir / Montar / Desmontar Volumes LUKS (com proteção contra corrupção)
    # ------------------------------------------------------------------
    def _repolish(self, widget: QWidget) -> None:
        style = widget.style()
        if style is not None:
            style.unpolish(widget)
            style.polish(widget)

    def _update_luks_buttons(self) -> None:
        vol = self.selected_volume
        busy = self._worker_running(self._luks_worker)

        if not vol or not vol.can_manage_luks:
            self.luks_primary_btn.setVisible(False)
            self.luks_secondary_btn.setVisible(False)
            return

        if vol.luks_state == "CLOSED":
            self.luks_primary_btn.setText("Abrir / Montar")
            self.luks_primary_btn.setObjectName("PrimaryButton")
            self.luks_primary_btn.setToolTip("Descriptografar volume LUKS e montar com segurança")
            self._repolish(self.luks_primary_btn)
            self.luks_primary_btn.setVisible(True)
            self.luks_primary_btn.setEnabled(not busy)
            self.luks_secondary_btn.setVisible(False)
        elif vol.luks_state == "OPEN_UNMOUNTED":
            self.luks_primary_btn.setText("Montar")
            self.luks_primary_btn.setObjectName("PrimaryButton")
            self.luks_primary_btn.setToolTip("Montar volume LUKS que já está aberto")
            self._repolish(self.luks_primary_btn)
            self.luks_primary_btn.setVisible(True)
            self.luks_primary_btn.setEnabled(not busy)

            self.luks_secondary_btn.setText("Fechar LUKS")
            self.luks_secondary_btn.setToolTip("Fechar contêiner LUKS com segurança (cryptsetup close)")
            self.luks_secondary_btn.setVisible(True)
            self.luks_secondary_btn.setEnabled(not busy)
        elif vol.luks_state == "OPEN_MOUNTED":
            self.luks_primary_btn.setText("Desmontar")
            self.luks_primary_btn.setObjectName("TrashButton")
            self.luks_primary_btn.setToolTip(
                "Sincroniza dados (sync), desmonta sem forçar e fecha o volume LUKS com segurança"
            )
            self._repolish(self.luks_primary_btn)
            self.luks_primary_btn.setVisible(True)
            self.luks_primary_btn.setEnabled(not busy)
            self.luks_secondary_btn.setVisible(False)
        else:
            self.luks_primary_btn.setVisible(False)
            self.luks_secondary_btn.setVisible(False)

    def _show_disk_context_menu(self, pos) -> None:
        item = self.disk_tree.itemAt(pos)
        if item is None:
            return
        self.disk_tree.setCurrentItem(item)
        self._select_tree_item(item, auto_scan=False)

        vol = self.selected_volume
        if not vol or not vol.can_manage_luks:
            return

        menu = QMenu(self)
        act_open = act_mount = act_unmount = None
        if vol.luks_state == "CLOSED":
            act_open = menu.addAction("Abrir e Montar LUKS…")
        elif vol.luks_state == "OPEN_UNMOUNTED":
            act_mount = menu.addAction("Montar volume LUKS")
            act_unmount = menu.addAction("Fechar volume LUKS…")
        elif vol.luks_state == "OPEN_MOUNTED":
            act_unmount = menu.addAction("Desmontar e Fechar LUKS…")

        chosen = menu.exec_(self.disk_tree.viewport().mapToGlobal(pos))
        if chosen is None:
            return
        if chosen == act_open:
            self._request_luks_open_mount(vol)
        elif chosen == act_mount:
            self._request_luks_mount_only(vol)
        elif chosen == act_unmount:
            self._request_luks_unmount_close(vol)

    def _on_luks_primary_clicked(self) -> None:
        vol = self.selected_volume
        if not vol or not vol.can_manage_luks:
            return
        if vol.luks_state == "CLOSED":
            self._request_luks_open_mount(vol)
        elif vol.luks_state == "OPEN_UNMOUNTED":
            self._request_luks_mount_only(vol)
        elif vol.luks_state == "OPEN_MOUNTED":
            self._request_luks_unmount_close(vol)

    def _on_luks_secondary_clicked(self) -> None:
        vol = self.selected_volume
        if vol and vol.can_manage_luks and vol.luks_state == "OPEN_UNMOUNTED":
            self._request_luks_unmount_close(vol)

    def _request_luks_open_mount(self, vol: VolumeInfo) -> None:
        if self._worker_running(self._luks_worker):
            return
        disk = self.selected_disk
        mapper_name, _ = suggest_luks_target(vol)
        mount_preview = describe_mount_preview(vol)
        dlg = UnlockLuksDialog(
            device=vol.luks_backing_dev or vol.dev_path,
            model=disk.model if disk else vol.parent_disk_name,
            size_text=format_bytes(vol.size_bytes),
            mapper_name=mapper_name,
            mount_preview=mount_preview,
            parent=self,
        )
        accepted = dlg.exec_() == UnlockLuksDialog.Accepted
        passphrase = dlg.passphrase if accepted else ""
        dlg.password_input.clear()
        dlg.deleteLater()
        if not accepted or not passphrase:
            return
        self._start_luks_worker("open_mount", vol, passphrase=passphrase)

    def _request_luks_mount_only(self, vol: VolumeInfo) -> None:
        if self._worker_running(self._luks_worker):
            return
        self._start_luks_worker("mount_only", vol)

    def _request_luks_unmount_close(self, vol: VolumeInfo) -> None:
        if self._worker_running(self._luks_worker):
            return
        disk = self.selected_disk
        dlg = ConfirmUnmountLuksDialog(
            device=vol.luks_backing_dev or (disk.dev_path if disk else vol.dev_path),
            model=disk.model if disk else vol.parent_disk_name,
            mapper_name=vol.luks_mapper_name or vol.name,
            mountpoint=vol.mountpoint,
            parent=self,
        )
        if dlg.exec_() != ConfirmUnmountLuksDialog.Accepted:
            return

        # Interrompe varredura e limpa miniaturas em RAM do volume LUKS (P-01)
        self.stop_scan()
        self.thumb_manager.reset_queue()
        if vol.mountpoint:
            self.thumb_manager.purge_prefix(vol.mountpoint)
        self._start_luks_worker("unmount_close", vol)

    def _start_luks_worker(self, action: str, vol: VolumeInfo, passphrase: str = "") -> None:
        status_texts = {
            "open_mount": "Descriptografando e montando volume LUKS (aguardando pkexec)…",
            "mount_only": "Montando volume LUKS (aguardando pkexec)…",
            "unmount_close": "Sincronizando dados, desmontando e fechando LUKS…",
        }
        self.scan_progress.setVisible(True)
        self.scan_status_label.setText(status_texts.get(action, "Executando operação LUKS…"))
        self.append_log(f"luks({action}) -> iniciando para {vol.luks_backing_dev or vol.dev_path}")

        worker = LuksWorker(action, vol, passphrase=passphrase)
        worker.finished_luks.connect(self._on_luks_finished)
        self._luks_worker = worker
        self._track_worker(worker)
        self._update_luks_buttons()
        worker.start()

    def _on_luks_finished(self, result: LuksOperationResult) -> None:
        self._luks_worker = None
        self.scan_progress.setVisible(False)
        self._update_luks_buttons()

        tag = "OK" if result.success else "ERRO"
        self.append_log(f"luks({result.action}) -> {tag}: {result.message}")

        if result.success:
            self.scan_status_label.setText(result.message)
            # Atualiza lista de discos; se acabou de montar, já escaneia automaticamente
            auto_scan = result.action in ("open_mount", "mount_only")
            self.refresh_disks(auto_scan=auto_scan)
            if result.action == "unmount_close":
                self._clear_scan_views(result.message)
        else:
            self.scan_status_label.setText(result.message.splitlines()[0])
            QMessageBox.warning(self, "Operação LUKS", result.message)
            # Atualiza discos mesmo em falha parcial (ex.: abriu LUKS mas não montou)
            self.refresh_disks(auto_scan=False)

    def _populate_scope_combo(self) -> None:
        self.scope_combo.blockSignals(True)
        self.scope_combo.clear()
        vol = self.selected_volume

        if vol and vol.is_mounted:
            mp = vol.mountpoint
            home = os.path.expanduser("~")
            if mp == "/" and os.path.isdir(home):
                self.scope_combo.addItem(f"Pasta do Usuário ({home})", home)
                self.scope_combo.addItem("Volume Completo (/)", "/")
            else:
                self.scope_combo.addItem(f"Volume ({mp})", mp)
            self.scope_combo.addItem("Escolher pasta específica…", "__PICK__")
            self.scan_btn.setEnabled(True)
        else:
            self.scope_combo.addItem("Volume não montado", "")
            self.scan_btn.setEnabled(False)

        self.scope_combo.blockSignals(False)

    def _current_scope_path(self) -> str:
        if self._custom_scope_path:
            return self._custom_scope_path
        data = self.scope_combo.currentData()
        if isinstance(data, str) and data and data != "__PICK__":
            return data
        return ""

    def _on_scope_changed(self, index: int) -> None:
        data = self.scope_combo.itemData(index)
        if data == "__PICK__":
            base = (
                self.selected_volume.mountpoint
                if (self.selected_volume and self.selected_volume.is_mounted)
                else os.path.expanduser("~")
            )
            chosen = QFileDialog.getExistingDirectory(self, "Escolher pasta para analisar", base)
            if chosen:
                self._custom_scope_path = chosen
                self.scope_combo.blockSignals(True)
                self.scope_combo.insertItem(0, f"Pasta ({chosen})", chosen)
                self.scope_combo.setCurrentIndex(0)
                self.scope_combo.blockSignals(False)
                self.start_scan()
            else:
                self.scope_combo.setCurrentIndex(0)
        elif isinstance(data, str) and data:
            self._custom_scope_path = None
            self.start_scan()

    # ------------------------------------------------------------------
    # Saúde SMART (2 níveis, 100% assíncrono)
    # ------------------------------------------------------------------
    def _trigger_quick_health(self, disk: DiskInfo) -> None:
        if disk.dev_path in self.health_cache:
            self._render_health_report(self.health_cache[disk.dev_path])
            return

        worker = QuickHealthWorker(disk)
        worker.finished_health.connect(self._on_quick_health_done)
        self._track_worker(worker)
        worker.start()

    def _on_quick_health_done(self, dev_path: str, report: HealthReport) -> None:
        self.health_cache[dev_path] = report
        if self.selected_disk and self.selected_disk.dev_path == dev_path:
            self._render_health_report(report)

    def _open_and_query_smart(self) -> None:
        self.tabs.setCurrentIndex(3)
        self._request_full_smart()

    def _request_full_smart(self) -> None:
        if not self.selected_disk or self._full_smart_running:
            return

        disk = self.selected_disk
        self._full_smart_running = True
        self.run_full_smart_btn.setEnabled(False)
        self.run_full_smart_btn.setText("Consultando smartctl…")
        self.append_log(f"pkexec smartctl -j -H -A -i {disk.dev_path} (aguardando autenticação)...")

        worker = FullSmartWorker(disk)
        worker.finished_smart.connect(self._on_full_smart_done)
        self._track_worker(worker)
        worker.start()

    def _on_full_smart_done(self, dev_path: str, report: HealthReport, log_msg: str) -> None:
        self._full_smart_running = False
        self.run_full_smart_btn.setEnabled(True)
        self.run_full_smart_btn.setText("Relatório SMART completo (pkexec)")
        self.append_log(log_msg)

        if report.overall_status != "REQUER_AUTH" or dev_path not in self.health_cache:
            self.health_cache[dev_path] = report
        if self.selected_disk and self.selected_disk.dev_path == dev_path:
            self._render_health_report(report)

    def _render_health_report(self, report: HealthReport) -> None:
        status_map = {
            "SAUDAVEL": ("● SAUDÁVEL", ACCENT_GREEN),
            "ATENCAO": ("▲ ATENÇÃO", ACCENT_AMBER),
            "CRITICO": ("✖ CRÍTICO", ACCENT_RED),
            "REQUER_AUTH": ("◈ SMART (clique)", ACCENT_CYAN),
            "DESCONHECIDO": ("? INDISPONÍVEL", TEXT_SECONDARY),
        }
        badge_text, badge_color = status_map.get(report.overall_status, ("—", TEXT_SECONDARY))
        temp_suffix = f" · {report.temperature_c}°C" if report.temperature_c is not None else ""

        self.metric_health.value_label.setText(badge_text + temp_suffix)  # type: ignore[attr-defined]
        self.metric_health.value_label.setStyleSheet(f"color: {badge_color}; border: none;")  # type: ignore[attr-defined]

        self.health_header_label.setText(
            f"{report.device} — {report.model or 'Disco'}  (fonte: {report.source})"
        )
        self.smart_m_status.value_label.setText(badge_text)  # type: ignore[attr-defined]
        self.smart_m_status.value_label.setStyleSheet(f"color: {badge_color}; border: none;")  # type: ignore[attr-defined]

        self.smart_m_temp.value_label.setText(  # type: ignore[attr-defined]
            f"{report.temperature_c} °C" if report.temperature_c is not None else "—"
        )
        self.smart_m_hours.value_label.setText(  # type: ignore[attr-defined]
            f"{report.power_on_hours:,} h".replace(",", ".") if report.power_on_hours is not None else "—"
        )
        if report.wear_pct is not None:
            rem = max(0, 100 - report.wear_pct)
            self.smart_m_wear.value_label.setText(f"{rem}% rest.")  # type: ignore[attr-defined]
        else:
            self.smart_m_wear.value_label.setText("N/D")  # type: ignore[attr-defined]

        bad_r = report.reallocated_sectors if report.reallocated_sectors is not None else "—"
        bad_p = report.pending_sectors if report.pending_sectors is not None else "—"
        self.smart_m_bad.value_label.setText(f"{bad_r} / {bad_p}")  # type: ignore[attr-defined]

        lines = list(report.summary_lines)
        if report.serial:
            lines.append(f"Serial: {report.serial}  |  Firmware: {report.firmware or 'N/D'}")
        if report.error and report.error not in "\n".join(lines):
            lines.append(f"Detalhe: {report.error}")
        self.health_summary_box.setPlainText("\n".join(lines) if lines else "Sem dados adicionais.")

        self.smart_attrs_table.setRowCount(0)
        self.smart_attrs_table.setRowCount(len(report.attributes))
        for r_idx, attr in enumerate(report.attributes):
            row_vals = [
                attr.attr_id,
                attr.name,
                attr.value,
                attr.worst,
                attr.thresh,
                attr.raw_value,
                attr.status,
            ]
            for c_idx, txt in enumerate(row_vals):
                item = QTableWidgetItem(txt)
                if c_idx == 6:
                    if attr.status == "FAIL":
                        item.setForeground(QColor(ACCENT_RED))
                    elif attr.status == "WARN":
                        item.setForeground(QColor(ACCENT_AMBER))
                    else:
                        item.setForeground(QColor(ACCENT_GREEN))
                self.smart_attrs_table.setItem(r_idx, c_idx, item)

    # ------------------------------------------------------------------
    # Varredura de Arquivos (não bloqueante)
    # ------------------------------------------------------------------
    def start_scan(self) -> None:
        target = self._current_scope_path()
        if not target or not os.path.isdir(target):
            self._clear_scan_views("Selecione um volume montado para escanear.")
            return

        # Cancela varredura anterior sem bloquear a GUI
        if self._worker_running(self._scan_worker):
            self._scan_worker.cancel()  # type: ignore[union-attr]

        self._scan_seq += 1
        seq = self._scan_seq

        self.scan_progress.setVisible(True)
        self.scan_btn.setEnabled(False)
        self.stop_scan_btn.setVisible(True)
        self.scan_status_label.setText(f"Escaneando {target}...")
        self.append_log(f"scan -> iniciando varredura segura em {target}")

        worker = ScanWorker(seq, target)
        worker.progress.connect(self._on_scan_progress)
        worker.finished_scan.connect(self._on_scan_finished)
        self._scan_worker = worker
        self._track_worker(worker)
        worker.start()

    def stop_scan(self) -> None:
        if self._worker_running(self._scan_worker):
            self._scan_worker.cancel()  # type: ignore[union-attr]
        self.scan_progress.setVisible(False)
        self.stop_scan_btn.setVisible(False)
        self.scan_btn.setEnabled(bool(self._current_scope_path()))

    def _on_scan_progress(self, seq: int, files: int, total_b: int, current_dir: str) -> None:
        if seq != self._scan_seq:
            return
        short_dir = current_dir
        if len(short_dir) > 62:
            short_dir = "…" + short_dir[-61:]
        self.scan_status_label.setText(
            f"Escaneando: {files:,} arq(s) · {format_bytes(total_b)} · {short_dir}".replace(",", ".")
        )

    def _on_scan_finished(self, seq: int, result: ScanResult) -> None:
        if seq != self._scan_seq:
            return

        self.current_scan = result
        self.scan_progress.setVisible(False)
        self.stop_scan_btn.setVisible(False)
        self.scan_btn.setEnabled(True)

        status_word = "interrompida" if result.cancelled else "concluída"
        skip_note = f" · {result.skipped_dirs} pasta(s) sem permissão" if result.skipped_dirs else ""
        self.scan_status_label.setText(
            f"Varredura {status_word} em {result.duration_sec:.1f}s — "
            f"{result.total_files:,} arquivo(s) · {format_bytes(result.total_scanned_bytes)}{skip_note}".replace(",", ".")
        )
        self.append_log(
            f"scan {result.root_path} -> {result.total_files} arq(s), "
            f"{format_bytes(result.total_scanned_bytes)} ({result.duration_sec:.1f}s)"
        )

        if result.categories.get(self.active_category) and result.categories[self.active_category].file_count == 0:
            non_empty = [c for c in result.categories.values() if c.file_count > 0]
            if non_empty:
                non_empty.sort(key=lambda c: c.total_bytes, reverse=True)
                self.active_category = non_empty[0].key

        self._render_scan_views()

    def _clear_scan_views(self, message: str) -> None:
        self.current_scan = None
        self.scan_status_label.setText(message)
        self.scanned_summary_label.setText("—")
        self.storage_bar.set_data({}, 0)
        for card in self.category_cards.values():
            card.update_stats(0, 0)
            card.set_active(False)
        self.cat_model.set_files([])
        self.largest_model.set_files([])
        self.folders_model.set_folders([], 1)
        self.cat_table_note.setText("")
        self._update_selection_summary()

    def _render_scan_views(self) -> None:
        res = self.current_scan
        if not res:
            return

        ref_total = (
            self.selected_volume.fs_size
            if (self.selected_volume and self.selected_volume.fs_size and res.root_path == self.selected_volume.mountpoint)
            else res.total_scanned_bytes
        )
        self.storage_bar.set_data(res.categories, ref_total)
        self.storage_bar.set_active_category(self.active_category)
        self.scanned_summary_label.setText(
            f"Escopo: {res.root_path}  |  Total analisado: {format_bytes(res.total_scanned_bytes)} ({res.total_files:,} arqs)".replace(",", ".")
        )

        for key, card in self.category_cards.items():
            st = res.categories.get(key)
            if st:
                card.update_stats(st.total_bytes, st.file_count)
            else:
                card.update_stats(0, 0)
            card.set_active(key == self.active_category)

        self._populate_category_table()
        self._populate_largest_table()
        self._populate_folders_table()
        self._update_selection_summary()

    def _select_category(self, key: str) -> None:
        self.active_category = key
        self.storage_bar.set_active_category(key)
        for k, card in self.category_cards.items():
            card.set_active(k == key)
        if self.tabs.currentIndex() != 0:
            self.tabs.setCurrentIndex(0)
        self._populate_category_table()

    # ------------------------------------------------------------------
    # Atualização Instantânea dos Modelos Virtualizados
    # ------------------------------------------------------------------
    def _set_media_view_mode(self, mode: str) -> None:
        if mode not in ("list", "thumbs"):
            return
        self.media_view_mode = mode
        self._sync_category_view_mode()
        self._update_selection_summary()

    def _sync_category_view_mode(self) -> None:
        supports_thumbs = self.active_category in ("images", "videos")
        self.view_mode_container.setVisible(supports_thumbs)

        show_thumbs = supports_thumbs and self.media_view_mode == "thumbs"
        self.cat_view_stack.setCurrentIndex(1 if show_thumbs else 0)
        self.thumb_sort_combo.setVisible(show_thumbs)

        self.view_list_btn.setObjectName("SubtleButton" if not show_thumbs else "")
        self.view_thumbs_btn.setObjectName("PrimaryButton" if show_thumbs else "")
        self._repolish(self.view_list_btn)
        self._repolish(self.view_thumbs_btn)

        if not show_thumbs:
            self.thumb_manager.reset_queue()

    def _on_thumb_sort_changed(self, _index: int) -> None:
        data = self.thumb_sort_combo.currentData()
        if isinstance(data, tuple) and len(data) == 2:
            col, order = data
            self.cat_model.sort(col, order)
            self.cat_table.horizontalHeader().setSortIndicator(col, order)

    def _populate_category_table(self) -> None:
        meta = CATEGORY_META[self.active_category]
        self.cat_tab_title.setText(f"● {meta['label']}")
        self.cat_tab_title.setStyleSheet(f"color: {meta['color']};")

        self.thumb_manager.reset_queue()
        self._sync_category_view_mode()

        if not self.current_scan:
            self.cat_model.set_files([])
            self.cat_table_note.setText("")
            return

        cat = self.current_scan.categories.get(self.active_category)
        files = cat.files if cat else []
        self.cat_model._filter_text = self.cat_filter_input.text().strip().lower()
        self.cat_model.set_files(files, reset_checks=True)
        self._update_category_note()
        self._update_selection_summary()

    def _apply_category_filter(self) -> None:
        self.cat_model.set_filter(self.cat_filter_input.text())
        self._update_category_note()

    def _update_category_note(self) -> None:
        vis = self.cat_model.visible_count()
        tot = self.cat_model.total_count()
        if vis != tot:
            self.cat_table_note.setText(
                f"Exibindo {vis:,} de {tot:,} arquivo(s) (filtrado).".replace(",", ".")
            )
        else:
            self.cat_table_note.setText(f"{tot:,} arquivo(s) nesta categoria.".replace(",", "."))

    def _populate_largest_table(self) -> None:
        if not self.current_scan:
            self.largest_model.set_files([])
            return
        self.largest_model._filter_text = self.largest_filter_input.text().strip().lower()
        self.largest_model.set_files(self.current_scan.largest_files, reset_checks=True)

    def _populate_folders_table(self) -> None:
        if not self.current_scan:
            self.folders_model.set_folders([], 1)
            return
        self.folders_model._filter_text = self.folder_filter_input.text().strip().lower()
        self.folders_model.set_folders(
            self.current_scan.top_folders,
            self.current_scan.total_scanned_bytes,
        )

    # ------------------------------------------------------------------
    # Seleção & Ações de Mouse
    # ------------------------------------------------------------------
    def _active_file_view_and_model(self):
        idx = self.tabs.currentIndex()
        if idx == 0:
            active_view = (
                self.cat_thumbs
                if self.cat_view_stack.currentIndex() == 1
                else self.cat_table
            )
            return active_view, self.cat_model
        if idx == 1:
            return self.largest_table, self.largest_model
        return None, None

    def _on_tab_changed(self, _idx: int) -> None:
        self._update_selection_summary()

    def _get_selected_entries(
        self,
        view: Optional[QAbstractItemView] = None,
        model: Optional[FileTableModel] = None,
    ) -> List[FileEntry]:
        if view is None or model is None:
            view, model = self._active_file_view_and_model()
        if view is None or model is None:
            return []

        checked = model.checked_entries()
        if checked:
            return checked

        selected: List[FileEntry] = []
        sel_model = view.selectionModel()
        if sel_model is None:
            return []
        seen_rows = set()
        for idx in sel_model.selectedIndexes():
            r = idx.row()
            if r in seen_rows:
                continue
            seen_rows.add(r)
            fe = model.entry_at(r)
            if fe is not None:
                selected.append(fe)
        return selected

    def _update_selection_summary(self) -> None:
        busy_del = self._worker_running(self._delete_worker)
        entries = self._get_selected_entries()
        has_files = len(entries) > 0
        if has_files:
            total_b = sum(e.size_bytes for e in entries)
            self.selection_label.setText(
                f"Selecionados: {len(entries)} arquivo(s) ({format_bytes(total_b)})"
            )
            self.selection_label.setStyleSheet(f"color: {TEXT_PRIMARY}; font-weight: bold;")
        else:
            self.selection_label.setText("Nenhum arquivo selecionado")
            self.selection_label.setStyleSheet(f"color: {TEXT_SECONDARY};")

        self.open_btn.setEnabled(len(entries) == 1 and not busy_del)
        self.open_dir_btn.setEnabled(len(entries) == 1 and not busy_del)
        self.trash_btn.setEnabled(has_files and not busy_del)
        self.perm_delete_btn.setEnabled(has_files and not busy_del)

    def _show_file_context_menu(self, view: QAbstractItemView, pos) -> None:
        index = view.indexAt(pos)
        if not index.isValid():
            return
        model = view.model()
        if not isinstance(model, FileTableModel):
            return

        sel_model = view.selectionModel()
        if sel_model and not sel_model.isSelected(index):
            sel_model.select(
                index,
                QItemSelectionModel.ClearAndSelect | QItemSelectionModel.Rows,
            )

        entries = self._get_selected_entries(view, model)
        if not entries:
            return

        menu = QMenu(self)
        if len(entries) == 1:
            act_open = menu.addAction("Abrir arquivo (xdg-open)")
            act_dir = menu.addAction("Abrir pasta no gerenciador")
            act_copy = menu.addAction("Copiar caminho completo")
            menu.addSeparator()
        else:
            act_open = act_dir = act_copy = None

        act_trash = menu.addAction(f"Enviar para Lixeira ({len(entries)} arq)")
        act_perm = menu.addAction(f"Excluir permanentemente… ({len(entries)} arq)")

        chosen = menu.exec_(view.viewport().mapToGlobal(pos))
        if chosen is None:
            return
        if chosen == act_open:
            self._safe_open_file(entries[0])
        elif chosen == act_dir:
            self._xdg_open(entries[0].directory)
        elif chosen == act_copy:
            QApplication.clipboard().setText(entries[0].path)
            self.append_log(f"clipboard -> {entries[0].path}")
        elif chosen == act_trash:
            self._execute_trash(entries)
        elif chosen == act_perm:
            self._execute_permanent_delete(entries)

    def _safe_open_file(self, fe: FileEntry) -> None:
        """Protege contra execução acidental de scripts, pacotes ou arquivos com bit +x (S-08)."""
        has_exec_bit = False
        try:
            has_exec_bit = os.path.isfile(fe.path) and os.access(fe.path, os.X_OK)
        except OSError:
            pass
        if fe.extension.lower() in EXECUTABLE_EXTENSIONS or has_exec_bit:
            box = QMessageBox(self)
            box.setWindowTitle("Arquivo executável / script")
            box.setIcon(QMessageBox.Information)
            reason_tag = fe.extension if fe.extension else "permissão +x"
            box.setText(f"'{fe.name}' é um arquivo executável ou script ({reason_tag}).")
            box.setInformativeText(
                "Por segurança, o DiskView não executa binários automaticamente no duplo clique.\n"
                "O que você deseja fazer?"
            )
            btn_dir = box.addButton("[ Abrir Pasta ]", QMessageBox.AcceptRole)
            btn_sys = box.addButton("[ Abrir com Sistema ]", QMessageBox.ActionRole)
            box.addButton("[ Cancelar ]", QMessageBox.RejectRole)
            box.setDefaultButton(btn_dir)
            box.exec_()
            clicked = box.clickedButton()
            if clicked == btn_dir:
                self._xdg_open(fe.directory)
            elif clicked == btn_sys:
                self._xdg_open(fe.path)
            return

        self._xdg_open(fe.path)

    def _xdg_open(self, path: str) -> None:
        opener = shutil.which("xdg-open")
        if not opener:
            QMessageBox.warning(self, "Aviso", "Comando 'xdg-open' não encontrado no sistema.")
            return
        try:
            subprocess.Popen(
                [opener, path],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                start_new_session=True,
            )
            self.append_log(f"xdg-open -> {path}")
        except OSError as exc:
            self.append_log(f"xdg-open erro -> {exc}")

    def _on_file_double_clicked(self, view: QAbstractItemView, index: QModelIndex) -> None:
        if not index.isValid():
            return
        if isinstance(view, QTableView) and index.column() == 0:
            return
        model = view.model()
        if isinstance(model, FileTableModel):
            fe = model.entry_at(index.row())
            if fe is not None:
                self._safe_open_file(fe)

    def _open_selected_file(self) -> None:
        entries = self._get_selected_entries()
        if len(entries) == 1:
            self._safe_open_file(entries[0])

    def _open_selected_parent_dir(self) -> None:
        entries = self._get_selected_entries()
        if len(entries) == 1:
            self._xdg_open(entries[0].directory)

    def _get_selected_folder_from_tab(self) -> Optional[FolderStats]:
        sel = self.folders_table.selectionModel()
        if sel is None:
            return None
        rows = sel.selectedRows()
        if not rows:
            return None
        return self.folders_model.folder_at(rows[0].row())

    def _open_selected_folder_from_tab(self) -> None:
        fld = self._get_selected_folder_from_tab()
        if fld:
            self._xdg_open(fld.path)

    def _scan_selected_folder(self) -> None:
        fld = self._get_selected_folder_from_tab()
        if not fld or not os.path.isdir(fld.path):
            return
        self._custom_scope_path = fld.path
        self.scope_combo.blockSignals(True)
        self.scope_combo.insertItem(0, f"Pasta ({fld.path})", fld.path)
        self.scope_combo.setCurrentIndex(0)
        self.scope_combo.blockSignals(False)
        self.start_scan()

    # ------------------------------------------------------------------
    # Exclusão Segura (executada em QThread — nunca trava a GUI!)
    # ------------------------------------------------------------------
    def _delete_selected_to_trash(self) -> None:
        entries = self._get_selected_entries()
        if entries:
            self._execute_trash(entries)

    def _delete_selected_permanently(self) -> None:
        entries = self._get_selected_entries()
        if entries:
            self._execute_permanent_delete(entries)

    def _execute_trash(self, entries: List[FileEntry]) -> None:
        if self._worker_running(self._delete_worker):
            return
        dlg = ConfirmTrashDialog(entries, self)
        if dlg.exec_() != ConfirmTrashDialog.Accepted:
            return
        self._start_delete_worker(entries, mode="trash", use_shred=False)

    def _execute_permanent_delete(self, entries: List[FileEntry]) -> None:
        if self._worker_running(self._delete_worker):
            return
        is_rota = self.selected_disk.is_rotational if self.selected_disk else None
        is_enc = self.selected_volume.is_encrypted if self.selected_volume else False
        dlg = ConfirmPermanentDeleteDialog(
            entries,
            is_rotational=is_rota,
            is_encrypted=is_enc,
            parent=self,
        )
        if dlg.exec_() != ConfirmPermanentDeleteDialog.Accepted:
            return
        self._start_delete_worker(entries, mode="permanent", use_shred=dlg.use_shred)

    def _start_delete_worker(self, entries: List[FileEntry], mode: str, use_shred: bool) -> None:
        self.scan_progress.setVisible(True)
        self.scan_status_label.setText(f"Processando exclusão segura de {len(entries)} arquivo(s)...")

        redact = bool(self.selected_volume and self.selected_volume.is_encrypted)
        worker = DeleteWorker(entries, mode=mode, use_shred=use_shred, redact_audit=redact)
        worker.progress.connect(
            lambda idx, tot, name: self.scan_status_label.setText(
                f"Removendo ({idx}/{tot}): {name}"
            )
        )
        worker.finished_delete.connect(self._on_delete_finished)
        self._delete_worker = worker
        self._track_worker(worker)
        self._update_selection_summary()
        worker.start()

    def _on_delete_finished(self, mode: str, results: List[DeleteResult]) -> None:
        self._delete_worker = None
        self.scan_progress.setVisible(False)

        removed_paths = set()
        errors: List[str] = []
        freed_bytes = 0

        for res in results:
            if res.success:
                removed_paths.add(res.path)
                freed_bytes += res.size_bytes
                self.append_log(f"{res.mode} -> OK ({format_bytes(res.size_bytes)}) {res.path}")
            else:
                errors.append(f"{res.path}\n  ↳ {res.message}")
                self.append_log(f"{res.mode} -> BLOQUEADO/ERRO: {res.path} ({res.message})")

        if removed_paths:
            self._prune_deleted_from_state(removed_paths)
            self._refresh_selected_volume_usage()
            action_lbl = "movido(s) para a Lixeira" if mode == "trash" else "apagado(s) permanentemente"
            self.scan_status_label.setText(
                f"{len(removed_paths)} arquivo(s) {action_lbl} ({format_bytes(freed_bytes)} liberados)."
            )
        else:
            self.scan_status_label.setText("Nenhum arquivo foi removido.")

        self._update_selection_summary()

        if errors:
            title = "Alguns arquivos não foram movidos" if mode == "trash" else "Resultado da Exclusão Permanente"
            QMessageBox.warning(
                self,
                title,
                f"Concluídos: {len(removed_paths)} ({format_bytes(freed_bytes)})\n"
                f"Bloqueados/Erros: {len(errors)}\n\n" + "\n".join(errors[:10]),
            )

    def _prune_deleted_from_state(self, removed_paths: set) -> None:
        if not self.current_scan:
            for p in removed_paths:
                self.thumb_manager.invalidate_path(p)
            return
        res = self.current_scan
        removed_entries: List[FileEntry] = []
        new_total_bytes = 0
        new_total_files = 0
        for cat in res.categories.values():
            kept = []
            for f in cat.files:
                if f.path in removed_paths:
                    removed_entries.append(f)
                    self.thumb_manager.invalidate_path(f.path, mtime=f.mtime, size_bytes=f.size_bytes)
                else:
                    kept.append(f)
            cat.files = kept
            cat.file_count = len(kept)
            cat.total_bytes = sum(f.size_bytes for f in kept)
            new_total_bytes += cat.total_bytes
            new_total_files += cat.file_count

        # B-09: atualiza também os totais de top_folders para manter consistência
        if removed_entries and res.top_folders:
            for fld in res.top_folders:
                pref = fld.path if fld.path.endswith("/") else fld.path + "/"
                for fe in removed_entries:
                    if fe.directory == fld.path or fe.directory.startswith(pref):
                        fld.total_bytes = max(0, fld.total_bytes - fe.size_bytes)
                        fld.file_count = max(0, fld.file_count - 1)
            res.top_folders = [f for f in res.top_folders if f.file_count > 0 or f.total_bytes > 0]
            res.top_folders.sort(key=lambda f: f.total_bytes, reverse=True)

        res.largest_files = [f for f in res.largest_files if f.path not in removed_paths]
        res.total_scanned_bytes = new_total_bytes
        res.total_files = new_total_files
        self._render_scan_views()

    def _refresh_selected_volume_usage(self) -> None:
        vol = self.selected_volume
        if not vol or not vol.is_mounted:
            return
        try:
            st = os.statvfs(vol.mountpoint)
            frsize = st.f_frsize or st.f_bsize
            vol.fs_size = st.f_blocks * frsize
            vol.fs_avail = st.f_bavail * frsize
            vol.fs_used = max(0, vol.fs_size - st.f_bfree * frsize)
            vol.fs_use_pct = (vol.fs_used / vol.fs_size * 100.0) if vol.fs_size > 0 else 0.0
            self._update_disk_header_ui()
        except OSError:
            pass

    def closeEvent(self, event) -> None:  # noqa: N802
        # B-05: não encerra no meio de operação LUKS ou exclusão para evitar inconsistência/crash Qt
        if self._worker_running(self._luks_worker) or self._worker_running(self._delete_worker):
            QMessageBox.information(
                self,
                "Operação em andamento",
                "Aguarde a conclusão da operação de disco/exclusão antes de fechar o DiskView.",
            )
            event.ignore()
            return

        self.thumb_manager.shutdown()
        if self._worker_running(self._scan_worker):
            self._scan_worker.cancel()  # type: ignore[union-attr]
        for w in list(self._active_workers):
            if self._worker_running(w):
                try:
                    w.wait(2500)
                except RuntimeError:
                    pass
        super().closeEvent(event)
