"""Tema visual estilo terminal moderno — limpo, espaçado e com baixo ruído visual."""

from __future__ import annotations

from PyQt5.QtGui import QFont, QFontDatabase

# Paleta carvão fosco + branco/cinza + acentos funcionais sutis
BG_ROOT = "#101216"
BG_PANEL = "#14171d"
BG_SURFACE = "#181c23"
BG_HOVER = "#20252f"
BG_SELECTED = "#1c2838"

BORDER_SUBTLE = "#222731"
BORDER_HAIRLINE = "#1c2028"
BORDER_ACTIVE = "#58a6ff"

TEXT_PRIMARY = "#e6edf3"
TEXT_SECONDARY = "#8b949e"
TEXT_DIM = "#5c6470"

ACCENT_BLUE = "#58a6ff"
ACCENT_CYAN = "#39c5cf"
ACCENT_GREEN = "#3fb950"   # Uso pontual: prompt user@host e status SAUDÁVEL
ACCENT_AMBER = "#d29922"
ACCENT_RED = "#f85149"
ACCENT_PURPLE = "#a371f7"


def get_mono_font(size: int = 10, bold: bool = False) -> QFont:
    """Retorna a melhor fonte monoespaçada disponível no sistema Linux."""
    db = QFontDatabase()
    preferred = [
        "JetBrains Mono",
        "Hack",
        "DejaVu Sans Mono",
        "Liberation Mono",
        "Noto Sans Mono",
        "Ubuntu Mono",
        "Monospace",
    ]
    available = set(db.families())
    chosen = None
    for fam in preferred:
        if fam in available:
            chosen = fam
            break

    if chosen:
        font = QFont(chosen, size)
    else:
        font = QFontDatabase.systemFont(QFontDatabase.FixedFont)
        font.setPointSize(size)

    font.setBold(bold)
    font.setStyleHint(QFont.Monospace)
    return font


def build_stylesheet() -> str:
    return f"""
    QMainWindow, QDialog, QSplitter, QWidget#RightWorkspace, QWidget#WorkspaceContent {{
        background-color: {BG_ROOT};
        color: {TEXT_PRIMARY};
    }}

    QWidget {{
        color: {TEXT_PRIMARY};
        background-color: transparent;
        selection-background-color: {BG_SELECTED};
        selection-color: {TEXT_PRIMARY};
    }}

    QFrame#SidebarPanel {{
        background-color: {BG_PANEL};
        border-right: 1px solid {BORDER_SUBTLE};
    }}

    QFrame#PromptBar {{
        background-color: {BG_PANEL};
        border-bottom: 1px solid {BORDER_SUBTLE};
    }}

    QFrame#Hairline {{
        background-color: {BORDER_SUBTLE};
        border: none;
        max-height: 1px;
        min-height: 1px;
    }}

    QFrame#ActionBar {{
        background-color: {BG_PANEL};
        border-top: 1px solid {BORDER_SUBTLE};
    }}

    QFrame#LogPanel {{
        background-color: #0c0e12;
        border-top: 1px solid {BORDER_SUBTLE};
    }}

    QLabel#SectionHeader {{
        color: {TEXT_DIM};
        font-weight: bold;
        letter-spacing: 1px;
    }}

    QLabel#MutedLabel {{
        color: {TEXT_SECONDARY};
    }}

    QLabel#DimLabel {{
        color: {TEXT_DIM};
    }}

    /* Botões padrão: estilo terminal limpo (sem poluição de bordas fortes) */
    QPushButton {{
        background-color: transparent;
        color: {TEXT_SECONDARY};
        border: 1px solid transparent;
        border-radius: 3px;
        padding: 5px 10px;
    }}

    QPushButton:hover {{
        background-color: {BG_SURFACE};
        border-color: {BORDER_SUBTLE};
        color: {TEXT_PRIMARY};
    }}

    QPushButton:pressed {{
        background-color: {BG_SELECTED};
    }}

    QPushButton:disabled {{
        color: #3e4550;
        background-color: transparent;
        border-color: transparent;
    }}

    QPushButton#SubtleButton {{
        background-color: {BG_SURFACE};
        color: {TEXT_PRIMARY};
        border: 1px solid {BORDER_SUBTLE};
    }}

    QPushButton#SubtleButton:hover {{
        background-color: {BG_HOVER};
        border-color: {ACCENT_BLUE};
        color: #ffffff;
    }}

    QPushButton#PrimaryButton {{
        background-color: #162232;
        border: 1px solid #2b4c73;
        color: {ACCENT_BLUE};
    }}

    QPushButton#PrimaryButton:hover {{
        background-color: #1c2e45;
        border-color: {ACCENT_BLUE};
        color: #ffffff;
    }}

    QPushButton#TrashButton {{
        background-color: #211c12;
        border: 1px solid #594418;
        color: {ACCENT_AMBER};
    }}

    QPushButton#TrashButton:hover {{
        background-color: #2d2414;
        border-color: {ACCENT_AMBER};
        color: #f2cc60;
    }}

    QPushButton#TrashButton:disabled {{
        background-color: transparent;
        border-color: transparent;
        color: #3e4550;
    }}

    QPushButton#DangerButton {{
        background-color: transparent;
        border: 1px solid transparent;
        color: #b85450;
    }}

    QPushButton#DangerButton:hover {{
        background-color: #2c1618;
        border-color: {ACCENT_RED};
        color: #ff7b72;
    }}

    QPushButton#DangerButton:disabled {{
        background-color: transparent;
        border-color: transparent;
        color: #3e4550;
    }}

    QLineEdit, QComboBox {{
        background-color: {BG_PANEL};
        color: {TEXT_PRIMARY};
        border: 1px solid {BORDER_SUBTLE};
        border-radius: 3px;
        padding: 5px 10px;
    }}

    QLineEdit:focus, QComboBox:focus {{
        border-color: {ACCENT_BLUE};
    }}

    QComboBox::drop-down {{
        border: none;
        width: 24px;
    }}

    QComboBox QAbstractItemView {{
        background-color: {BG_PANEL};
        color: {TEXT_PRIMARY};
        border: 1px solid {BORDER_SUBTLE};
        selection-background-color: {BG_SELECTED};
        padding: 4px;
    }}

    /* Abas minimalistas com indicador inferior estilo terminal moderno */
    QTabWidget::pane {{
        border: none;
        border-top: 1px solid {BORDER_SUBTLE};
        background-color: {BG_ROOT};
    }}

    QTabBar::tab {{
        background-color: transparent;
        color: {TEXT_SECONDARY};
        border: none;
        border-bottom: 2px solid transparent;
        padding: 8px 16px;
        margin-right: 6px;
    }}

    QTabBar::tab:hover {{
        color: {TEXT_PRIMARY};
    }}

    QTabBar::tab:selected {{
        color: {TEXT_PRIMARY};
        border-bottom: 2px solid {ACCENT_BLUE};
        font-weight: bold;
    }}

    QTableView, QTableWidget, QListWidget {{
        background-color: {BG_ROOT};
        alternate-background-color: #13161b;
        color: {TEXT_PRIMARY};
        border: none;
        gridline-color: transparent;
        outline: 0;
    }}

    QTreeWidget {{
        background-color: transparent;
        color: {TEXT_PRIMARY};
        border: none;
        outline: 0;
    }}

    QTreeWidget::item {{
        padding: 6px 8px;
        border-radius: 3px;
        margin-bottom: 2px;
    }}

    QTableView::item, QTableWidget::item, QListWidget::item {{
        padding: 6px 10px;
    }}

    QTableView::item:hover, QTableWidget::item:hover, QTreeWidget::item:hover, QListWidget::item:hover {{
        background-color: {BG_HOVER};
    }}

    QTableView::item:selected, QTableWidget::item:selected, QTreeWidget::item:selected, QListWidget::item:selected {{
        background-color: {BG_SELECTED};
        color: #ffffff;
    }}

    QTableView::indicator {{
        width: 14px;
        height: 14px;
        border: 1px solid #48505e;
        border-radius: 2px;
        background-color: {BG_ROOT};
    }}

    QTableView::indicator:hover {{
        border-color: {ACCENT_BLUE};
    }}

    QTableView::indicator:checked {{
        background-color: {ACCENT_BLUE};
        border-color: {ACCENT_BLUE};
    }}

    QHeaderView::section {{
        background-color: {BG_ROOT};
        color: {TEXT_DIM};
        border: none;
        border-bottom: 1px solid {BORDER_SUBTLE};
        padding: 7px 10px;
        font-weight: bold;
    }}

    QHeaderView::section:hover {{
        color: {TEXT_PRIMARY};
    }}

    QPlainTextEdit, QTextEdit {{
        background-color: {BG_PANEL};
        color: {TEXT_SECONDARY};
        border: 1px solid {BORDER_SUBTLE};
        border-radius: 3px;
        padding: 8px;
    }}

    QCheckBox {{
        spacing: 8px;
        color: {TEXT_PRIMARY};
    }}

    QCheckBox::indicator {{
        width: 15px;
        height: 15px;
        border: 1px solid {BORDER_SUBTLE};
        background-color: {BG_ROOT};
        border-radius: 2px;
    }}

    QCheckBox::indicator:checked {{
        background-color: {ACCENT_BLUE};
        border-color: {ACCENT_BLUE};
    }}

    QProgressBar {{
        background-color: {BG_SURFACE};
        border: none;
        border-radius: 2px;
        height: 4px;
    }}

    QProgressBar::chunk {{
        background-color: {ACCENT_BLUE};
        border-radius: 2px;
    }}

    QSplitter::handle {{
        background-color: {BORDER_SUBTLE};
        width: 1px;
        height: 1px;
    }}

    QScrollBar:vertical {{
        background-color: transparent;
        width: 8px;
        margin: 2px 0;
    }}

    QScrollBar::handle:vertical {{
        background-color: #272d38;
        min-height: 28px;
        border-radius: 4px;
    }}

    QScrollBar::handle:vertical:hover {{
        background-color: #3d4656;
    }}

    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0;
    }}

    QScrollBar:horizontal {{
        background-color: transparent;
        height: 8px;
        margin: 0 2px;
    }}

    QScrollBar::handle:horizontal {{
        background-color: #272d38;
        min-width: 28px;
        border-radius: 4px;
    }}

    QScrollBar::handle:horizontal:hover {{
        background-color: #3d4656;
    }}

    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
        width: 0;
    }}

    QMenu {{
        background-color: {BG_PANEL};
        color: {TEXT_PRIMARY};
        border: 1px solid {BORDER_SUBTLE};
        border-radius: 4px;
        padding: 6px;
    }}

    QMenu::item {{
        padding: 7px 20px;
        border-radius: 3px;
    }}

    QMenu::item:selected {{
        background-color: {BG_SELECTED};
        color: #ffffff;
    }}

    QToolTip {{
        background-color: {BG_SURFACE};
        color: {TEXT_PRIMARY};
        border: 1px solid {BORDER_SUBTLE};
        padding: 6px 10px;
    }}
    """
