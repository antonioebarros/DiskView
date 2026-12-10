"""Grade virtualizada de miniaturas (QListView + QStyledItemDelegate) em estética de terminal."""

from __future__ import annotations

import os
from typing import Optional

from PyQt5.QtCore import QEvent, QModelIndex, QPoint, QRect, QSize, Qt, QTimer
from PyQt5.QtGui import QColor, QFontMetrics, QPainter, QPainterPath, QPen
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QListView,
    QStyle,
    QStyleOptionViewItem,
    QStyledItemDelegate,
    QWidget,
)

from core.models import CATEGORY_META, FileEntry, format_bytes
from core.thumbnails import ThumbnailManager
from ui.table_models import FileTableModel
from ui.theme import (
    ACCENT_BLUE,
    BG_HOVER,
    BG_PANEL,
    BG_ROOT,
    BG_SELECTED,
    BORDER_SUBTLE,
    TEXT_DIM,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    get_mono_font,
)

CARD_W = 196
CARD_H = 176
PREVIEW_H = 114


class ThumbnailDelegate(QStyledItemDelegate):
    """Desenha cada imagem/vídeo como card minimalista de terminal com checkbox e tamanho."""

    def __init__(self, thumb_manager: ThumbnailManager, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._thumbs = thumb_manager
        self._font_name = get_mono_font(8, bold=True)
        self._font_meta = get_mono_font(8)
        self._font_badge = get_mono_font(8, bold=True)
        self._font_placeholder = get_mono_font(9, bold=True)

    def sizeHint(self, option: QStyleOptionViewItem, index: QModelIndex) -> QSize:  # noqa: N802
        return QSize(CARD_W, CARD_H)

    @staticmethod
    def _checkbox_rect(card_rect: QRect) -> QRect:
        return QRect(card_rect.left() + 10, card_rect.top() + 10, 16, 16)

    @staticmethod
    def _checkbox_hit_rect(card_rect: QRect) -> QRect:
        return QRect(card_rect.left() + 4, card_rect.top() + 4, 28, 28)

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        fe = index.data(Qt.UserRole)
        if not isinstance(fe, FileEntry):
            return

        model = index.model()
        checked = isinstance(model, FileTableModel) and model.is_checked(fe.path)
        selected = bool(option.state & QStyle.State_Selected)
        hovered = bool(option.state & QStyle.State_MouseOver)

        painter.save()
        painter.setRenderHint(QPainter.Antialiasing, True)
        painter.setRenderHint(QPainter.SmoothPixmapTransform, True)

        card_rect = option.rect.adjusted(2, 2, -2, -2)

        # Fundo e borda do card
        if selected or checked:
            bg_color = QColor(BG_SELECTED)
            border_color = QColor(ACCENT_BLUE)
        elif hovered:
            bg_color = QColor(BG_HOVER)
            border_color = QColor("#364152")
        else:
            bg_color = QColor(BG_PANEL)
            border_color = QColor(BORDER_SUBTLE)

        card_path = QPainterPath()
        card_path.addRoundedRect(
            card_rect.left(), card_rect.top(), card_rect.width(), card_rect.height(), 4.0, 4.0
        )
        painter.fillPath(card_path, bg_color)
        painter.setPen(QPen(border_color, 1))
        painter.drawPath(card_path)

        # Área da miniatura (topo do card)
        preview_rect = QRect(
            card_rect.left() + 6,
            card_rect.top() + 6,
            card_rect.width() - 12,
            PREVIEW_H,
        )
        painter.fillRect(preview_rect, QColor("#0b0d11"))

        pix, loading = self._thumbs.get_pixmap(fe.path, fe.category)
        cat_meta = CATEGORY_META.get(fe.category, CATEGORY_META["other"])
        accent = QColor(cat_meta["color"])

        if pix is not None and not pix.isNull():
            scaled = pix.scaled(
                preview_rect.size(),
                Qt.KeepAspectRatio,
                Qt.SmoothTransformation,
            )
            px = preview_rect.left() + (preview_rect.width() - scaled.width()) // 2
            py = preview_rect.top() + (preview_rect.height() - scaled.height()) // 2
            painter.drawPixmap(px, py, scaled)
        else:
            painter.setFont(self._font_placeholder)
            painter.setPen(QColor(TEXT_DIM if loading else "#47505e"))
            tag_txt = "…" if loading else f"[{cat_meta['tag']}]"
            painter.drawText(preview_rect, Qt.AlignCenter, tag_txt)

        # Selo discreto de vídeo (canto inferior esquerdo da prévia)
        if fe.category == "videos":
            vid_badge = QRect(preview_rect.left() + 6, preview_rect.bottom() - 22, 46, 18)
            painter.fillRect(vid_badge, QColor(12, 14, 18, 210))
            painter.setFont(self._font_badge)
            painter.setPen(accent)
            painter.drawText(vid_badge, Qt.AlignCenter, "▶ VID")

        # Selo de tamanho (canto superior direito da prévia)
        size_txt = format_bytes(fe.size_bytes)
        fm_badge = QFontMetrics(self._font_badge)
        badge_w = fm_badge.horizontalAdvance(size_txt) + 12
        size_badge = QRect(preview_rect.right() - badge_w - 4, preview_rect.top() + 4, badge_w, 18)
        painter.fillRect(size_badge, QColor(12, 14, 18, 215))
        painter.setFont(self._font_badge)
        painter.setPen(accent)
        painter.drawText(size_badge, Qt.AlignCenter, size_txt)

        # Checkbox clicável (canto superior esquerdo)
        cb_rect = self._checkbox_rect(card_rect)
        painter.fillRect(cb_rect, QColor(ACCENT_BLUE if checked else BG_ROOT))
        painter.setPen(QPen(QColor(ACCENT_BLUE if (checked or hovered) else "#586273"), 1))
        painter.drawRect(cb_rect)
        if checked:
            painter.setPen(QPen(QColor("#ffffff"), 2))
            painter.drawLine(cb_rect.left() + 3, cb_rect.top() + 8, cb_rect.left() + 6, cb_rect.bottom() - 4)
            painter.drawLine(cb_rect.left() + 6, cb_rect.bottom() - 4, cb_rect.right() - 3, cb_rect.top() + 4)

        # Nome do arquivo + pasta pai (rodapé do card)
        text_left = card_rect.left() + 8
        text_w = card_rect.width() - 16

        name_rect = QRect(text_left, preview_rect.bottom() + 8, text_w, 18)
        painter.setFont(self._font_name)
        painter.setPen(QColor(TEXT_PRIMARY))
        elided_name = QFontMetrics(self._font_name).elidedText(fe.name, Qt.ElideMiddle, text_w)
        painter.drawText(name_rect, Qt.AlignLeft | Qt.AlignVCenter, elided_name)

        folder_name = os.path.basename(fe.directory) or fe.directory
        meta_rect = QRect(text_left, name_rect.bottom() + 3, text_w, 16)
        painter.setFont(self._font_meta)
        painter.setPen(QColor(TEXT_SECONDARY))
        elided_dir = QFontMetrics(self._font_meta).elidedText(folder_name, Qt.ElideRight, text_w)
        painter.drawText(meta_rect, Qt.AlignLeft | Qt.AlignVCenter, elided_dir)

        painter.restore()

    def editorEvent(  # noqa: N802
        self,
        event: QEvent,
        model,
        option: QStyleOptionViewItem,
        index: QModelIndex,
    ) -> bool:
        if (
            event.type() == QEvent.MouseButtonRelease
            and hasattr(event, "button")
            and event.button() == Qt.LeftButton
            and isinstance(model, FileTableModel)
        ):
            card_rect = option.rect.adjusted(2, 2, -2, -2)
            pos: QPoint = event.pos()
            if self._checkbox_hit_rect(card_rect).contains(pos):
                model.toggle_checked(index.row())
                return True
        return super().editorEvent(event, model, option, index)


class ThumbnailListView(QListView):
    """QListView virtualizado em grade (IconMode) com reflow automático e rolagem suave."""

    def __init__(self, model: FileTableModel, thumb_manager: ThumbnailManager, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setModel(model)
        self.setModelColumn(0)
        self.setViewMode(QListView.IconMode)
        self.setResizeMode(QListView.Adjust)
        self.setMovement(QListView.Static)
        self.setFlow(QListView.LeftToRight)
        self.setWrapping(True)
        self.setUniformItemSizes(True)
        self.setLayoutMode(QListView.Batched)
        self.setSpacing(10)
        self.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.setMouseTracking(True)
        self.setFrameShape(QListView.NoFrame)
        self.setStyleSheet(f"QListView {{ background-color: {BG_ROOT}; border: none; padding: 6px; }}")

        self._delegate = ThumbnailDelegate(thumb_manager, self)
        self.setItemDelegate(self._delegate)
        self._repaint_timer = QTimer(self)
        self._repaint_timer.setSingleShot(True)
        self._repaint_timer.setInterval(30)
        self._repaint_timer.timeout.connect(self.viewport().update)
        thumb_manager.thumbnailReady.connect(self._schedule_repaint)

    def _schedule_repaint(self, _path: str) -> None:
        if self.isVisible() and not self._repaint_timer.isActive():
            self._repaint_timer.start()
