"""Widgets customizados estilo terminal (barra Android, cards, diálogos seguros)."""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from PyQt5.QtCore import Qt, QRectF, pyqtSignal
from PyQt5.QtGui import QColor, QMouseEvent, QPainter, QPen
from PyQt5.QtWidgets import (
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QToolTip,
    QVBoxLayout,
    QWidget,
)

from core.models import CATEGORY_META, CATEGORY_ORDER, CategoryStats, FileEntry, format_bytes
from ui.theme import (
    ACCENT_AMBER,
    ACCENT_BLUE,
    ACCENT_RED,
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


class StorageBarWidget(QWidget):
    """Barra segmentada estilo Android — fina, limpa e clicável por categoria."""

    categoryClicked = pyqtSignal(str)

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setMinimumHeight(14)
        self.setMaximumHeight(14)
        self.setMouseTracking(True)
        self.setCursor(Qt.PointingHandCursor)

        self._categories: Dict[str, CategoryStats] = {}
        self._total_reference: int = 0
        self._segments: List[Tuple[QRectF, str, str, int, int, float]] = []
        self._active_category: Optional[str] = None
        self._hover_key: Optional[str] = None

    def set_data(
        self,
        categories: Dict[str, CategoryStats],
        total_reference_bytes: Optional[int] = None,
    ) -> None:
        self._categories = categories or {}
        scanned = sum(c.total_bytes for c in self._categories.values())
        self._total_reference = max(scanned, total_reference_bytes or 0)
        self.update()

    def set_active_category(self, key: Optional[str]) -> None:
        self._active_category = key
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing, True)

        rect = self.rect().adjusted(0, 2, 0, -2)
        painter.fillRect(rect, QColor("#1a1e26"))

        self._segments = []
        total = self._total_reference
        if total > 0 and self._categories:
            x = float(rect.left())
            width = float(rect.width())
            non_empty = [
                self._categories[k]
                for k in CATEGORY_ORDER
                if k in self._categories and self._categories[k].total_bytes > 0
            ]
            for cat in non_empty:
                frac = cat.total_bytes / total
                seg_w = max(4.0, width * frac)
                if x + seg_w > rect.right():
                    seg_w = max(0.0, rect.right() - x)
                if seg_w <= 0:
                    continue

                seg_rect = QRectF(x, rect.top(), seg_w, rect.height())
                color = QColor(cat.color)
                if self._hover_key == cat.key or self._active_category == cat.key:
                    color = color.lighter(120)
                elif self._active_category and self._active_category != cat.key:
                    color.setAlpha(195)
                painter.fillRect(seg_rect, color)

                # Espaçamento limpo de 2px entre segmentos
                painter.setPen(QPen(QColor(BG_ROOT), 2))
                painter.drawLine(int(x + seg_w), rect.top(), int(x + seg_w), rect.bottom())

                self._segments.append(
                    (seg_rect, cat.key, cat.label, cat.total_bytes, cat.file_count, frac * 100.0)
                )
                x += seg_w

        painter.end()

    def mouseMoveEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        pos = event.pos()
        found = None
        for seg_rect, key, label, size_b, count, pct in self._segments:
            if seg_rect.contains(pos):
                found = key
                tip = f"{label}: {format_bytes(size_b)} ({pct:.1f}%) · {count:,} arq(s)".replace(",", ".")
                QToolTip.showText(event.globalPos(), tip, self)
                break
        if found != self._hover_key:
            self._hover_key = found
            self.update()
        if not found:
            QToolTip.hideText()

    def leaveEvent(self, event) -> None:  # noqa: N802
        self._hover_key = None
        self.update()

    def mousePressEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        if event.button() == Qt.LeftButton:
            pos = event.pos()
            for seg_rect, key, *_ in self._segments:
                if seg_rect.contains(pos):
                    self.categoryClicked.emit(key)
                    return


class CategoryCard(QFrame):
    """Bloco minimalista clicável por categoria — sem ruído de bordas pesadas."""

    clicked = pyqtSignal(str)

    def __init__(self, key: str, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.key = key
        meta = CATEGORY_META[key]
        self.accent_color = meta["color"]
        self._active = False

        self.setCursor(Qt.PointingHandCursor)
        self.setFrameShape(QFrame.StyledPanel)
        self.setToolTip(meta["desc"])

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 8, 12, 8)
        layout.setSpacing(4)

        top_row = QHBoxLayout()
        top_row.setSpacing(6)
        self.dot_label = QLabel("●")
        self.dot_label.setFont(get_mono_font(8))
        self.dot_label.setStyleSheet(f"color: {self.accent_color}; background: transparent;")

        self.name_label = QLabel(meta["label"])
        self.name_label.setFont(get_mono_font(9))
        self.name_label.setStyleSheet(f"color: {TEXT_SECONDARY}; background: transparent;")

        top_row.addWidget(self.dot_label)
        top_row.addWidget(self.name_label, 1)
        layout.addLayout(top_row)

        bottom_row = QHBoxLayout()
        bottom_row.setSpacing(6)
        self.size_label = QLabel("0 B")
        self.size_label.setFont(get_mono_font(10, bold=True))
        self.size_label.setStyleSheet(f"color: {TEXT_PRIMARY}; background: transparent;")

        self.count_label = QLabel("0")
        self.count_label.setFont(get_mono_font(8))
        self.count_label.setStyleSheet(f"color: {TEXT_DIM}; background: transparent;")
        self.count_label.setAlignment(Qt.AlignRight | Qt.AlignVCenter)

        bottom_row.addWidget(self.size_label)
        bottom_row.addWidget(self.count_label, 1)
        layout.addLayout(bottom_row)

        self._apply_style()

    def update_stats(self, size_bytes: int, file_count: int) -> None:
        self.size_label.setText(format_bytes(size_bytes))
        self.count_label.setText(f"{file_count:,}".replace(",", "."))

    def set_active(self, active: bool) -> None:
        if self._active != active:
            self._active = active
            self._apply_style()

    def _apply_style(self) -> None:
        bg = BG_SELECTED if self._active else BG_PANEL
        border = self.accent_color if self._active else "transparent"
        name_color = TEXT_PRIMARY if self._active else TEXT_SECONDARY
        self.name_label.setStyleSheet(f"color: {name_color}; background: transparent;")
        self.setStyleSheet(
            f"""
            CategoryCard {{
                background-color: {bg};
                border: 1px solid {border};
                border-radius: 4px;
            }}
            CategoryCard:hover {{
                background-color: {BG_HOVER};
                border: 1px solid {BORDER_SUBTLE};
            }}
            """
        )

    def mousePressEvent(self, event: QMouseEvent) -> None:  # noqa: N802
        if event.button() == Qt.LeftButton:
            self.clicked.emit(self.key)
        super().mousePressEvent(event)


class ConfirmTrashDialog(QDialog):
    """Confirmação clara para envio de arquivos à Lixeira nativa (`gio trash`)."""

    def __init__(self, files: List[FileEntry], parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Confirmar envio para a Lixeira")
        self.setMinimumWidth(620)
        self.setFont(get_mono_font(9))

        total_bytes = sum(f.size_bytes for f in files)
        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        title = QLabel(f"┌─ ENVIAR {len(files)} ARQUIVO(S) PARA A LIXEIRA ({format_bytes(total_bytes)})")
        title.setFont(get_mono_font(10, bold=True))
        title.setStyleSheet(f"color: {ACCENT_AMBER};")
        layout.addWidget(title)

        info = QLabel(
            "Os arquivos abaixo serão movidos para a Lixeira do Linux usando `gio trash`.\n"
            "Esta ação é REVERSÍVEL: você poderá restaurá-los pela Lixeira do sistema."
        )
        info.setStyleSheet(f"color: {TEXT_SECONDARY};")
        info.setWordWrap(True)
        layout.addWidget(info)

        preview = QPlainTextEdit()
        preview.setReadOnly(True)
        preview.setFont(get_mono_font(9))
        preview.setMaximumHeight(190)
        lines = [f"{format_bytes(f.size_bytes):>10}  {f.path}" for f in files[:200]]
        if len(files) > 200:
            lines.append(f"... e mais {len(files) - 200} arquivo(s).")
        preview.setPlainText("\n".join(lines))
        layout.addWidget(preview)

        btns = QHBoxLayout()
        btns.addStretch()

        cancel_btn = QPushButton("[ Cancelar ]")
        cancel_btn.setDefault(True)
        cancel_btn.clicked.connect(self.reject)

        confirm_btn = QPushButton("[ Enviar para Lixeira ]")
        confirm_btn.setObjectName("TrashButton")
        confirm_btn.clicked.connect(self.accept)

        btns.addWidget(cancel_btn)
        btns.addWidget(confirm_btn)
        layout.addLayout(btns)


class ConfirmPermanentDeleteDialog(QDialog):
    """Diálogo de dupla confirmação para exclusão permanente / shred."""

    def __init__(
        self,
        files: List[FileEntry],
        *,
        is_rotational: Optional[bool],
        is_encrypted: bool,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Exclusão Permanente — Confirmação Dupla")
        self.setMinimumWidth(650)
        self.setFont(get_mono_font(9))

        total_bytes = sum(f.size_bytes for f in files)
        layout = QVBoxLayout(self)
        layout.setSpacing(10)

        banner = QLabel(
            f"┌─ ATENÇÃO: EXCLUSÃO PERMANENTE DE {len(files)} ARQUIVO(S) ({format_bytes(total_bytes)})"
        )
        banner.setFont(get_mono_font(10, bold=True))
        banner.setStyleSheet(f"color: {ACCENT_RED};")
        layout.addWidget(banner)

        warn = QLabel(
            "Os arquivos NÃO irão para a Lixeira e NÃO poderão ser recuperados depois.\n"
            "Pastas críticas do sistema continuam bloqueadas automaticamente."
        )
        warn.setStyleSheet(f"color: {TEXT_PRIMARY};")
        warn.setWordWrap(True)
        layout.addWidget(warn)

        preview = QPlainTextEdit()
        preview.setReadOnly(True)
        preview.setFont(get_mono_font(9))
        preview.setMaximumHeight(165)
        lines = [f"{format_bytes(f.size_bytes):>10}  {f.path}" for f in files[:200]]
        if len(files) > 200:
            lines.append(f"... e mais {len(files) - 200} arquivo(s).")
        preview.setPlainText("\n".join(lines))
        layout.addWidget(preview)

        # Opção shred com aviso inteligente SSD vs HDD
        self.shred_checkbox = QCheckBox("Sobrescrever conteúdo antes de apagar (shred -u -n 1 -z)")
        self.shred_checkbox.setFont(get_mono_font(9))
        layout.addWidget(self.shred_checkbox)

        if is_rotational is False:
            self.shred_checkbox.setChecked(False)
            media_msg = (
                "Nota técnica (SSD/NVMe): devido a wear-leveling, TRIM e sistemas copy-on-write "
                "(btrfs/ZFS/F2FS), `shred` NÃO garante apagamento físico dos blocos e gera escrita extra."
            )
            if is_encrypted:
                media_msg += " Como este volume usa criptografia LUKS, a proteção real vem da criptografia do disco."
        elif is_rotational is True:
            self.shred_checkbox.setChecked(True)
            media_msg = (
                "Nota técnica (HDD): sobrescreve o arquivo (com O_NOFOLLOW + fsync) antes de remover. "
                "Atenção: em sistemas copy-on-write (btrfs/ZFS/F2FS) ou ext4 com data=journal, "
                "cópias antigas de blocos podem persistir; criptografia LUKS é a proteção recomendada."
            )
        else:
            self.shred_checkbox.setChecked(False)
            media_msg = (
                "Nota técnica: sobrescrita não é confiável em SSDs nem em sistemas copy-on-write (btrfs/ZFS/F2FS)."
            )

        media_label = QLabel(media_msg)
        media_label.setWordWrap(True)
        media_label.setStyleSheet(f"color: {TEXT_SECONDARY}; padding-left: 18px;")
        layout.addWidget(media_label)

        # Dupla confirmação por palavra-chave
        confirm_row = QHBoxLayout()
        confirm_lbl = QLabel("Digite APAGAR para confirmar:")
        confirm_lbl.setStyleSheet(f"color: {ACCENT_AMBER}; font-weight: bold;")
        self.confirm_input = QLineEdit()
        self.confirm_input.setPlaceholderText("APAGAR")
        self.confirm_input.setFont(get_mono_font(10, bold=True))
        confirm_row.addWidget(confirm_lbl)
        confirm_row.addWidget(self.confirm_input, 1)
        layout.addLayout(confirm_row)

        btns = QHBoxLayout()
        btns.addStretch()

        cancel_btn = QPushButton("[ Cancelar ]")
        cancel_btn.setDefault(True)
        cancel_btn.clicked.connect(self.reject)

        self.delete_btn = QPushButton("[ Apagar Permanentemente ]")
        self.delete_btn.setObjectName("DangerButton")
        self.delete_btn.setEnabled(False)
        self.delete_btn.clicked.connect(self.accept)

        self.confirm_input.textChanged.connect(
            lambda txt: self.delete_btn.setEnabled(txt.strip() == "APAGAR")
        )

        btns.addWidget(cancel_btn)
        btns.addWidget(self.delete_btn)
        layout.addLayout(btns)

    @property
    def use_shred(self) -> bool:
        return self.shred_checkbox.isChecked()


class HelpDialog(QDialog):
    """Guia rápido em estética de terminal."""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Ajuda — DiskView")
        self.setMinimumSize(600, 440)
        self.setFont(get_mono_font(9))

        layout = QVBoxLayout(self)
        text = QPlainTextEdit()
        text.setReadOnly(True)
        text.setFont(get_mono_font(9))
        text.setPlainText(
            "┌─ DISKVIEW — VISUALIZADOR DE DISCOS & ARMAZENAMENTO LINUX\n"
            "│\n"
            "├─ CONTROLE TOTAL PELO MOUSE\n"
            "│  • Clique em qualquer disco ou volume no painel esquerdo para inspecioná-lo.\n"
            "│  • Clique nos blocos da barra colorida ou nos cards [IMG], [VID], [AUD]...\n"
            "│    para filtrar arquivos por categoria (como no Android).\n"
            "│  • Clique nos cabeçalhos das colunas para ordenar por Tamanho, Nome ou Data.\n"
            "│  • Clique com o botão direito em qualquer arquivo para menu de contexto.\n"
            "│  • Duplo clique abre o arquivo ou pasta no aplicativo padrão do Linux.\n"
            "│\n"
            "├─ SAÚDE DO DISCO (SMART)\n"
            "│  • Consulta automática sem senha via UDisks2/sysfs ao selecionar um disco.\n"
            "│  • Clique em [ Saúde SMART ] para relatório completo via `pkexec smartctl`\n"
            "│    (pede sua senha na janela nativa do sistema apenas quando solicitado).\n"
            "│\n"
            "├─ SEGURANÇA AO APAGAR\n"
            "│  • Padrão: [ Enviar p/ Lixeira ] usa `gio trash` (reversível na Lixeira).\n"
            "│  • Avançado: [ Excluir Permanente… ] exige digitar APAGAR e alerta sobre SSD.\n"
            "│  • Proteção rígida: bloqueia /etc, /usr, /boot, /var, /bin, /home, pontos\n"
            "│    de montagem e links simbólicos apontando para áreas do sistema.\n"
            "│  • Log de auditoria salvo em: ~/.local/state/diskview/audit.log\n"
            "│\n"
            "└─ ATALHOS OPCIONAIS: F5 (Atualizar) · Ctrl+F (Filtrar) · Esc (Limpar busca)\n"
        )
        layout.addWidget(text)

        close_btn = QPushButton("[ Fechar ]")
        close_btn.clicked.connect(self.accept)
        row = QHBoxLayout()
        row.addStretch()
        row.addWidget(close_btn)
        layout.addLayout(row)


class UnlockLuksDialog(QDialog):
    """Diálogo seguro para digitar a senha LUKS e montar o disco."""

    def __init__(
        self,
        *,
        device: str,
        model: str,
        size_text: str,
        mapper_name: str,
        mount_preview: str,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Abrir e Montar Volume LUKS")
        self.setMinimumWidth(520)
        self.setFont(get_mono_font(9))

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        title = QLabel(f"Abrir e montar volume criptografado ({device})")
        title.setFont(get_mono_font(10, bold=True))
        title.setStyleSheet(f"color: {ACCENT_BLUE};")
        layout.addWidget(title)

        details = QLabel(
            f"Disco     : {model} ({size_text})\n"
            f"Mapper    : /dev/mapper/{mapper_name}\n"
            f"Montagem  : {mount_preview}"
        )
        details.setFont(get_mono_font(9))
        details.setStyleSheet(
            f"background-color: {BG_PANEL}; border: 1px solid {BORDER_SUBTLE}; "
            f"border-radius: 3px; padding: 10px; color: {TEXT_SECONDARY};"
        )
        layout.addWidget(details)

        pwd_lbl = QLabel("Senha de descriptografia (LUKS):")
        pwd_lbl.setStyleSheet(f"color: {TEXT_PRIMARY};")
        layout.addWidget(pwd_lbl)

        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.setPlaceholderText("Digite a senha do volume LUKS…")
        self.password_input.setFont(get_mono_font(10))
        layout.addWidget(self.password_input)

        self.show_pwd_cb = QCheckBox("Mostrar senha")
        self.show_pwd_cb.toggled.connect(
            lambda checked: self.password_input.setEchoMode(
                QLineEdit.Normal if checked else QLineEdit.Password
            )
        )
        layout.addWidget(self.show_pwd_cb)

        note = QLabel(
            "A senha vai direto ao cryptsetup via pipe seguro (nunca gravada em disco). "
            "Em seguida o sistema pedirá sua senha administrativa (pkexec)."
        )
        note.setWordWrap(True)
        note.setFont(get_mono_font(8))
        note.setStyleSheet(f"color: {TEXT_DIM};")
        layout.addWidget(note)

        btns = QHBoxLayout()
        btns.addStretch()

        cancel_btn = QPushButton("Cancelar")
        cancel_btn.clicked.connect(self.reject)

        self.confirm_btn = QPushButton("Abrir e Montar")
        self.confirm_btn.setObjectName("PrimaryButton")
        self.confirm_btn.setDefault(True)
        self.confirm_btn.setEnabled(False)
        self.confirm_btn.clicked.connect(self.accept)

        self.password_input.textChanged.connect(
            lambda txt: self.confirm_btn.setEnabled(len(txt) > 0)
        )

        btns.addWidget(cancel_btn)
        btns.addWidget(self.confirm_btn)
        layout.addLayout(btns)
        self.password_input.setFocus()

    @property
    def passphrase(self) -> str:
        return self.password_input.text()


class ConfirmUnmountLuksDialog(QDialog):
    """Confirmação clara para sincronizar, desmontar e fechar volume LUKS com segurança."""

    def __init__(
        self,
        *,
        device: str,
        model: str,
        mapper_name: str,
        mountpoint: str,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Desmontar e Fechar LUKS")
        self.setMinimumWidth(520)
        self.setFont(get_mono_font(9))

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        action_title = "Desmontar e fechar volume LUKS" if mountpoint else "Fechar volume LUKS"
        title = QLabel(f"{action_title} ({mapper_name})")
        title.setFont(get_mono_font(10, bold=True))
        title.setStyleSheet(f"color: {ACCENT_AMBER};")
        layout.addWidget(title)

        details = QLabel(
            f"Disco     : {device} — {model}\n"
            f"Mapper    : /dev/mapper/{mapper_name}\n"
            f"Montagem  : {mountpoint or 'Não montado'}"
        )
        details.setFont(get_mono_font(9))
        details.setStyleSheet(
            f"background-color: {BG_PANEL}; border: 1px solid {BORDER_SUBTLE}; "
            f"border-radius: 3px; padding: 10px; color: {TEXT_SECONDARY};"
        )
        layout.addWidget(details)

        steps_lbl = QLabel(
            "Sequência segura contra corrupção:\n"
            "  1. Verifica se algum aplicativo está usando arquivos no disco\n"
            "  2. Sincroniza todos os buffers pendentes no disco (sync)\n"
            "  3. Desmonta normalmente (nunca força desmontagem se estiver ocupado)\n"
            "  4. Fecha o contêiner criptografado (cryptsetup close)"
        )
        steps_lbl.setWordWrap(True)
        steps_lbl.setFont(get_mono_font(8))
        steps_lbl.setStyleSheet(f"color: {TEXT_SECONDARY};")
        layout.addWidget(steps_lbl)

        btns = QHBoxLayout()
        btns.addStretch()

        cancel_btn = QPushButton("Cancelar")
        cancel_btn.setDefault(True)
        cancel_btn.clicked.connect(self.reject)

        confirm_btn = QPushButton("Desmontar e Fechar" if mountpoint else "Fechar LUKS")
        confirm_btn.setObjectName("TrashButton")
        confirm_btn.clicked.connect(self.accept)

        btns.addWidget(cancel_btn)
        btns.addWidget(confirm_btn)
        layout.addLayout(btns)
