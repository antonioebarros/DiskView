"""Estruturas de dados e utilitários de formatação do DiskView."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


CATEGORY_META: Dict[str, Dict[str, str]] = {
    "images": {
        "label": "Imagens",
        "tag": "IMG",
        "color": "#58a6ff",
        "desc": "Fotos, capturas de tela, vetores e ilustrações",
    },
    "videos": {
        "label": "Vídeos",
        "tag": "VID",
        "color": "#a371f7",
        "desc": "Filmes, gravações, clipes e animações",
    },
    "audio": {
        "label": "Áudio / Músicas",
        "tag": "AUD",
        "color": "#d29922",
        "desc": "Músicas, podcasts, gravações de voz e trilhas",
    },
    "documents": {
        "label": "Documentos",
        "tag": "DOC",
        "color": "#39c5cf",
        "desc": "PDFs, planilhas, textos, apresentações e e-books",
    },
    "archives": {
        "label": "Compactados / ISOs",
        "tag": "ARC",
        "color": "#db6d28",
        "desc": "Arquivos compactados, backups e imagens de disco",
    },
    "code": {
        "label": "Código & Dados",
        "tag": "COD",
        "color": "#79c0ff",
        "desc": "Código-fonte, scripts, JSON, bancos de dados e configs",
    },
    "apps": {
        "label": "Programas / Pacotes",
        "tag": "APP",
        "color": "#e3b341",
        "desc": "Instaladores, pacotes .deb, AppImages e binários",
    },
    "other": {
        "label": "Outros",
        "tag": "OUT",
        "color": "#6e7681",
        "desc": "Demais arquivos não classificados acima",
    },
}

CATEGORY_ORDER: List[str] = [
    "images",
    "videos",
    "audio",
    "documents",
    "archives",
    "code",
    "apps",
    "other",
]


def format_bytes(num_bytes: Optional[int]) -> str:
    """Formata bytes de forma legível (base binária padrão Linux / IEC simplificada)."""
    if num_bytes is None or num_bytes < 0:
        return "—"
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if value < 1024.0 or unit == "PB":
            if unit == "B":
                return f"{int(value)} B"
            if value >= 100:
                return f"{value:.0f} {unit}"
            if value >= 10:
                return f"{value:.1f} {unit}"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def ascii_bar(percent: float, width: int = 12) -> str:
    """Gera barra de progresso em caracteres de bloco estilo terminal."""
    clamped = max(0.0, min(100.0, float(percent)))
    filled = int(round((clamped / 100.0) * width))
    empty = max(0, width - filled)
    return "█" * filled + "░" * empty


@dataclass
class VolumeInfo:
    name: str
    kname: str
    dev_path: str
    vol_type: str  # part, crypt, lvm, disk
    size_bytes: int
    fstype: str = ""
    label: str = ""
    uuid: str = ""
    mountpoint: str = ""
    all_mountpoints: List[str] = field(default_factory=list)
    fs_size: Optional[int] = None
    fs_used: Optional[int] = None
    fs_avail: Optional[int] = None
    fs_use_pct: Optional[float] = None
    is_encrypted: bool = False
    is_swap: bool = False
    parent_disk_name: str = ""
    parent_disk_dev: str = ""
    is_rotational: Optional[bool] = None
    # Metadados LUKS para abrir/montar/desmontar com segurança
    luks_state: str = "NONE"  # NONE, CLOSED, OPEN_UNMOUNTED, OPEN_MOUNTED
    luks_backing_dev: str = ""  # ex.: /dev/sdb ou /dev/sdc1
    luks_backing_uuid: str = ""
    luks_mapper_name: str = ""  # ex.: luks-hd2
    is_system_volume: bool = False

    @property
    def is_mounted(self) -> bool:
        return bool(self.mountpoint) and not self.is_swap

    @property
    def can_manage_luks(self) -> bool:
        return self.luks_state != "NONE" and not self.is_system_volume

    @property
    def display_label(self) -> str:
        if self.label:
            return f"{self.label} ({self.name})"
        return self.name


@dataclass
class DiskInfo:
    name: str
    kname: str
    dev_path: str
    size_bytes: int
    model: str = "Disco desconhecido"
    serial: str = ""
    transport: str = ""
    is_rotational: Optional[bool] = None
    is_removable: bool = False
    volumes: List[VolumeInfo] = field(default_factory=list)
    quick_health: str = "DESCONHECIDO"
    quick_temp_c: Optional[int] = None

    @property
    def media_type(self) -> str:
        if self.transport and self.transport.lower() == "nvme":
            return "NVMe"
        if self.is_rotational is False:
            return "SSD"
        if self.is_rotational is True:
            return "HDD"
        return "DISCO"

    @property
    def mounted_volumes(self) -> List[VolumeInfo]:
        return [v for v in self.volumes if v.is_mounted]

    @property
    def total_fs_size(self) -> Optional[int]:
        sizes = [v.fs_size for v in self.mounted_volumes if v.fs_size is not None]
        return sum(sizes) if sizes else None

    @property
    def total_fs_used(self) -> Optional[int]:
        used = [v.fs_used for v in self.mounted_volumes if v.fs_used is not None]
        return sum(used) if used else None

    @property
    def total_fs_avail(self) -> Optional[int]:
        avail = [v.fs_avail for v in self.mounted_volumes if v.fs_avail is not None]
        return sum(avail) if avail else None

    @property
    def usage_percent(self) -> Optional[float]:
        total = self.total_fs_size
        used = self.total_fs_used
        if total and total > 0 and used is not None:
            return (used / total) * 100.0
        return None


@dataclass
class HealthAttribute:
    attr_id: str
    name: str
    value: str
    worst: str
    thresh: str
    raw_value: str
    status: str = "OK"  # OK, WARN, FAIL


@dataclass
class HealthReport:
    device: str
    source: str  # udisksctl, smartctl, sysfs
    overall_status: str  # SAUDAVEL, ATENCAO, CRITICO, DESCONHECIDO, REQUER_AUTH
    model: str = ""
    serial: str = ""
    firmware: str = ""
    is_rotational: Optional[bool] = None
    temperature_c: Optional[int] = None
    power_on_hours: Optional[int] = None
    power_cycles: Optional[int] = None
    wear_pct: Optional[int] = None  # % de vida usada (0 = novo, 100 = esgotado)
    reallocated_sectors: Optional[int] = None
    pending_sectors: Optional[int] = None
    uncorrectable_sectors: Optional[int] = None
    summary_lines: List[str] = field(default_factory=list)
    attributes: List[HealthAttribute] = field(default_factory=list)
    raw_output: str = ""
    error: Optional[str] = None


@dataclass(slots=True)
class FileEntry:
    path: str
    name: str
    directory: str
    size_bytes: int
    mtime: float
    category: str
    extension: str
    ino: int = 0
    apparent_bytes: int = 0
    ctime_ns: Optional[int] = None


@dataclass
class CategoryStats:
    key: str
    label: str
    color: str
    total_bytes: int = 0
    file_count: int = 0
    files: List[FileEntry] = field(default_factory=list)


@dataclass
class FolderStats:
    path: str
    name: str
    total_bytes: int = 0
    direct_bytes: int = 0
    file_count: int = 0


@dataclass
class ScanResult:
    root_path: str
    total_scanned_bytes: int = 0
    total_files: int = 0
    skipped_dirs: int = 0
    categories: Dict[str, CategoryStats] = field(default_factory=dict)
    largest_files: List[FileEntry] = field(default_factory=list)
    top_folders: List[FolderStats] = field(default_factory=list)
    duration_sec: float = 0.0
    cancelled: bool = False
    device: Optional[int] = None


@dataclass
class DeleteResult:
    path: str
    size_bytes: int
    mode: str  # trash, unlink, shred
    success: bool
    message: str
