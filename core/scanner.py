"""Scanner rápido e seguro de arquivos por categoria (estilo Android) e por pastas."""

from __future__ import annotations

import heapq
import os
import stat
import sys
import time
from itertools import islice
from typing import Callable, Dict, List, Optional, Set, Tuple

from core.models import (
    CATEGORY_META,
    CATEGORY_ORDER,
    CategoryStats,
    FileEntry,
    FolderStats,
    ScanResult,
)

SKIP_ABSOLUTE_DIRS: Set[str] = {
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/snap",
    "/lost+found",
}

TS_VIDEO_THRESHOLD_BYTES = 5 * 1024 * 1024  # 5 MB: .ts grande tende a ser MPEG-TS (vídeo), pequeno é TypeScript

DOTFILE_CODE_NAMES: Set[str] = {
    ".env",
    ".gitignore",
    ".gitattributes",
    ".gitmodules",
    ".editorconfig",
    ".bashrc",
    ".bash_profile",
    ".zshrc",
    ".profile",
    ".vimrc",
    ".npmrc",
    ".pylintrc",
    ".flake8",
    ".dockerignore",
}

EXTENSION_MAP: Dict[str, str] = {}

_CATEGORY_EXTENSIONS: Dict[str, Tuple[str, ...]] = {
    "images": (
        ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".svg", ".ico", ".tif", ".tiff",
        ".heic", ".heif", ".avif", ".raw", ".cr2", ".nef", ".arw", ".dng", ".psd", ".xcf",
        ".kra", ".ai", ".eps", ".jfif",
    ),
    "videos": (
        ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".m4v", ".mpg", ".mpeg",
        ".3gp", ".ogv", ".m2ts", ".vob", ".rmvb",
    ),
    "audio": (
        ".mp3", ".flac", ".wav", ".ogg", ".oga", ".opus", ".m4a", ".aac", ".wma", ".aiff",
        ".alac", ".mid", ".midi", ".amr", ".ac3", ".dts",
    ),
    "documents": (
        ".pdf", ".doc", ".docx", ".odt", ".rtf", ".txt", ".md", ".markdown",
        ".xls", ".xlsx", ".ods", ".csv", ".tsv",
        ".ppt", ".pptx", ".odp",
        ".epub", ".mobi", ".azw3", ".djvu", ".fb2", ".tex",
    ),
    "archives": (
        ".zip", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".zst", ".lz4",
        ".7z", ".rar", ".iso", ".img", ".qcow2", ".vdi", ".vmdk", ".cab", ".jar", ".war",
    ),
    "code": (
        ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm", ".css",
        ".scss", ".sass", ".less", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
        ".xml", ".sql", ".sqlite", ".db", ".c", ".h", ".cpp", ".hpp", ".cc", ".rs", ".go",
        ".java", ".kt", ".swift", ".rb", ".php", ".lua", ".pl", ".r", ".dart", ".vue",
        ".svelte", ".dockerfile", ".makefile", ".cmake", ".log", ".env",
    ),
    "apps": (
        ".deb", ".rpm", ".appimage", ".flatpak", ".flatpakref", ".snap", ".apk",
        ".exe", ".msi", ".dmg", ".pkg", ".bin", ".run", ".sh", ".so", ".dll", ".wasm",
    ),
}

for _cat, _exts in _CATEGORY_EXTENSIONS.items():
    for _ext in _exts:
        EXTENSION_MAP[_ext] = _cat


def classify_filename(filename: str, size_bytes: int = 0) -> Tuple[str, str]:
    """Classifica um arquivo pela extensão (trata .tar.gz, dotfiles como .env e heurística para .ts)."""
    low = filename.lower()
    for compound in (".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst", ".tar.lz4"):
        if low.endswith(compound):
            return "archives", compound

    # B-08: dotfiles como .env, .bashrc, .gitignore (splitext devolve ext="")
    if low in DOTFILE_CODE_NAMES or low.startswith(".env."):
        return "code", low

    _, ext = os.path.splitext(low)
    if not ext:
        if low in ("makefile", "dockerfile", "cmakelists.txt", "readme", "license"):
            return "code", ""
        return "other", ""

    # B-08: .ts grande (> 5 MB) é vídeo MPEG-TS; pequeno é TypeScript
    if ext == ".ts":
        return ("videos", ".ts") if size_bytes >= TS_VIDEO_THRESHOLD_BYTES else ("code", ".ts")

    category = EXTENSION_MAP.get(ext)
    return (category, sys.intern(ext)) if category else ("other", ext)


def _real_occupied_bytes(st: os.stat_result) -> int:
    """Usa blocos reais (st_blocks * 512) para arquivos esparsos, evitando inflar o total (D-02)."""
    apparent = st.st_size
    blocks = getattr(st, "st_blocks", None)
    if blocks is not None and apparent > 0:
        allocated = blocks * 512
        if allocated < apparent:
            return allocated
    return apparent


def scan_directory(
    root_path: str,
    *,
    is_cancelled: Optional[Callable[[], bool]] = None,
    on_progress: Optional[Callable[[int, int, str], None]] = None,
    max_largest: int = 500,
) -> ScanResult:
    """Executa varredura iterativa e segura em `root_path` sem sair do dispositivo (`st_dev`)."""
    start_ts = time.monotonic()
    norm_root = os.path.realpath(root_path)

    categories: Dict[str, CategoryStats] = {
        key: CategoryStats(
            key=key,
            label=CATEGORY_META[key]["label"],
            color=CATEGORY_META[key]["color"],
        )
        for key in CATEGORY_ORDER
    }

    result = ScanResult(root_path=norm_root, categories=categories)

    try:
        root_stat = os.lstat(norm_root)
    except OSError:
        result.duration_sec = time.monotonic() - start_ts
        return result

    root_dev = root_stat.st_dev
    result.device = root_dev
    seen_hardlinks: Set[Tuple[int, int]] = set()

    dir_direct: Dict[str, List[int]] = {norm_root: [0, 0]}
    dir_parent: Dict[str, Optional[str]] = {norm_root: None}
    dir_order: List[str] = [norm_root]

    stack: List[str] = [norm_root]
    last_report = start_ts
    entries_since_tick = 0

    while stack:
        if is_cancelled and is_cancelled():
            result.cancelled = True
            break

        current_dir = stack.pop()
        now = time.monotonic()
        if on_progress and (now - last_report) >= 0.15:
            on_progress(result.total_files, result.total_scanned_bytes, current_dir)
            last_report = now

        try:
            with os.scandir(current_dir) as it:
                for entry in it:
                    entries_since_tick += 1
                    if entries_since_tick >= 2000:
                        entries_since_tick = 0
                        if is_cancelled and is_cancelled():
                            result.cancelled = True
                            break
                        now = time.monotonic()
                        if on_progress and (now - last_report) >= 0.15:
                            on_progress(result.total_files, result.total_scanned_bytes, current_dir)
                            last_report = now

                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue

                    mode = st.st_mode

                    if stat.S_ISDIR(mode):
                        sub_path = entry.path
                        if sub_path in SKIP_ABSOLUTE_DIRS:
                            continue
                        if st.st_dev != root_dev:
                            continue
                        stack.append(sub_path)
                        dir_direct[sub_path] = [0, 0]
                        dir_parent[sub_path] = current_dir
                        dir_order.append(sub_path)
                        continue

                    if not stat.S_ISREG(mode):
                        continue
                    if st.st_dev != root_dev:
                        continue

                    if st.st_nlink > 1:
                        inode_key = (st.st_dev, st.st_ino)
                        if inode_key in seen_hardlinks:
                            continue
                        seen_hardlinks.add(inode_key)

                    size = _real_occupied_bytes(st)
                    cat_key, ext = classify_filename(entry.name, size_bytes=size)
                    fe = FileEntry(
                        path=entry.path,
                        name=entry.name,
                        directory=current_dir,
                        size_bytes=size,
                        mtime=st.st_mtime,
                        category=cat_key,
                        extension=ext,
                        ino=st.st_ino,
                        apparent_bytes=st.st_size,
                        ctime_ns=st.st_ctime_ns,
                    )

                    cat = categories[cat_key]
                    cat.total_bytes += size
                    cat.file_count += 1
                    cat.files.append(fe)

                    result.total_files += 1
                    result.total_scanned_bytes += size

                    cur_acc = dir_direct[current_dir]
                    cur_acc[0] += size
                    cur_acc[1] += 1
        except (PermissionError, OSError):
            result.skipped_dirs += 1

    for cat in categories.values():
        cat.files.sort(key=lambda f: f.size_bytes, reverse=True)

    largest = heapq.merge(
        *(cat.files for cat in categories.values()), reverse=True,
        key=lambda f: f.size_bytes,
    )
    result.largest_files = list(islice(largest, max(0, max_largest)))

    dir_total_bytes: Dict[str, int] = {d: vals[0] for d, vals in dir_direct.items()}
    dir_total_files: Dict[str, int] = {d: vals[1] for d, vals in dir_direct.items()}

    for d in reversed(dir_order):
        parent = dir_parent.get(d)
        if parent is not None:
            dir_total_bytes[parent] += dir_total_bytes[d]
            dir_total_files[parent] += dir_total_files[d]

    folder_list: List[FolderStats] = []
    for d in dir_order:
        if d == norm_root:
            continue
        tot_b = dir_total_bytes[d]
        tot_f = dir_total_files[d]
        if tot_b == 0 and tot_f == 0:
            continue
        folder_list.append(
            FolderStats(
                path=d,
                name=os.path.basename(d) or d,
                total_bytes=tot_b,
                direct_bytes=dir_direct[d][0],
                file_count=tot_f,
            )
        )

    result.top_folders = heapq.nlargest(500, folder_list, key=lambda f: f.total_bytes)
    result.duration_sec = time.monotonic() - start_ts

    if on_progress:
        on_progress(result.total_files, result.total_scanned_bytes, norm_root)

    return result
