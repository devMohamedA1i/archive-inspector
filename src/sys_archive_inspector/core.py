"""Safe .zip/.tar.gz inspection: zip bombs, symlinks, duplicate paths."""

from __future__ import annotations

import re
import tarfile
import zipfile
from collections import Counter
from pathlib import Path

_DRIVE_PREFIX = re.compile(r"^[A-Za-z]:")


def _is_unsafe_path(name):
    raw = str(name)
    if not raw or "\x00" in raw:
        return True
    if raw.startswith(("/", "\\")) or _DRIVE_PREFIX.match(raw):
        return True
    normalized = raw.replace("\\", "/")
    parts = [p for p in normalized.split("/") if p]
    return ".." in parts


def inspect_zip(path):
    entries = []
    total_compressed = 0
    total_uncompressed = 0
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            total_compressed += info.compress_size
            total_uncompressed += info.file_size
            is_link = (info.external_attr >> 16) & 0o170000 == 0o120000
            entries.append(
                {
                    "name": info.filename,
                    "size": info.file_size,
                    "compressed_size": info.compress_size,
                    "is_dir": info.is_dir(),
                    "is_symlink": is_link,
                    "is_special": False,
                    "unsafe_path": _is_unsafe_path(info.filename),
                }
            )
    return _report(path, entries, total_compressed, total_uncompressed, fmt="zip")


def inspect_tar(path):
    entries = []
    total_uncompressed = 0
    target = Path(path)
    archive_size = target.stat().st_size if target.exists() else 0
    with tarfile.open(target, "r:*") as archive:
        for member in archive.getmembers():
            total_uncompressed += member.size
            entries.append(
                {
                    "name": member.name,
                    "size": member.size,
                    "compressed_size": member.size,
                    "is_dir": member.isdir(),
                    "is_symlink": member.issym() or member.islnk(),
                    "is_special": member.isdev() or member.isfifo(),
                    "unsafe_path": _is_unsafe_path(member.name),
                }
            )
    return _report(target, entries, archive_size, total_uncompressed, fmt="tar")


def _report(path, entries, total_compressed, total_uncompressed, fmt=None):
    names = [e["name"] for e in entries]
    duplicates = sorted(n for n, c in Counter(names).items() if c > 1)
    ratio = (total_uncompressed / total_compressed) if total_compressed else 0.0
    issues = []
    if ratio > 100:
        issues.append({"type": "possible-zip-bomb", "ratio": round(ratio, 2)})
    for entry in entries:
        if entry["unsafe_path"]:
            issues.append({"type": "unsafe-path", "name": entry["name"]})
        if entry["is_symlink"]:
            issues.append({"type": "symlink-entry", "name": entry["name"]})
        if entry.get("is_special"):
            issues.append({"type": "special-file-entry", "name": entry["name"]})
    for name in duplicates:
        issues.append({"type": "duplicate-path", "name": name})
    return {
        "archive": str(path),
        "format": fmt or ("zip" if str(path).endswith(".zip") else "tar"),
        "entries": len(entries),
        "total_uncompressed": total_uncompressed,
        "total_compressed": total_compressed,
        "compression_ratio": round(ratio, 4),
        "duplicates": duplicates,
        "unsafe_paths": [e["name"] for e in entries if e["unsafe_path"]],
        "symlinks": [e["name"] for e in entries if e["is_symlink"]],
        "issues": issues,
        "safe": not issues,
        "entry_list": entries,
    }


def inspect_archive(path):
    target = Path(path)
    if zipfile.is_zipfile(target):
        return inspect_zip(target)
    return inspect_tar(target)
