"""Safe .zip/.tar.gz inspection: zip bombs, symlinks, duplicate paths."""

from __future__ import annotations

import tarfile
import zipfile
from collections import Counter
from pathlib import Path


def _is_unsafe_path(name):
    parts = Path(name).parts
    return name.startswith("/") or ".." in parts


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
                    "unsafe_path": _is_unsafe_path(info.filename),
                }
            )
    return _report(path, entries, total_compressed, total_uncompressed)


def inspect_tar(path):
    entries = []
    total_uncompressed = 0
    with tarfile.open(path, "r:*") as archive:
        for member in archive.getmembers():
            total_uncompressed += member.size
            entries.append(
                {
                    "name": member.name,
                    "size": member.size,
                    "compressed_size": member.size,
                    "is_dir": member.isdir(),
                    "is_symlink": member.issym() or member.islnk(),
                    "unsafe_path": _is_unsafe_path(member.name),
                }
            )
    return _report(path, entries, 0, total_uncompressed)


def _report(path, entries, total_compressed, total_uncompressed):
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
    for name in duplicates:
        issues.append({"type": "duplicate-path", "name": name})
    return {
        "archive": str(path),
        "format": "zip" if str(path).endswith(".zip") else "tar",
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
