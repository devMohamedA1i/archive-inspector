"""CLI for sys-archive-inspector."""

from __future__ import annotations

import argparse
import json
import tempfile
import zipfile
from pathlib import Path

from . import __version__
from .core import inspect_archive


def build_parser():
    p = argparse.ArgumentParser(
        prog="sys-archive-inspector", description="Inspect archives safely."
    )
    p.add_argument("archive", nargs="?", default=None)
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.archive:
        report = inspect_archive(args.archive)
    else:
        demo = Path(tempfile.gettempdir()) / "archive-demo.zip"
        with zipfile.ZipFile(demo, "w") as archive:
            archive.writestr("hello.txt", "hello")
            archive.writestr("hello.txt", "duplicate")
        report = inspect_archive(demo)
    print(
        json.dumps(report, indent=2)
        if args.json
        else f"entries={report['entries']} safe={report['safe']} "
        f"issues={[i['type'] for i in report['issues']]}"
    )
    return 0 if report["safe"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
