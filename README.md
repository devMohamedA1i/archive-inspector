# sys-archive-inspector

Safe `.zip`/`.tar.gz` inspector detecting zip bombs, symlink entries, duplicate paths, and path-traversal names before extraction. Written in Python for systems utilities, schedulers, and process management, it runs locally and its test suite is fully testable offline.

## Problem

Extracting untrusted archives invites zip bombs and `../` escapes. This inspector inventories entries, sizes, and compression ratios and flags every dangerous pattern up front.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Inspect the demo archive:

```bash
sys-archive-inspector --json
```

3. Inspect a real file:

```bash
sys-archive-inspector release.zip --json; echo exit:$?
```

## Architecture

Zip entries read sizes/symlink mode bits from headers; tar members from `TarInfo`. Ratios above 100:1 flag possible bombs; unsafe paths, symlinks, and duplicates each become typed issues. Exit code mirrors safety.

## Usage

```python
from sys_archive_inspector import inspect_archive

report = inspect_archive("release.zip")
print(report["safe"], report["issues"])
```

CLI flags: optional positional `archive` and `--json`. Exit `1` when issues are found.

## License

Apache-2.0. See [LICENSE](LICENSE).
