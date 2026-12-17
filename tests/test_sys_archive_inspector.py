import io
import json
import tarfile
import zipfile

from sys_archive_inspector import inspect_archive
from sys_archive_inspector.cli import main


def test_duplicates_and_unsafe_paths(tmp_path):
    archive_path = tmp_path / "test.zip"
    with zipfile.ZipFile(archive_path, "w") as archive:
        archive.writestr("a.txt", "hello")
        archive.writestr("a.txt", "again")
        archive.writestr("../evil.txt", "bad")
    report = inspect_archive(archive_path)
    assert report["duplicates"] == ["a.txt"]
    assert "../evil.txt" in report["unsafe_paths"]
    assert report["safe"] is False


def test_tar_inspection(tmp_path):
    tar_path = tmp_path / "test.tar.gz"
    payload = io.BytesIO(b"content")
    with tarfile.open(tar_path, "w:gz") as archive:
        info = tarfile.TarInfo("hello.txt")
        info.size = 7
        archive.addfile(info, payload)
    report = inspect_archive(tar_path)
    assert report["entries"] == 1
    assert report["total_uncompressed"] == 7


def test_cli(capsys):
    assert main(["--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert "duplicate-path" in {i["type"] for i in payload["issues"]}
