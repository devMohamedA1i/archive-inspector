import io
import tarfile

from sys_archive_inspector.core import _is_unsafe_path, inspect_tar


def test_catches_backslash_drive_and_nul_paths():
    assert _is_unsafe_path("..\\..\\etc\\passwd") is True
    assert _is_unsafe_path("C:/Windows/win.ini") is True
    assert _is_unsafe_path("ok\x00.txt") is True
    assert _is_unsafe_path("safe/file.txt") is False


def test_detects_targz_compression_bomb(tmp_path):
    tar_path = tmp_path / "bomb.tar.gz"
    payload = b"\x00" * (2 * 1024 * 1024)
    with tarfile.open(tar_path, "w:gz") as tf:
        info = tarfile.TarInfo("zeros.bin")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    report = inspect_tar(tar_path)
    assert report["safe"] is False
    assert any(i["type"] == "possible-zip-bomb" for i in report["issues"])
