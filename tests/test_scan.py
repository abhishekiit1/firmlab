import io
import subprocess

import pytest

from firmlab import cli, store as store_module
from firmlab.scanner import find_binaries, load_scan, scan_firmware
from firmlab.store import Store
from firmlab.unpack import UnpackError, find_squashfs, unpack_firmware
from firmlab.web import create_app


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "test.db")


def test_finds_the_real_filesystem_only(firmware):
    assert find_squashfs(firmware.read_bytes()) == [3004]


def test_unpack_rejects_unknown_files(tmp_path):
    path = tmp_path / "random.bin"
    path.write_bytes(b"not firmware" * 100)
    with pytest.raises(UnpackError, match="No SquashFS"):
        unpack_firmware(path, tmp_path / "out")


def test_unpack_reports_damaged_filesystem(tmp_path, firmware):
    data = bytearray(firmware.read_bytes())
    data[3004 + 96:-500] = b"\x00" * (len(data) - 500 - 3004 - 96)
    firmware.write_bytes(data)
    with pytest.raises(UnpackError):
        unpack_firmware(firmware, tmp_path / "out")


def test_one_damaged_file_stops_the_scan(store, firmware):
    # Skipping it would give a report that looks complete but is not.
    data = bytearray(firmware.read_bytes())
    data[3004 + 200:3004 + 260] = b"\x55" * 60
    firmware.write_bytes(data)
    with pytest.raises(UnpackError, match="damaged"):
        scan_firmware(firmware, store)
    assert store.list_scans() == []


def test_unreadable_files_are_still_scanned(tmp_path, weak):
    folder = tmp_path / "source" / "private"
    folder.mkdir(parents=True)
    (folder / "weak").write_bytes(weak.read_bytes())
    image = tmp_path / "image.bin"
    # Remove every permission inside the image, including the folder's.
    subprocess.run(["mksquashfs", str(tmp_path / "source"), str(image), "-quiet", "-no-progress",
                    "-action", "chmod(a-rwx)@true"], check=True, capture_output=True)
    root = unpack_firmware(image, tmp_path / "out")
    assert [path.name for path in find_binaries(root)] == ["weak"]


@pytest.mark.parametrize("workers", [1, 2])
def test_full_scan(store, firmware, workers):
    scan = load_scan(store, scan_firmware(firmware, store, workers=workers))
    assert [item["path"] for item in scan["files"]] == ["bin/weak", "bin/weak-copy", "bin/strong"]
    assert scan["files"][0]["level"] == "high"
    assert scan["files"][-1]["score"] == 0
    assert [item["path"] for item in scan["errors"]] == ["bin/broken"]
    # weak and weak-copy have the same content, so it is inspected once.
    assert (scan["inspected"], scan["reused"]) == (3, 0)


def test_second_scan_uses_the_cache(store, firmware):
    first = load_scan(store, scan_firmware(firmware, store))
    second = load_scan(store, scan_firmware(firmware, store))
    assert (second["inspected"], second["reused"]) == (0, 3)
    assert second["files"] == first["files"]


def test_new_inspection_version_ignores_old_cache(store, firmware, monkeypatch):
    scan_firmware(firmware, store)
    monkeypatch.setattr(store_module, "INSPECTION_VERSION", 999)
    assert load_scan(store, scan_firmware(firmware, store))["inspected"] == 3


def test_command_line(tmp_path, firmware, capsys):
    db = str(tmp_path / "cli.db")
    assert cli.main(["--db", db, "scan", str(firmware)]) == 0
    assert "bin/weak" in capsys.readouterr().out
    assert cli.main(["--db", db, "scan", str(tmp_path / "missing.bin")]) == 2
    assert "missing.bin" in capsys.readouterr().err


def test_web_upload_and_pages(tmp_path, firmware):
    client = create_app(tmp_path / "web.db").test_client()
    assert b"No scans yet" in client.get("/").data
    # File names are untrusted, so this one must be shown as text.
    upload = (io.BytesIO(firmware.read_bytes()), "<script>alert(1)</script>.bin")
    page = client.post("/scans", data={"firmware": upload}, follow_redirects=True)
    assert page.status_code == 200
    assert b"bin/weak" in page.data
    assert b"<script>alert" not in page.data
    assert b"bin/weak" not in client.get("/scans/1?level=low").data
    assert client.get("/api/scans/1").json["summary"]["total"] == 3
    assert client.get("/").status_code == 200
    assert client.get("/scans/99").status_code == 404


def test_web_rejects_bad_uploads(tmp_path):
    client = create_app(tmp_path / "web.db").test_client()
    page = client.post("/scans", data={"firmware": (io.BytesIO(b"junk"), "junk.bin")}, follow_redirects=True)
    assert b"No SquashFS" in page.data
    page = client.post("/scans", data={}, follow_redirects=True)
    assert b"Choose a firmware file" in page.data
