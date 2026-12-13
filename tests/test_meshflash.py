"""Meshtastic flasher: release picking, partial zip download, checks, esptool commands (no hardware)."""
import hashlib
import io
import json
import zipfile
from pathlib import Path

import pytest

from havokbox import kit, meshflash as mf

VER = "2.7.26.54e0d8d"


def fake_zip(board="heltec-v4", ver=VER, corrupt=None) -> bytes:
    names = mf.needed_files(board, ver)
    blobs = {k: (k * 50000).encode() for k in ("factory", "app", "fs", "ota")}
    meta = {"version": ver, "mcu": "esp32s3", "displayName": "Heltec V4",
            "files": [{"name": names[k], "md5": hashlib.md5(b).hexdigest()} for k, b in blobs.items()],
            "part": [{"subtype": "ota_0", "offset": "0x10000"}, {"subtype": "ota_1", "offset": "0x650000"},
                     {"subtype": "spiffs", "offset": "0xc90000"}]}
    if corrupt:
        blobs[corrupt] = b"tampered"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("firmware-heltec-v3-x.bin", b"\0" * 300000)      # other boards' files are skipped
        z.writestr(names["meta"], json.dumps(meta))
        for k, b in blobs.items():
            z.writestr(names[k], b)
    return buf.getvalue()


class FakeResp(io.BytesIO):
    def __init__(self, data, status, headers=None):
        super().__init__(data)
        self.status, self.headers = status, headers or {}

    def __enter__(self): return self
    def __exit__(self, *a): self.close()


def range_opener(data: bytes, log: list):
    def op(req):
        if req.get_method() == "HEAD":
            return FakeResp(b"", 200, {"Content-Length": str(len(data))})
        lo, hi = map(int, req.headers["Range"].split("=")[1].split("-"))
        log.append(hi - lo + 1)
        return FakeResp(data[lo:hi + 1], 206)
    return op


def test_pick_version_skips_odd_entries():
    listing = {"releases": {"stable": [{"id": "junk"}, {"id": "v2.7.26.54e0d8d"}],
                            "alpha": [{"id": "v2.8.3.65961e2"}]}}
    assert mf.pick_version(listing) == VER
    assert mf.pick_version(listing, "alpha") == "2.8.3.65961e2"
    with pytest.raises(mf.FlashError):
        mf.pick_version({"releases": {}})


def test_range_download_fetches_only_the_board_files(tmp_path, monkeypatch):
    data = fake_zip()
    log = []
    monkeypatch.setattr(mf.HttpRangeFile, "BLOCK", 4096)
    ver, dest, names, meta = mf.get_firmware("heltec-v4", None, None, "stable", False, cache=tmp_path,
                                             listing=lambda: {"releases": {"stable": [{"id": "v" + VER}]}},
                                             opener=range_opener(data, log))
    assert ver == VER and dest == tmp_path / VER / "heltec-v4"
    assert sum(log) < len(data) - 250000            # the 300 kB V3 file was never downloaded
    assert mf.offsets(meta) == {"app": "0x10000", "ota": "0x650000", "fs": "0xc90000"}
    # second run: cache hit, nothing fetched, and --offline finds it
    assert mf.get_firmware("heltec-v4", None, None, "stable", True, cache=tmp_path)[0] == VER


def test_md5_mismatch_refused(tmp_path):
    z = tmp_path / f"firmware-esp32s3-{VER}.zip"
    z.write_bytes(fake_zip(corrupt="factory"))
    with pytest.raises(mf.FlashError, match="MD5"):
        mf.get_firmware("heltec-v4", None, str(z), "stable", False, cache=tmp_path / "c")


def test_zip_must_be_the_esp32s3_zip_and_have_the_board(tmp_path):
    with pytest.raises(mf.FlashError):
        mf.get_firmware("heltec-v4", None, str(tmp_path / "random.zip"), "stable", False, cache=tmp_path)
    z = tmp_path / f"firmware-esp32s3-{VER}.zip"
    z.write_bytes(fake_zip(board="heltec-v3"))
    with pytest.raises(mf.FlashError, match="no Heltec V4 files"):
        mf.get_firmware("heltec-v4", None, str(z), "stable", False, cache=tmp_path / "c")


def test_offline_without_cache_explains(tmp_path):
    with pytest.raises(mf.FlashError, match="no firmware cached"):
        mf.get_firmware("heltec-v4", None, None, "stable", True, cache=tmp_path)


def test_only_espressif_usb_boards_are_candidates():
    ports = [mf.Port("/dev/ttyUSB0", 0x10C4, 0xEA60, "CP2102N (Sniffle)"),
             mf.Port("/dev/ttyACM1", 0x1546, 0x01A8, "u-blox GPS"),
             mf.Port("/dev/ttyACM0", 0x303A, 0x1001, "USB JTAG/serial debug unit")]
    assert [p.device for p in mf.candidates(ports)] == ["/dev/ttyACM0"]


V4_V4 = """esptool v4.8.1
Chip is ESP32-S3 (QFN56) (revision v0.2)
Features: WiFi, BLE, Embedded PSRAM 2MB (AP_3v3)
MAC: 34:85:18:aa:bb:cc
Detected flash size: 16MB
"""
V4_V5 = """Connected to ESP32-S3 on /dev/ttyACM0:
Chip type:          ESP32-S3 (QFN56) (revision v0.2)
Features:           Wi-Fi, BT 5 (LE), Dual Core + LP Core, 240MHz, Embedded PSRAM 8MB (AP_3v3)
MAC:                34:85:18:aa:bb:cc
Detected flash size: 16MB
"""


def test_chip_checks():
    info = mf.parse_chip(V4_V4)
    assert info == {"chip": "ESP32-S3", "flash_mb": 16, "psram_mb": 2, "mac": "34:85:18:aa:bb:cc"}
    assert mf.check_board(info, "heltec-v4") == ""
    r8 = mf.parse_chip(V4_V5)
    assert "--board heltec-v4-r8-oled" in mf.check_board(r8, "heltec-v4")
    assert mf.check_board(r8, "heltec-v4-r8-oled") == ""
    assert "8 MB" in mf.check_board(dict(info, flash_mb=8), "heltec-v4")          # a V3
    assert "not an ESP32-S3" in mf.check_board(dict(info, chip="ESP32-D0WD"), "heltec-v4")


def test_esptool_commands():
    names, d = mf.needed_files("heltec-v4", VER), Path("/c")
    offs = {"app": "0x10000", "ota": "0x650000", "fs": "0xc90000"}
    fresh = mf.commands(["esptool"], "/dev/ttyACM0", "fresh", d, names, offs)
    assert fresh[0][-1] == "erase-flash"
    assert fresh[1][-7:] == ["write-flash", "0x0", f"/c/{names['factory']}", "0x650000",
                             "/c/mt-esp32s3-ota.bin", "0xc90000", f"/c/{names['fs']}"]
    upd = mf.commands(["esptool"], "/dev/ttyACM0", "update", d, names, offs, v5=False)
    assert len(upd) == 1 and upd[0][-3:] == ["write_flash", "0x10000", f"/c/{names['app']}"]
    assert "erase" not in " ".join(upd[0])


def test_kit_recipe_and_setup_risk_rule(tmp_path):
    r = kit.load().recipes["gadget-mesh-flash"]
    assert r.risk == "setup" and r.root and r.cmd == "hb-flash-meshtastic"
    p = tmp_path / "b.json"
    for rec in ({"id": "x1", "category": "x", "name": "x", "what": "x", "cmd": "nmap -sn {target}", "risk": "setup"},
                {"id": "x2", "category": "x", "name": "x", "what": "x", "cmd": "hb-flash-meshtastic", "risk": "passive"}):
        p.write_text(json.dumps({"recipes": [rec]}))
        with pytest.raises(kit.KitError):
            kit.load(p)


def test_setup_installs_the_flasher():
    setup = Path("scripts/kali-setup.sh").read_text()
    assert "/usr/local/sbin/hb-flash-meshtastic" in setup and "esptool" in setup
