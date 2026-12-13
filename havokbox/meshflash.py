"""Meshtastic flasher for the Heltec LoRa 32 V4 ("hb-flash-meshtastic", kit recipe gadget-mesh-flash).

    sudo hb-flash-meshtastic                    # menus: pick the board, update or fresh install
    sudo hb-flash-meshtastic --fresh            # wipe and install (first time on a new board)
    sudo hb-flash-meshtastic --update           # new firmware, keep settings and channels
    sudo hb-flash-meshtastic --alpha            # newest alpha instead of newest stable
    sudo hb-flash-meshtastic --version 2.7.26.54e0d8d
    sudo hb-flash-meshtastic --zip firmware-esp32s3-2.7.26.54e0d8d.zip   # offline, from a copied zip
    sudo hb-flash-meshtastic --offline          # newest firmware already in the cache
    sudo hb-flash-meshtastic --board heltec-v4-tft --port /dev/ttyACM0

What it does: asks api.meshtastic.org for the newest release, pulls only the Heltec V4 files out of
the release's esp32s3 zip (HTTP range reads, a few MB instead of ~170 MB), checks their MD5s against
the release's own manifest, checks the chip really is a V4 (ESP32-S3, 16 MB flash, and 2 MB PSRAM
for V4 or 8 MB for V4-R8), then runs esptool with the offsets from that manifest. Downloads are cached
in /var/lib/havokbox/firmware/meshtastic/ so a re-flash works offline. The havokbox-mesh bridge is
paused while flashing (it holds the serial port) and started again afterwards.

Nothing here transmits on LoRa. Flashing only writes the board over USB, after a typed FLASH.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path

API = "https://api.meshtastic.org/github/firmware/list"
ZIP_URL = "https://github.com/meshtastic/firmware/releases/download/v{ver}/firmware-esp32s3-{ver}.zip"
CACHE = Path("/var/lib/havokbox/firmware/meshtastic")
FLASHED = Path("/var/lib/havokbox/meshtastic-flashed")       # read by docs / hb hw notes
BOARDS = {   # board -> PSRAM size in MB the chip must report
    "heltec-v4": 2, "heltec-v4-tft": 2, "heltec-v4-r8-oled": 8, "heltec-v4-r8-tft": 8,
}
ESPRESSIF_VID = 0x303A          # the V4's ESP32-S3 talks USB itself (no CP210x/CH340 bridge)
VERSION = re.compile(r"^\d+\.\d+\.\d+\.[0-9a-f]{6,10}$")
BAUD = 921600


class FlashError(RuntimeError):
    pass


def say(msg: str = "") -> None:
    print(msg, flush=True)       # stdout is piped through tee in the toolbox: flush every line


# ------------------------------------------------------------------ which release

def pick_version(listing: dict, channel: str = "stable") -> str:
    rel = (listing.get("releases") or {}).get(channel) or []
    for r in rel:
        ver = str(r.get("id", "")).lstrip("v")
        if VERSION.match(ver):
            return ver
    raise FlashError(f"no {channel} release found in the Meshtastic release list")


def fetch_listing(timeout: int = 20) -> dict:
    req = urllib.request.Request(API, headers={"User-Agent": "havok-box"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def needed_files(board: str, ver: str) -> dict:
    return {"meta": f"firmware-{board}-{ver}.mt.json",
            "factory": f"firmware-{board}-{ver}.factory.bin",
            "app": f"firmware-{board}-{ver}.bin",
            "fs": f"littlefs-{board}-{ver}.bin",
            "ota": "mt-esp32s3-ota.bin"}


# ------------------------------------------------------------------ getting the files

class HttpRangeFile(io.RawIOBase):
    """Read-only, seekable view of a remote file using HTTP Range requests (enough for zipfile)."""

    BLOCK = 256 * 1024

    def __init__(self, url: str, opener=None):
        self.url, self.pos = url, 0
        self.open = opener or (lambda req: urllib.request.urlopen(req, timeout=60))
        self.cache: dict[int, bytes] = {}
        with self.open(urllib.request.Request(url, method="HEAD", headers={"User-Agent": "havok-box"})) as r:
            self.size = int(r.headers.get("Content-Length") or 0)
        if not self.size:
            raise FlashError("the download server didn't say how big the zip is")

    def readable(self): return True
    def seekable(self): return True
    def tell(self): return self.pos

    def seek(self, off, whence=0):
        self.pos = {0: off, 1: self.pos + off, 2: self.size + off}[whence]
        return self.pos

    def _block(self, n: int) -> bytes:
        if n not in self.cache:
            lo, hi = n * self.BLOCK, min(self.size, (n + 1) * self.BLOCK) - 1
            req = urllib.request.Request(self.url, headers={"Range": f"bytes={lo}-{hi}",
                                                            "User-Agent": "havok-box"})
            with self.open(req) as r:
                if getattr(r, "status", 206) != 206:
                    raise FlashError("the download server ignored the byte range")
                self.cache[n] = r.read()
            if len(self.cache) > 64:                 # keep memory small on the Pi
                self.cache.pop(next(iter(self.cache)))
        return self.cache[n]

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.pos
        out = bytearray()
        while n > 0 and self.pos < self.size:
            blk, off = divmod(self.pos, self.BLOCK)
            chunk = self._block(blk)[off:off + n]
            if not chunk:
                break
            out += chunk
            self.pos += len(chunk)
            n -= len(chunk)
        return bytes(out)

    def readinto(self, b):
        data = self.read(len(b))
        b[:len(data)] = data
        return len(data)


def extract(zsrc, names: dict, dest: Path) -> None:
    with zipfile.ZipFile(zsrc) as z:
        have = set(z.namelist())
        missing = [n for n in names.values() if n not in have]
        if missing:
            raise FlashError("this release has no Heltec V4 files for that board: " + ", ".join(missing))
        dest.mkdir(parents=True, exist_ok=True)
        for n in names.values():
            say(f"   {n}")
            with z.open(n) as src, open(dest / (n + ".part"), "wb") as out:
                shutil.copyfileobj(src, out)
            os.replace(dest / (n + ".part"), dest / n)


def verify(dest: Path, names: dict) -> dict:
    """Check every file's MD5 against the release's own manifest; return the manifest."""
    meta = json.loads((dest / names["meta"]).read_text())
    sums = {f["name"]: f.get("md5") for f in meta.get("files", [])}
    for key in ("factory", "app", "fs", "ota"):
        n = names[key]
        want = sums.get(n)
        got = hashlib.md5((dest / n).read_bytes()).hexdigest()
        if not want or got != want:
            raise FlashError(f"{n} doesn't match the release manifest (MD5). Delete {dest} and retry.")
    if meta.get("mcu") != "esp32s3":
        raise FlashError(f"manifest says mcu {meta.get('mcu')!r}, expected esp32s3")
    return meta


def offsets(meta: dict) -> dict:
    parts = {p.get("subtype"): p.get("offset") for p in meta.get("part", [])}
    need = {"app": parts.get("ota_0"), "ota": parts.get("ota_1"), "fs": parts.get("spiffs")}
    if not all(need.values()):
        raise FlashError("the release manifest has no partition table for this board")
    return {k: hex(int(v, 16)) for k, v in need.items()}


def cached_versions(board: str, cache: Path = CACHE) -> list[str]:
    if not cache.is_dir():
        return []
    vers = [p.name for p in cache.iterdir() if (p / board).is_dir() and VERSION.match(p.name)]
    return sorted(vers, key=lambda v: [int(x) for x in v.split(".")[:3]], reverse=True)


def get_firmware(board: str, ver: str | None, zip_path: str | None, channel: str,
                 offline: bool, cache: Path = CACHE, listing=fetch_listing, opener=None):
    if zip_path:
        m = re.search(r"firmware-esp32s3-(\d+\.\d+\.\d+\.[0-9a-f]+)\.zip$", os.path.basename(zip_path))
        if not m:
            raise FlashError("the zip should be named firmware-esp32s3-<version>.zip")
        ver = m.group(1)
    elif offline:
        have = [v for v in cached_versions(board, cache) if not ver or v == ver]
        if not have:
            raise FlashError("no firmware cached for this board yet; run once while the box is online, "
                             "or copy the esp32s3 zip over and use --zip")
        ver = have[0]
    elif not ver:
        ver = pick_version(listing(), channel)
    if not VERSION.match(ver):
        raise FlashError(f"bad version {ver!r} (looks like 2.7.26.54e0d8d)")
    names = needed_files(board, ver)
    dest = cache / ver / board
    if all((dest / n).is_file() for n in names.values()):
        say(f"==> Using cached Meshtastic {ver} for {board}")
    elif offline:
        raise FlashError(f"cached files for {ver} are incomplete")
    elif zip_path:
        say(f"==> Unpacking the {board} files from {zip_path}")
        extract(zip_path, names, dest)
    else:
        say(f"==> Downloading only the {board} files from Meshtastic {ver} (not the whole 170 MB zip)")
        extract(HttpRangeFile(ZIP_URL.format(ver=ver), opener), names, dest)
    return ver, dest, names, verify(dest, names)


# ------------------------------------------------------------------ which board

@dataclass
class Port:
    device: str
    vid: int | None
    pid: int | None
    desc: str
    serial: str = ""


def list_ports() -> list[Port]:
    try:
        from serial.tools import list_ports as lp
    except ImportError:
        raise FlashError("pyserial isn't installed (re-run kali-setup.sh)")
    return [Port(p.device, p.vid, p.pid, p.description or "", p.serial_number or "") for p in lp.comports()]


def candidates(ports: list[Port]) -> list[Port]:
    """Boards that could be a Heltec V4: Espressif's own USB (VID 303a). The SONOFF Sniffle dongle
    and most Marauders sit behind CP210x/CH340 bridges and never show up here."""
    return [p for p in ports if p.vid == ESPRESSIF_VID]


def by_id(device: str) -> str:
    d = Path("/dev/serial/by-id")
    if d.is_dir():
        for link in d.iterdir():
            if os.path.realpath(link) == os.path.realpath(device):
                return str(link)
    return device


def parse_chip(out: str) -> dict:
    info = {"chip": "", "flash_mb": 0, "psram_mb": 0, "mac": ""}
    if m := re.search(r"Chip (?:is|type:)\s*(ESP32-S3\S*|[^\n(]+)", out):
        info["chip"] = m.group(1).strip()
    if m := re.search(r"(?:Detected flash size|Flash size):\s*(\d+)MB", out):
        info["flash_mb"] = int(m.group(1))
    if m := re.search(r"Embedded PSRAM (\d+)MB", out):
        info["psram_mb"] = int(m.group(1))
    if m := re.search(r"MAC:\s*([0-9a-f:]{17})", out, re.I):
        info["mac"] = m.group(1).lower()
    return info


def check_board(info: dict, board: str) -> str:
    """Empty string if the chip fits the firmware, else why not."""
    if not info["chip"].upper().startswith("ESP32-S3"):
        return f"that board is a {info['chip'] or 'unknown chip'}, not an ESP32-S3 (not a Heltec V4)"
    if info["flash_mb"] and info["flash_mb"] != 16:
        return f"that board has {info['flash_mb']} MB flash; a Heltec V4 has 16 MB (a V3 has 8 MB)"
    want = BOARDS[board]
    if info["psram_mb"] and info["psram_mb"] != want:
        other = "heltec-v4-r8-oled" if info["psram_mb"] == 8 else "heltec-v4"
        return (f"that chip has {info['psram_mb']} MB PSRAM but {board} firmware is for {want} MB. "
                f"Use --board {other} (V4-R8 boards need their own firmware)")
    return ""


# ------------------------------------------------------------------ esptool

def esptool_base() -> list[str]:
    try:
        import esptool  # noqa: F401
        return [sys.executable, "-m", "esptool"]
    except ImportError:
        pass
    for exe in ("esptool", "esptool.py"):
        if shutil.which(exe):
            return [exe]
    raise FlashError("esptool isn't installed. Re-run kali-setup.sh, or: sudo /opt/havokbox/venv/bin/pip install esptool")


def dashed(base: list[str]) -> bool:
    """esptool v5 uses write-flash; older ones only write_flash."""
    try:
        out = subprocess.run(base + ["-h"], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        return True
    return "write-flash" in out


def commands(base: list[str], port: str, mode: str, dest: Path, names: dict, offs: dict,
             v5: bool = True) -> list[list[str]]:
    w, e = ("write-flash", "erase-flash") if v5 else ("write_flash", "erase_flash")
    head = base + ["--chip", "esp32s3", "--port", port, "--baud", str(BAUD)]
    if mode == "update":
        return [head + [w, offs["app"], str(dest / names["app"])]]
    return [head + [e],
            head + [w, "0x0", str(dest / names["factory"]), offs["ota"], str(dest / names["ota"]),
                    offs["fs"], str(dest / names["fs"])]]


# ------------------------------------------------------------------ the bridge

def bridge_active() -> bool:
    return subprocess.run(["systemctl", "is-active", "--quiet", "havokbox-mesh"]).returncode == 0


def bridge(action: str) -> None:
    subprocess.run(["systemctl", action, "havokbox-mesh"], check=False)


def set_region_us(port: str) -> bool:
    try:
        import meshtastic.serial_interface
        from meshtastic.protobuf import config_pb2
    except ImportError:
        return False
    iface = meshtastic.serial_interface.SerialInterface(devPath=port)
    try:
        lora = iface.localNode.localConfig.lora
        lora.region = config_pb2.Config.LoRaConfig.RegionCode.US
        iface.localNode.writeConfig("lora")
        return True
    finally:
        iface.close()


# ------------------------------------------------------------------ menus

def choose(prompt: str, options: list[str], ask=input) -> int:
    for i, o in enumerate(options, 1):
        say(f"  {i}) {o}")
    while True:
        a = ask(f"{prompt} [1-{len(options)}, q to quit]: ").strip().lower()
        if a in ("q", "quit"):
            raise SystemExit(0)
        if a.isdigit() and 1 <= int(a) <= len(options):
            return int(a) - 1


def main(argv=None, ask=input) -> int:
    ap = argparse.ArgumentParser(prog="hb-flash-meshtastic", description="Flash Meshtastic onto a Heltec V4")
    ap.add_argument("--port", help="serial port (default: find the Heltec)")
    ap.add_argument("--board", choices=sorted(BOARDS), default="heltec-v4",
                    help="firmware target (default heltec-v4: the normal OLED V4)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--fresh", action="store_true", help="erase everything and install (new board)")
    g.add_argument("--update", action="store_true", help="install new firmware, keep settings")
    ap.add_argument("--alpha", action="store_true", help="newest alpha instead of newest stable")
    ap.add_argument("--version", help="a specific release, e.g. 2.7.26.54e0d8d")
    ap.add_argument("--zip", help="use a firmware-esp32s3-<version>.zip you copied over (offline)")
    ap.add_argument("--offline", action="store_true", help="use the newest firmware already cached")
    ap.add_argument("--download-only", action="store_true", help="fetch and check the files, don't flash")
    ap.add_argument("--yes", action="store_true", help="skip the typed FLASH (for scripts)")
    a = ap.parse_args(argv)

    try:
        if os.geteuid() != 0 and not a.download_only:
            raise FlashError("run with sudo (it pauses the mesh bridge and writes the cache)")
        say(f"Meshtastic flasher: {a.board}")
        ver, dest, names, meta = get_firmware(a.board, a.version, a.zip,
                                              "alpha" if a.alpha else "stable", a.offline)
        offs = offsets(meta)
        say(f"   {meta.get('displayName', a.board)} firmware {ver}, files checked (MD5) in {dest}")
        if a.download_only:
            return 0

        # Pause the bridge first: it holds the box node's port, and it would grab a freshly
        # flashed board the moment it reboots.
        was_running = bridge_active()
        if was_running:
            say("==> Pausing the havokbox-mesh bridge while flashing")
            bridge("stop")
            time.sleep(2)
        try:
            return _flash(a, ask, ver, dest, names, offs)
        finally:
            if was_running:
                say("==> Starting the havokbox-mesh bridge again")
                bridge("start")
    except FlashError as e:
        say(f"\n!! {e}")
        return 1
    except KeyboardInterrupt:
        say("\nCancelled.")
        return 130


def _flash(a, ask, ver, dest, names, offs) -> int:
    if a.port:
        port = a.port
        if not os.path.exists(port):
            raise FlashError(f"{port} isn't there (ls /dev/ttyACM* /dev/serial/by-id/)")
    else:
        found = candidates(list_ports())
        if not found:
            raise FlashError("no Heltec V4 found on USB. Use a data USB-C cable (not charge-only). If it "
                             "still doesn't show, hold the BOOT (PRG) button, tap RST, let go of BOOT, "
                             "and run this again.")
        if len(found) == 1:
            port = found[0].device
        else:
            say("More than one Espressif board is plugged in. Which one?")
            port = found[choose("Board", [f"{p.device}  {by_id(p.device)}  {p.desc}" for p in found],
                                ask)].device
    say(f"==> Board on {port} ({by_id(port)})")

    base = esptool_base()
    probe = subprocess.run(base + ["--chip", "esp32s3", "--port", port, "flash-id" if dashed(base) else "flash_id"],
                           capture_output=True, text=True, timeout=60)
    info = parse_chip(probe.stdout + probe.stderr)
    if probe.returncode != 0 or not info["chip"]:
        tail = (probe.stdout + probe.stderr).strip().splitlines()[-3:]
        raise FlashError("esptool couldn't talk to the board. Hold BOOT, tap RST, let go, and retry.\n   "
                         + "\n   ".join(tail))
    say(f"   {info['chip']}, {info['flash_mb'] or '?'} MB flash, {info['psram_mb'] or '?'} MB PSRAM, MAC {info['mac']}")
    why = check_board(info, a.board)
    if why:
        raise FlashError(why)

    if a.fresh or a.update:
        mode = "fresh" if a.fresh else "update"
    else:
        say("\nWhat do you want to do?")
        mode = ("fresh", "update")[choose("Pick", [
            "Fresh install: erase the board, then install (use this on a new board, or to fix one)",
            "Update: new firmware, keep its settings, channels and keys"], ask)]

    cmds = commands(base, port, mode, dest, names, offs, dashed(base))
    say(f"\nAbout to {'ERASE and install' if mode == 'fresh' else 'update'} Meshtastic {ver} on {port}.")
    if mode == "fresh":
        say("This wipes the node's settings, channels and keys. Don't unplug it until this finishes.")
    if not a.yes and ask("Type FLASH to continue: ").strip() != "FLASH":
        say("Cancelled.")
        return 0
    for c in cmds:
        say("+ " + " ".join(c))
        if subprocess.run(c).returncode != 0:
            raise FlashError("esptool failed. Hold BOOT, tap RST, let go of BOOT, and run this again "
                             "(an interrupted flash is fixed by a fresh install).")
    FLASHED.parent.mkdir(parents=True, exist_ok=True)
    FLASHED.write_text(json.dumps({"version": ver, "board": a.board, "mode": mode, "port": by_id(port),
                                   "at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}) + "\n")
    say(f"\nDone: Meshtastic {ver} is on the board. It reboots by itself.")

    if mode == "fresh":
        if not a.yes and ask("Set its LoRa region to US now so it can talk (y/N)? ").strip().lower() in ("y", "yes"):
            say("==> Waiting for it to boot")
            time.sleep(12)
            try:
                ok = set_region_us(by_id(port))
            except Exception as e:      # the board is flashed either way
                say(f"   couldn't set the region ({type(e).__name__}: {e}); set it in the Meshtastic app")
            else:
                say("   region set to US" if ok else "   meshtastic library missing; set Region = US in the app")
        say("\nNext (see docs/mesh.md):")
        say("  - Your phone's node: pair it in the Meshtastic app, Region = US, make a private channel.")
        say("  - The box's node: join that same channel (scan its QR from the app or the web client).")
        say("  - Then on the box: sudo scripts/mesh-owner.sh '!yournodeid'")
    return 0


if __name__ == "__main__":
    sys.exit(main())
