# LoRa link: the box ↔ your phone (Meshtastic)

Two Heltec LoRa 32 V4 boards (915 MHz):

- **Box node:** plugged into the hub over USB. The `havokbox-mesh` service owns it.
- **Your node:** battery-powered and paired to your phone over Bluetooth in the Meshtastic app.

## Setup (once)

1. Flash both boards with Meshtastic, one at a time, from the box: plug the Heltec into the hub
   and run `sudo hb-flash-meshtastic` (or `hb kit` → Handheld gadgets → **Flash Meshtastic onto
   a Heltec V4**). Pick **Fresh install** on a new board, type FLASH, and say yes to Region = US.
   (The web flasher at flasher.meshtastic.org from a Mac in Chrome also works.)
2. Put both nodes on the **same private channel**. In the app on your node, create a channel and
   share its QR code. On the box node, open the Meshtastic web client or plug it into your phone
   once and scan the same QR. The private key keeps other people's nodes from reading your messages.
3. Find your node's id in the app (it starts with `!`), then on the box run:
   `sudo scripts/mesh-owner.sh '!a1b2c3d4'`
4. From your phone, message the box node: `status`.

## What it does

- **Alerts to your phone with no internet:** Drive Guard warnings and other box alerts go to
  Discord when the box is online, and to your node over LoRa at the same time. They're
  rate-limited (each kind once per 10 min, at most 10 an hour) because LoRa airtime is limited.
- **Ask the box:** send `status` (uptime, which Wi-Fi it's on, last scan), `hw` (hardware
  check summary), `last` (last scan result) or `help`.
  - The box answers **only your node**, at most once every 10 seconds.
  - **These only report.** Nothing can be started, approved or changed over LoRa. Active work
    still goes through the dashboard.
- **Meshtastic nodes nearby:** a dashboard button lists the nodes the box's radio has heard:
  name, last heard, signal, hops, and position if that person shares it. It's passive.
- **915 MHz in "Who's talking":** the RTL-SDR sweep includes 902–928 MHz. It shows LoRa and
  sensor activity, but doesn't decode it.

## Checks

- `hb hw` includes **LoRa node (Meshtastic)**. It shows whether the bridge has the radio and
  whether your node is set.
- `journalctl -u havokbox-mesh -f` shows the bridge's log.
- If the box picks the wrong serial port, set `hw.mesh_port` in `config/box.json` to the node's
  `/dev/serial/by-id/...` path.

## Flashing and updating (`hb-flash-meshtastic`)

- `sudo hb-flash-meshtastic`: menus. Finds the Heltec on USB (Espressif's own USB id, so the
  Sniffle dongle and GPS are never offered), asks **Fresh install** (erase, for a new or broken
  board) or **Update** (keeps settings, channels and keys), then wants you to type FLASH.
- It gets the newest **stable** release from Meshtastic, downloads only the V4 files (a few MB,
  not the 170 MB zip), checks their MD5s against the release's manifest, and checks the chip is a
  V4 (ESP32-S3, 16 MB flash, 2 MB PSRAM). A V4-R8 (8 MB PSRAM) is refused unless you pass
  `--board heltec-v4-r8-oled` (or `-r8-tft`); the touchscreen V4 kit is `--board heltec-v4-tft`.
- The mesh bridge is paused while it flashes and started again after.
- Options: `--fresh`, `--update`, `--alpha`, `--version 2.7.26.54e0d8d`, `--port /dev/ttyACM0`,
  `--download-only` (fetch now, flash later), `--offline` (newest cached copy, in
  `/var/lib/havokbox/firmware/meshtastic/`), `--zip firmware-esp32s3-<version>.zip` (a zip you
  copied over from the Mac).
- Board not found or esptool can't connect: use a data USB-C cable, then hold **BOOT**, tap
  **RST**, let go of BOOT, and run it again.
- Last flash is recorded in `/var/lib/havokbox/meshtastic-flashed`.
