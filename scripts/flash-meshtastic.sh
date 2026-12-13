#!/usr/bin/env bash
# Flash Meshtastic onto a Heltec LoRa 32 V4 plugged into the box (box node or your phone's node).
# Installed by kali-setup.sh as /usr/local/sbin/hb-flash-meshtastic; also in the toolbox
# (hb kit -> Handheld gadgets -> "Flash Meshtastic onto a Heltec V4").
#
#   sudo ./scripts/flash-meshtastic.sh             # menus
#   sudo ./scripts/flash-meshtastic.sh --fresh     # new board: erase + install
#   sudo ./scripts/flash-meshtastic.sh --update    # keep settings
#   sudo ./scripts/flash-meshtastic.sh --help      # every option
set -euo pipefail
APP_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)"
PY=/opt/havokbox/venv/bin/python
[ -x "$PY" ] || PY=python3
PYTHONPATH="$APP_DIR${PYTHONPATH:+:$PYTHONPATH}" exec "$PY" -m havokbox.meshflash "$@"
