"""Area device cache: every device the box has heard while parked or scanning, so the next scan or
watch can tell what's new in the area.

One table, one writer path (this class, through the shared Store connection + lock):
- area_devices: (radio, dev_key) first/last seen and how often. dev_key is the same keyed hash the
  wardrive tables use (plain for Wi-Fi access points), so watch sessions and dashboard scans agree.
- area_new: one row per device the first time it shows up after its radio was already learned.
  Like a wardrive alert, this row keeps a readable label (name or address) so you can act on it.

First contact with a radio learns silently: its first scan, or 30 minutes of watching (short
watches add up), fills the cache without calling everything "new". Rotating (random) Bluetooth and
Wi-Fi addresses, phone hotspots included, are never cached and never "new". last_seen is refreshed at
most every 10 minutes per device and old rows are pruned daily (SD-card friendly).
Feeds: watch mode (Bluetooth, Wi-Fi, rtl_433 sensors, LoRa) and dashboard scan findings (Bluetooth,
Wi-Fi access points, network hosts with a MAC, 433 MHz sensors, sub-GHz remotes). Drives don't feed
it: the area is where you park, not everywhere you drive.
"""
from __future__ import annotations

import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS area_devices (
    radio TEXT, dev_key TEXT, first_seen REAL, last_seen REAL, n INTEGER DEFAULT 1,
    PRIMARY KEY(radio, dev_key)
);
CREATE TABLE IF NOT EXISTS area_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, radio TEXT, dev_key TEXT, label TEXT,
    detail TEXT, source TEXT, acked REAL
);
CREATE INDEX IF NOT EXISTS area_new_ts ON area_new(ts);
CREATE TABLE IF NOT EXISTS area_learn (radio TEXT PRIMARY KEY, learned_s REAL);
"""

RADIOS = ("ble", "wifi", "ism", "tpms", "lora", "host", "subghz")
KEEP_DAYS = 180          # forget devices not heard for six months
NEW_KEEP = 2000          # newest "new device" rows kept
RADIO_NAMES = {"ble": "Bluetooth", "wifi": "Wi-Fi", "ism": "Radio sensor", "tpms": "Tire sensor",
               "lora": "LoRa node", "host": "Network device", "subghz": "Sub-GHz remote"}


def laa(mac) -> bool:
    """Locally administered (randomised) MAC: second hex digit is 2, 6, A or E."""
    m = str(mac or "").strip().lower()
    return len(m) >= 2 and m[1] in "26ae"


LEARN_S = 1800           # a radio counts as "settled" after 30 min of watching (or its first scan)
TOUCH_EVERY_S = 600      # refresh last_seen at most every 10 min per device (SD-card friendly)
PRUNE_EVERY_S = 86400


class AreaCache:
    def __init__(self, store, keyfn, clock=time.time):
        self.store, self.keyfn, self.clock = store, keyfn, clock
        self._mu = threading.Lock()          # guards the RAM index below (short holds only)
        self._wlock = threading.Lock()       # one writer at a time: observe / forget / learn
        with store._lock, store.cx:
            store.cx.executescript(SCHEMA)
        self._known: set[tuple[str, str]] = set()
        self._count: dict[str, int] = {}
        self._learned_s: dict[str, float] = {}
        self._touched: dict[tuple[str, str], float] = {}
        self._pruned = 0.0
        self._load()

    def _load(self) -> None:
        self._prune()
        with self.store._lock:
            rows = self.store.cx.execute("SELECT radio, dev_key FROM area_devices").fetchall()
            learn = self.store.cx.execute("SELECT radio, learned_s FROM area_learn").fetchall()
        with self._mu:
            self._known = {(r[0], r[1]) for r in rows}
            self._count = {}
            for r, _ in self._known:
                self._count[r] = self._count.get(r, 0) + 1
            self._learned_s = {r[0]: float(r[1] or 0) for r in learn}

    def _prune(self) -> None:
        now = self.clock()
        self._pruned = now
        with self.store._lock, self.store.cx:
            gone = self.store.cx.execute("DELETE FROM area_devices WHERE last_seen < ?",
                                         (now - KEEP_DAYS * 86400,)).rowcount
            self.store.cx.execute("DELETE FROM area_new WHERE id NOT IN "
                                  "(SELECT id FROM area_new ORDER BY id DESC LIMIT ?)", (NEW_KEEP,))
        if gone and self._known:      # a long-running box: drop the expired ones from RAM too
            with self.store._lock:
                rows = self.store.cx.execute("SELECT radio, dev_key FROM area_devices").fetchall()
            with self._mu:
                self._known = {(r[0], r[1]) for r in rows}
                self._count = {}
                for r, _ in self._known:
                    self._count[r] = self._count.get(r, 0) + 1

    # ---- reads -------------------------------------------------------------
    def knows(self, radio: str, dev_key: str) -> bool:
        with self._mu:
            return (radio, dev_key) in self._known

    def learned(self, radio: str) -> bool:
        """Has this radio had its first contact (so new devices get logged)?"""
        with self._mu:
            return radio in self._learned_s

    def settled_s(self, radio: str) -> float:
        """Seconds of learning this radio has had (a scan's first contact counts as fully settled)."""
        with self._mu:
            return self._learned_s.get(radio, 0.0)

    def summary(self) -> dict:
        with self._mu:
            per = {r: n for r, n in self._count.items() if n}
        return {"remembered": per, "learned": sorted(per)}

    def recent_new(self, limit: int = 50) -> list[dict]:
        rows = self.store._read("SELECT * FROM area_new ORDER BY id DESC LIMIT ?", (int(limit),))
        return [{"id": r["id"], "ts": r["ts"], "radio": r["radio"], "label": r["label"],
                 "what": RADIO_NAMES.get(r["radio"], r["radio"]), "detail": r["detail"],
                 "source": r["source"], "acked": r["acked"] is not None} for r in rows]

    # ---- writes ------------------------------------------------------------
    def add_learning(self, radio: str, seconds: float) -> None:
        """Watch time spent learning a radio (persisted, so short watches add up)."""
        if radio not in RADIOS or seconds <= 0:
            return
        with self._wlock:
            with self._mu:
                total = min(LEARN_S, self._learned_s.get(radio, 0.0) + float(seconds))
            with self.store._lock, self.store.cx:
                self.store.cx.execute("INSERT INTO area_learn(radio, learned_s) VALUES(?,?) ON CONFLICT(radio) "
                                      "DO UPDATE SET learned_s=excluded.learned_s", (radio, total))
            with self._mu:
                self._learned_s[radio] = total

    def observe(self, entries, source: str, learning: bool = False) -> list[dict]:
        """entries: [{radio, dev_key, label, detail?, random?}]. Updates the cache; returns the
        entries that are new to the area (empty while learning or on a radio's first contact).
        A scan's first contact with a radio settles it fully; a watch learns over 30 minutes."""
        now = self.clock()
        with self._wlock:
            if now - self._pruned >= PRUNE_EVERY_S:
                self._prune()
            entries = [e for e in entries if e.get("radio") in RADIOS and e.get("dev_key") and not e.get("random")]
            with self._mu:
                scan = source.startswith("scan")
                # A radio's first contact is silent. A scan also settles a radio a short watch only
                # half-learned, so it doesn't call the unlearned half "new".
                first_contact = {e.get("radio") for e in entries
                                 if e.get("radio") not in self._learned_s
                                 or (scan and self._learned_s[e.get("radio")] < LEARN_S)}
                batch, fresh, touch, new_rows = set(), [], [], []
                for e in entries:
                    radio, key = e.get("radio"), e.get("dev_key")
                    if radio not in RADIOS or not key or e.get("random"):
                        continue
                    k = (radio, key)
                    if k in batch:
                        continue
                    batch.add(k)
                    if k in self._known:
                        if now - self._touched.get(k, 0.0) >= TOUCH_EVERY_S:
                            touch.append(k)
                        continue
                    fresh.append(e)
                    if not learning and radio not in first_contact:
                        new_rows.append(e)
                first_radios = {e["radio"] for e in entries} & first_contact
            if not fresh and not touch and not first_radios:
                return []
            with self.store._lock, self.store.cx:      # all-or-nothing; RAM follows only on success
                cx = self.store.cx
                cx.executemany("UPDATE area_devices SET last_seen=?, n=n+1 WHERE radio=? AND dev_key=?",
                               [(now, r, k) for r, k in touch])
                cx.executemany("INSERT OR IGNORE INTO area_devices(radio,dev_key,first_seen,last_seen,n) "
                               "VALUES(?,?,?,?,1)", [(e["radio"], e["dev_key"], now, now) for e in fresh])
                cx.executemany("INSERT INTO area_new(ts,radio,dev_key,label,detail,source) VALUES(?,?,?,?,?,?)",
                               [(now, e["radio"], e["dev_key"], str(e.get("label") or "")[:80],
                                 str(e.get("detail") or "")[:200], source[:40]) for e in new_rows])
                settle = LEARN_S if scan else 0.0
                cx.executemany("INSERT INTO area_learn(radio, learned_s) VALUES(?,?) ON CONFLICT(radio) "
                               "DO UPDATE SET learned_s=MAX(learned_s, excluded.learned_s)",
                               [(r, settle) for r in first_radios])
            with self._mu:
                for e in fresh:
                    k = (e["radio"], e["dev_key"])
                    if k not in self._known:
                        self._known.add(k)
                        self._count[k[0]] = self._count.get(k[0], 0) + 1
                    self._touched[k] = now
                for k in touch:
                    self._touched[k] = now
                for r in first_radios:
                    self._learned_s[r] = max(self._learned_s.get(r, 0.0), LEARN_S if scan else 0.0)
                if len(self._touched) > 300_000:
                    self._touched.clear()
            return new_rows

    def ack(self, new_id: int) -> bool:
        with self.store._lock, self.store.cx:
            cur = self.store.cx.execute("UPDATE area_new SET acked=? WHERE id=? AND acked IS NULL",
                                        (self.clock(), int(new_id)))
            return cur.rowcount == 1

    def forget(self) -> None:
        with self._wlock:
            with self.store._lock, self.store.cx:
                for t in ("area_devices", "area_new", "area_learn"):
                    self.store.cx.execute(f"DELETE FROM {t}")
            with self._mu:
                self._known, self._count, self._learned_s, self._touched = set(), {}, {}, {}
    # ---- dashboard scan findings -> entries -----------------------------------
    def entries_from_finding(self, space: str, kind: str, data: dict) -> list[dict]:
        data = data if isinstance(data, dict) else {}
        out = []
        if kind == "ble_devices":
            for d in data.get("devices") or []:
                if isinstance(d, dict) and d.get("addr"):
                    a = str(d["addr"]).lower()
                    out.append({"radio": "ble", "dev_key": self.keyfn("ble", None, a), "random": bool(d.get("random")),
                                "label": f"{d['name']} ({a})" if d.get("name") else a,
                                "detail": f"{d['rssi']} dBm" if isinstance(d.get("rssi"), (int, float)) else ""})
        elif kind == "wifi_survey":
            for a in data.get("aps") or []:
                if isinstance(a, dict) and a.get("bssid"):
                    b = str(a["bssid"]).lower()
                    out.append({"radio": "wifi", "dev_key": self.keyfn("wifi", "ap", b), "random": laa(b),
                                "label": f"{a['ssid']} ({b})" if a.get("ssid") else b,
                                "detail": f"Wi-Fi network, channel {a.get('channel')}" if a.get("channel") else "Wi-Fi network"})
        elif kind == "hosts":
            for h in data.get("hosts") or []:
                if isinstance(h, dict) and h.get("mac"):
                    m = str(h["mac"]).lower()
                    label = " ".join(str(x) for x in (h.get("ip"), h.get("hostname") or h.get("vendor"), f"({m})") if x)
                    out.append({"radio": "host", "dev_key": self.keyfn("host", None, m), "random": laa(m) and not h.get("vendor"),
                                "label": label, "detail": f"on {space}"})
        elif kind == "iot_devices":
            for d in data.get("devices") or []:
                if isinstance(d, dict) and d.get("model") is not None:
                    pid = f"{d.get('model')}:{d.get('id', '')}"
                    out.append({"radio": "ism", "dev_key": self.keyfn("ism", "ism", pid), "label": str(d.get("model")),
                                "detail": f"id {d.get('id', '')}"})
        elif kind == "subghz":
            for d in data.get("received") or []:
                if isinstance(d, dict) and d.get("protocol") and d.get("key"):
                    pid = f"{d['protocol']}:{d['key']}"
                    out.append({"radio": "subghz", "dev_key": self.keyfn("subghz", None, pid),
                                "label": str(d["protocol"]), "detail": f"remote {str(d['key'])[:16]}"})
        return out

    def observe_finding(self, space: str, kind: str, data: dict) -> list[dict]:
        entries = self.entries_from_finding(space, kind, data)
        return self.observe(entries, f"scan:{space}") if entries else []
