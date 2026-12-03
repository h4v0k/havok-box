"""Watch mode (stationary neighborhood radio monitor, BlueWatch-style). Pure helpers, no I/O.

Receive only. Builds pinned argv for the SDR and turns tool output into observations; the
WardriveService runs them in its "watch" mode next to the BLE, Kismet and GPS collectors.

- ISM sensors: rtl_433 windows hopping 315 / 433.92 / 915 MHz. Only model, id, RSSI and a coarse
  kind are kept (never readings), same rule as the TPMS helper.
- Jamming: per-band noise floor (rtl_power medians). A band is flagged when its last three sweeps
  all sit well above its own learned baseline. Elevated sweeps never feed the baseline.
- New devices: a device not heard in any earlier watch session nor in this session's first half
  hour (the learning period), close by, and heard across a couple of minutes.
- Radar: live devices sorted by signal strength into close / near / far rings.
"""
from __future__ import annotations

import collections
import json
import statistics
import threading

ISM_FREQS = ("433.92M", "315M", "915M")
ISM_WINDOW_S = 40
JAM_BANDS = ("315", "433", "915")
JAM_THRESH_DB = 10.0
JAM_CONSEC = 3
JAM_MIN_BASELINE = 10
JAM_HISTORY = 120
LEARN_S = 1800          # first 30 min of a watch session: everything is "settling in"
NEW_MIN_RSSI = -65      # dBm: "close by" (roughly the same house or yard)
NEW_MIN_SPAN_S = 120    # heard across at least two minutes
LIVE_WINDOW_S = 300     # radar shows devices heard in the last 5 minutes
LIVE_CAP = 3000
RINGS = ((-60, "close"), (-75, "near"))   # else "far"


def ism_argv(freq: str, seconds: int = ISM_WINDOW_S, hw=None) -> list[str]:
    from ..tools.sdr import dev_args
    if freq not in ISM_FREQS:
        raise ValueError(f"unsupported frequency {freq}")
    return ["rtl_433"] + dev_args(hw) + ["-F", "json", "-M", "level", "-T", str(int(seconds)), "-f", freq]


_KINDS = (
    ("keyfob", ("keyfob", "car-remote", "car remote", "remote")),
    ("meter", ("ert", "scm", "idm", "neptune", "m-bus", "mbus", "meter")),
    ("smoke", ("smoke",)),
    ("security", ("door", "window", "honeywell", "interlogix", "2gig", "dsc", "visonic", "alarm",
                  "motion", "pir", "contact", "security")),
    ("doorbell", ("doorbell", "chime", "bell")),
    ("weather", ("acurite", "lacrosse", "la crosse", "ambient", "fineoffset", "fine offset", "oregon",
                 "bresser", "nexus", "infactory", "prologue", "thermo", "hygro", "rain", "wind",
                 "weather", "temperature", "ws")),
)


def ism_kind(model: str, typ: str | None = None) -> str:
    if (typ or "").upper() == "TPMS":
        return "tpms"
    m = (model or "").lower()
    for kind, words in _KINDS:
        if any(w in m for w in words):
            return kind
    return "sensor"


def parse_ism(stdout: str | None) -> list[dict]:
    """rtl_433 -F json lines -> [{model, id, rssi, kind}], one per (model, id), strongest RSSI."""
    best: dict[tuple, dict] = {}
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if not isinstance(d, dict):
            continue
        model = str(d.get("model") or "").strip()[:40]
        dev_id = d.get("id", d.get("device"))
        if not model or dev_id is None or isinstance(dev_id, (dict, list)):
            continue
        rssi = d.get("rssi")
        rssi = float(rssi) if isinstance(rssi, (int, float)) and rssi == rssi else None
        rec = {"model": model, "id": str(dev_id)[:24], "rssi": rssi,
               "kind": ism_kind(model, d.get("type"))}
        k = (rec["model"], rec["id"])
        if k not in best or (rssi is not None and (best[k]["rssi"] is None or rssi > best[k]["rssi"])):
            best[k] = rec
    return list(best.values())


class Jamming:
    """Per-band baseline of noise-floor medians; flags a band that stays well above it."""

    def __init__(self, seed: dict | None = None):
        self.hist = {b: collections.deque(maxlen=JAM_HISTORY) for b in JAM_BANDS}
        self.recent = {b: collections.deque(maxlen=JAM_CONSEC) for b in JAM_BANDS}
        self.flagged = {b: False for b in JAM_BANDS}
        self.lock = threading.Lock()   # SDR thread observes, HTTP thread reads state()
        for b, vals in (seed or {}).items():
            if b not in self.hist:
                continue
            vals = [float(v) for v in vals if isinstance(v, (int, float))]
            if not vals:
                continue
            mid = statistics.median(vals)   # past interference never seeds "normal"
            self.hist[b].extend(v for v in vals if v < mid + JAM_THRESH_DB)

    def baseline(self, band: str) -> float | None:
        h = list(self.hist.get(band) or [])
        return statistics.median(h) if h and len(h) >= JAM_MIN_BASELINE else None

    def observe(self, band: str, median_db: float) -> str | None:
        """Feed one sweep. Returns an alert detail the first time a band is flagged, else None."""
        if band not in self.hist or median_db is None:
            return None
        with self.lock:
            return self._observe(band, median_db)

    def _observe(self, band: str, median_db: float) -> str | None:
        base = self.baseline(band)
        high = base is not None and median_db >= base + JAM_THRESH_DB
        self.recent[band].append((median_db, high))
        if not high:
            self.hist[band].append(median_db)   # a jammer never becomes the new normal
        is_jam = len(self.recent[band]) == JAM_CONSEC and all(h for _, h in self.recent[band])
        if is_jam and not self.flagged[band]:
            self.flagged[band] = True
            return (f"{band} MHz noise is {median_db - base:.0f} dB above normal for "
                    f"{JAM_CONSEC} sweeps in a row (key-fob or alarm jammer?)")
        if not is_jam and not high:
            self.flagged[band] = False
        return None

    def state(self) -> list[dict]:
        with self.lock:
            return self._state()

    def _state(self) -> list[dict]:
        out = []
        for b in JAM_BANDS:
            now = self.recent[b][-1][0] if self.recent[b] else None
            base = self.baseline(b)
            out.append({"band": b, "now_db": None if now is None else round(now, 1),
                        "baseline_db": None if base is None else round(base, 1),
                        "learning": base is None, "jamming": self.flagged[b]})
        return out


def ring(rssi) -> str:
    if not isinstance(rssi, (int, float)):
        return "far"
    for limit, name in RINGS:
        if rssi >= limit:
            return name
    return "far"


class Live:
    """RAM-only view of what's around right now (names included; never written to disk)."""

    def __init__(self, familiar=(), knows=None):
        self.familiar = set(familiar)
        self.knows = knows               # (radio, key) -> bool: the area cache
        self.rows: dict[str, dict] = {}
        self.lock = threading.Lock()   # collector threads write, the HTTP thread reads

    def row(self, key: str) -> dict | None:
        with self.lock:
            r = self.rows.get(key)
            return dict(r) if r else None

    def name_of(self, key: str) -> str | None:
        with self.lock:
            r = self.rows.get(key)
            return r["name"] if r else None

    def seen(self, *a, **k) -> dict:
        with self.lock:
            return self._seen(*a, **k)

    def _seen(self, key: str, radio: str, kind: str | None, rssi, ts: float, name: str | None = None,
             random_addr: bool = False, extra: str | None = None) -> dict:
        r = self.rows.get(key)
        if r is None:
            if len(self.rows) >= LIVE_CAP:
                self._prune(ts)
                if len(self.rows) >= LIVE_CAP:
                    return {}
            r = self.rows[key] = {"key": key, "radio": radio, "kind": kind, "name": None, "rssi": None,
                                  "first": ts, "last": ts, "random": bool(random_addr),
                                  "familiar": key in self.familiar or bool(self.knows and self.knows(radio, key)),
                                  "flagged": False, "extra": None}
        r["last"] = max(r["last"], ts)
        r["first"] = min(r["first"], ts)
        if isinstance(rssi, (int, float)):
            r["rssi"] = rssi   # latest reading: the radar shows where it is now
        if name:
            r["name"] = str(name)[:40]
        if kind and not r["kind"]:
            r["kind"] = kind
        if extra:
            r["extra"] = str(extra)[:40]
        return r

    def prune(self, now: float) -> None:
        with self.lock:
            self._prune(now)

    def _prune(self, now: float) -> None:
        cut = now - LIVE_WINDOW_S
        for k in [k for k, r in self.rows.items() if r["last"] < cut and not r["flagged"]]:
            del self.rows[k]

    def mark(self, r: dict, **fields) -> None:
        with self.lock:
            r.update(fields)

    def is_new_alert(self, r: dict, session_age_s: float) -> bool:
        """New, close and lingering, after the learning period. Rotating BLE addresses never count."""
        with self.lock:
            return self._is_new(r, session_age_s)

    def _is_new(self, r: dict, session_age_s: float) -> bool:
        if not r or r["familiar"] or r["flagged"] or r["random"] or session_age_s < LEARN_S:   # learning
            return False
        if not isinstance(r["rssi"], (int, float)) or r["rssi"] < NEW_MIN_RSSI:
            return False
        return r["last"] - r["first"] >= NEW_MIN_SPAN_S

    def radar(self, now: float) -> list[dict]:
        cut = now - LIVE_WINDOW_S
        with self.lock:
            rows = [dict(r) for r in self.rows.values() if r["last"] >= cut]
        rows.sort(key=lambda r: (r["rssi"] is None, -(r["rssi"] or -200)))
        return [{"key": r["key"][-10:], "radio": r["radio"], "kind": r["kind"], "name": r["name"],
                 "rssi": r["rssi"], "ring": ring(r["rssi"]), "age_s": int(now - r["last"]),
                 "new": not r["familiar"], "extra": r["extra"]} for r in rows[:150]]
