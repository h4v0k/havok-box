"""WardriveService — receive-only drive sessions (docs/design-wardrive.md + resolutions).

Start: hold the radio lanes (fails if a job is using them), void unconsumed approvals, switch the
orchestrator to passive-only, tell the Marauder `stopscan` (a killed deauth keeps transmitting
until it hears that), open the session row, start the GPS reader and the collector threads.
Stop (or watchdog shutdown): stop collectors and kill their process groups, close the session,
then release the lanes and the passive-only lock — in that order, so nothing active can slip in
while a radio is still listening.

Collectors (all recon.passive; pinned argv built by the tested modules):
- Kismet devices + alerts every 10 s (read-only key via header file; Kismet tags its own GPS)
- BLE: the Sniffle helper in 20 s windows (pcap deleted after parsing)
- RF floor: rtl_power sweeps every 60 s, recorded only
- Track: GPS fix → TrackRecorder (25 m / 10 s); "GNSS degraded" is a note, never an alert
- Follow-me: every 60 s over your stops in this + the previous 24 h of sessions
Watch mode (parked neighborhood monitor): BLE (+ drone Remote ID), Kismet, rtl_433 sensors on
315/433/915 MHz, LoRa nodes the Meshtastic bridge has heard, and per-band jamming checks. Names
live in RAM only (watch.Live); the disk keeps the same keyed-HMAC rows as a drive.
"""
from __future__ import annotations

import collections
import glob
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time

from ..store import new_id
from . import followme, geo, kismet_poll, rf_floor, trackers, watch
from .db import CELL_CAP
from .gps import GpsReader, GpsState

KISMET_EVERY_S = 10
BLE_WINDOW_S = 20
RF_EVERY_S = 60
FOLLOW_EVERY_S = 60
START_GRACE_S = 120          # devices seen in the first 2 min are "present at start"
LANES = ("wifi", "ble", "esp", "sdr", "subghz")


class GroupRunner:
    """Runs collector argv in its own process group and remembers it, so Stop can kill the whole
    group (timeout -> sniff_receiver -> tshark), not just the helper (design #4)."""
    def __init__(self):
        self._procs: set = set()
        self._lock = threading.Lock()

    def __call__(self, argv: list[str], timeout: float) -> str:
        try:
            p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                 start_new_session=True)
        except OSError:
            return ""
        with self._lock:
            self._procs.add(p)
        try:
            out, _ = p.communicate(timeout=timeout)
            return out or ""
        except subprocess.TimeoutExpired:
            self._kill(p)
            return ""
        finally:
            with self._lock:
                self._procs.discard(p)

    @staticmethod
    def _kill(p) -> None:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(p.pid, sig)
            except (ProcessLookupError, PermissionError):
                return
            try:
                p.wait(timeout=3)
                return
            except subprocess.TimeoutExpired:
                continue

    def kill_all(self) -> None:
        with self._lock:
            procs = list(self._procs)
        for p in procs:
            self._kill(p)


default_runner = GroupRunner


class WardriveError(RuntimeError):
    pass


class WardriveService:
    def __init__(self, db, jobs, orch, store, hw: dict, scope=None, mine=(), runner=None,
                 popen=None, wall=time.time, mono=time.monotonic, gps_reader_factory=None,
                 retention_days: int = 7, clock_floor: float = 1_793_000_000,
                 notifier=None, alpr_path: str | None = None, quiet_zones=()):
        self.db, self.jobs, self.orch, self.store = db, jobs, orch, store
        self.hw, self.scope = hw, scope
        self.runner = runner if runner is not None else GroupRunner()
        # Wardrive never writes the evidence table (it is published, design #9): local notes only.
        self.notes = collections.deque(maxlen=50)
        self.wall, self.mono = wall, mono
        self.retention_days, self.clock_floor = retention_days, clock_floor
        self.gps = GpsState(clock=mono)
        self._reader_factory = gps_reader_factory or (
            lambda st: GpsReader(st, popen=popen or subprocess.Popen, clock=mono))
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self.reader = None
        self.sid = None
        self.started_mono = None
        self.track = None
        self.plain: dict[str, str] = {}          # dev_key -> plaintext, RAM only (alerted devices)
        self.kinds: dict[str, str] = {}          # dev_key -> tracker class
        self.present_at_start: set[str] = set()
        mine_ids = {m.lower() for m in mine}
        if scope is not None:
            mine_ids |= set(scope.bssids) | set(scope.ble)
        self.mine_ids = mine_ids
        # ---- Drive Guard (Phase 5) ----
        self.mode = None                   # "drive" | "sentry" while running
        self.notifier = notifier
        self.alpr_path = alpr_path
        self.alpr_index = None
        self.alpr_warner = None
        self.alpr_near = None              # {"id","dist_m","mono"}
        self.quiet_zones = [z for z in quiet_zones if isinstance(z, dict)]
        self._recent_pts = collections.deque(maxlen=60)
        self.last_exposure = None          # latest drive's exposure card (RAM, with plaintext)
        self.drones = None                 # remoteid.DroneTracker, set when available
        self.watch = None                  # watch.Live while a watch session runs (RAM only)
        self.jam = None                    # watch.Jamming while a watch session runs
        self.mesh_nodes_path = None        # set by the server: the LoRa bridge's nodes.json
        self.area = None                   # area.AreaCache (set by the server): what's normal here
        self._speed_hist = collections.deque(maxlen=120)   # (mono, speed or None)
        self._reset_guard()

    def _reset_guard(self):
        self.anchor = None
        self._anchor_fixes = []
        self._far_count = 0
        self._fast_since = None
        self._moved_alerted = False
        self._tracker_seen: dict[str, float] = {}       # sentry: tracker key -> first mono seen
        self._tpms_windows = collections.Counter()               # freq -> windows run
        self._tpms_heard: dict = collections.defaultdict(collections.Counter)  # key -> freq -> n
        self._last_floor = None
        self._sdr_i = 0
        # exposure accumulator (Phase 6 #1-#3): radio -> windows while moving + devices heard
        self._expo = {r: {"windows": 0, "devs": {}} for r in ("wifi", "ble")}   # tpms_<band> added lazily

    # ---- lifecycle ---------------------------------------------------------
    def _sample(self) -> None:
        """Speed history for the server-side touch lock. Runs always (not just during a drive),
        so 'just stopped a drive at 55 mph' can't read as parked (Guard review #1)."""
        fix = self.gps.fix()
        self._speed_hist.append((self.mono(), fix.get("speed") if (fix.get("mode") or 0) >= 2 else None))

    def _ensure_reader(self) -> None:
        if self.reader is None:
            self.reader = self._reader_factory(self.gps)
            self.reader.start()

    def start_gps(self) -> None:
        """Boot: gpsd reader + 1 Hz speed sampler run for the life of the server (receive-only)."""
        self._ensure_reader()
        self._persistent_reader = True

        def sampler():
            while True:
                try:
                    self._sample()
                except Exception:
                    pass
                time.sleep(1)
        threading.Thread(target=sampler, daemon=True, name="wardrive-gps-sampler").start()

    def boot(self) -> None:
        """Server start: abort sessions left running, silence the Marauder, purge old drives."""
        n = self.db.abort_running(self.wall())
        if n:
            self._note(f"boot: {n} unfinished session(s) marked aborted")
        self._marauder_stop()
        self._clean_ble_scratch()
        self.purge()

    def live_distance_m(self) -> float:
        return self.track.distance_m if (self.sid and self.track) else 0.0

    def running(self) -> bool:
        return self.sid is not None

    def start(self, note: str = "", mode: str = "drive") -> str:
        if mode not in ("drive", "sentry", "watch"):
            raise WardriveError("mode must be drive, sentry or watch")
        with self._lock:
            if self.sid is not None:
                raise WardriveError("a session is already running")
            if any(t.is_alive() for t in self._threads):
                raise WardriveError("the last drive is still shutting down; try again in a moment")
            if not self.jobs.hold(LANES):
                raise WardriveError("a scan is using the radios; wait for it to finish")
            try:
                self.store.void_unconsumed_approvals()
                self.orch.passive_only = True
                self._marauder_stop()
                sid = self.db.start_session(note, self.wall(), mode=mode)
            except Exception:
                self.orch.passive_only = False
                self.jobs.release(LANES)
                raise
            self.sid, self.started_mono = sid, self.mono()
            self._capping = False
            self.mode = mode
            self._reset_guard()
            self.alpr_warner = self._new_warner()
            self.track = geo.TrackRecorder()
            self.plain, self.kinds, self.present_at_start = {}, {}, set()
            self._watch_init()
            self._stop.clear()
            try:
                self._ensure_reader()
            except Exception as exc:
                self.db.end_session(sid, "failed", 0, self.wall())
                self.sid, self.reader = None, None
                self.orch.passive_only = False
                self.jobs.release(LANES)
                raise WardriveError(f"GPS reader failed to start: {exc}")
            self._start_threads()
            self._note(f"session {sid} started (radios held, passive only)")
            return sid

    def _collectors(self):
        if self.mode == "watch":    # parked neighborhood monitor: everything that listens, no follow-me
            return ((self.tick_track, 1), (self.tick_kismet, KISMET_EVERY_S), (self.tick_ble, 0),
                    (self.tick_watch_sdr, 0), (self.tick_watch_mesh, WATCH_MESH_EVERY_S))
        if self.mode == "sentry":   # power (Guard #9): BLE + GPS, a sparse TPMS check, sentry rules
            return ((self.tick_track, 1), (self.tick_ble, 0), (self.tick_sentry, 10),
                    (self.tick_sdr_sentry, 0))
        return ((self.tick_track, 1), (self.tick_kismet, KISMET_EVERY_S), (self.tick_ble, 0),
                (self.tick_sdr, 0), (self.tick_follow, FOLLOW_EVERY_S))

    def _start_threads(self):
        self._threads = [threading.Thread(target=self._loop, args=(fn, every), daemon=True,
                                          name=f"wardrive-{fn.__name__}")
                         for fn, every in self._collectors()]
        for t in self._threads:
            t.start()

    def _ble_hook(self, devices, fix, ts):
        """Drone Remote ID from BLE legacy advertising (Phase 6 #7-#10). Operator location stays
        in the tracker (RAM, 10-min TTL); alerts carry distance only, never coordinates of the pilot."""
        from . import remoteid
        if self.drones is None:
            self.drones = remoteid.DroneTracker()
        for d in devices:
            msgs = [m for m in (remoteid.parse_service_data(h) for h in (d.get("service_data") or [])) if m]
            if not msgs or not d.get("addr"):
                continue
            addr = d["addr"].lower()
            self.drones.update(addr, msgs, ts)
            key = self.db.dev_key("ble", "drone", addr)
            if fix.get("lat") is None:
                continue
            dwell = self.drones.near_for(addr, fix["lat"], fix["lon"], ts)
            if dwell and dwell >= 300:
                self.plain[key] = addr
                self._alert("drone", "medium", key, addr,
                            f"A drone has stayed within 300 m for {int(dwell // 60)} min")

    def _trim_plain(self):
        """After a drive only devices that raised an alert keep a plaintext id in RAM."""
        try:
            alerted = {r["dev_key"] for r in self.db.query("SELECT DISTINCT dev_key FROM alerts")}
        except Exception:
            alerted = set()
        self.plain = {k: v for k, v in self.plain.items() if k in alerted}

    def _safe_exposure(self):
        try:
            self.build_exposure()
        except Exception as exc:
            self._note(f"exposure report: {exc}")

    def _halt_collectors(self):
        """Stop collector threads and their process groups, but keep lanes + passive-only."""
        self._stop.set()
        kill = getattr(self.runner, "kill_all", None)
        if kill:
            kill()
        for t in self._threads:
            t.join(timeout=10)
        if any(t.is_alive() for t in self._threads) and kill:
            kill()
            for t in self._threads:
                t.join(timeout=10)
        return not any(t.is_alive() for t in self._threads)

    def switch_mode(self, mode: str, note: str = "") -> str:
        """Drive <-> sentry in place (Guard #5): end one row, start the next, radios stay held
        the whole time so no job can grab one in the gap."""
        with self._lock:
            if self.sid is None:
                raise WardriveError("no session running")
            if mode not in ("drive", "sentry", "watch"):
                raise WardriveError("mode must be drive, sentry or watch")
            if mode == self.mode:
                return self.sid
            if not self._halt_collectors():
                raise WardriveError("a collector is still stopping; try again in a moment")
            self._record_own_tpms()
            self._safe_exposure()
            self._watch_save_learning()
            self.db.end_session(self.sid, "switched", self.track.distance_m if self.track else 0, self.wall())
            sid = self.db.start_session(note, self.wall(), mode=mode)
            self.sid, self.mode, self.started_mono = sid, mode, self.mono()
            self.track = geo.TrackRecorder()
            self.present_at_start = set()
            self._watch_init()
            self._reset_guard()
            self.alpr_warner = self._new_warner()
            self._stop.clear()
            self._start_threads()
            self._note(f"switched to {mode}")
            return sid

    def stop(self, status: str = "stopped", sid: str | None = None) -> None:
        with self._lock:
            if self.sid is None or (sid is not None and sid != self.sid):
                return   # e.g. a late cap-stop must not end a newer session
            self._record_own_tpms()
            if status == "stopped":
                self._safe_exposure()          # aborted/capped/failed drives get no report
            self._stop.set()
            if self.reader and not getattr(self, "_persistent_reader", False):
                self.reader.stop()
                self.reader = None
            kill = getattr(self.runner, "kill_all", None)
            if kill:
                kill()                         # whole process groups: Sniffle, tshark, rtl_power, curl
            for t in self._threads:
                t.join(timeout=10)
            if any(t.is_alive() for t in self._threads):
                if kill:
                    kill()
                for t in self._threads:
                    t.join(timeout=10)
            self._clean_ble_scratch()
            self._watch_save_learning()
            self._trim_plain()
            if self.mode == "watch":
                self.plain = {}                # a watch keeps no plain IDs once it stops
            self.db.end_session(self.sid, status, self.track.distance_m if self.track else 0, self.wall())
            self._note(f"session {self.sid} {status}, "
                                       f"{(self.track.distance_m if self.track else 0) / 1000:.1f} km")
            alive = any(t.is_alive() for t in self._threads)
            self.sid, self.mode, self.alpr_near = None, None, None
            if not alive:
                self.watch = self.jam = None    # names were RAM-only; gone with the session
                self._threads = []
                self.orch.passive_only = False      # only after every collector is down
                self.jobs.release(LANES)
            else:
                # A collector refused to die: keep the radios held and passive-only on; start()
                # refuses until it's gone. Logged so the operator knows why.
                self._note("a collector is still running; radios stay held until it exits")
                threading.Thread(target=self._release_when_down, daemon=True).start()
            self.purge()

    def _release_when_down(self) -> None:
        for t in self._threads:
            t.join()
        with self._lock:
            if self.sid is None:
                self.watch = self.jam = None
                self._threads = []
                self.orch.passive_only = False
                self.jobs.release(LANES)

    def _loop(self, fn, every) -> None:
        while not self._stop.is_set():
            try:
                fn()
            except Exception as exc:          # a collector error must not end the drive
                self._note(f"{fn.__name__}: {exc}")
            if every:
                self._stop.wait(every)

    # ---- helpers -----------------------------------------------------------
    def _note(self, text: str) -> None:
        self.notes.appendleft({"ts": self.wall(), "text": str(text)[:200]})

    def _clean_ble_scratch(self) -> None:
        """Remove Sniffle pcaps a killed helper never got to delete (privacy #9)."""
        wd = self.hw.get("work_dir") or ""
        if not wd:
            return
        for d in glob.glob(os.path.join(wd, "ble_*")):
            shutil.rmtree(d, ignore_errors=True)

    def purge(self) -> int:
        """Retention for box tables AND Kismet's own logs (plaintext MACs), only with a set clock."""
        now, ok = self.wall(), self.wall() >= self.clock_floor
        n = self.db.purge(self.retention_days, now, ok)
        if ok:
            cutoff = now - self.retention_days * 86400
            for f in glob.glob(os.path.join(self.hw.get("kismet_log_dir") or "/nonexistent", "*.kismet*")):
                try:
                    if os.path.getmtime(f) < cutoff:
                        os.remove(f)
                except OSError:
                    pass
        return n

    def kismet_logs_for(self, session: dict) -> list[str]:
        start = session["started"]
        end = (session.get("ended") or self.wall()) + 3600
        out = []
        for f in glob.glob(os.path.join(self.hw.get("kismet_log_dir") or "/nonexistent", "*.kismet")):
            try:
                if start <= os.path.getmtime(f) <= end:
                    out.append(f)
            except OSError:
                pass
        return sorted(out, key=os.path.getmtime)

    def delete_session(self, sid: str) -> bool:
        rows = self.db.query("SELECT * FROM wardrive_sessions WHERE id=?", (sid,))
        if not rows or not self.db.delete_session(sid):
            return False
        for f in self.kismet_logs_for(rows[0]):
            for g in glob.glob(f + "*"):
                try:
                    os.remove(g)
                except OSError:
                    pass
        return True

    def _marauder_stop(self) -> None:
        self.runner([sys.executable, "-m", "havokbox.helpers.marauder", "stop",
                     "--port", self.hw.get("marauder_port", "")], 10)

    def _now(self, fix=None) -> float:
        fix = fix or self.gps.fix()
        return fix.get("ts") or self.wall()   # prefer GPS time (#8)

    def _early(self) -> bool:
        return self.mono() - (self.started_mono or 0) < START_GRACE_S

    def _obs(self, radio, kind, dev_id, rssi, lat, lon, ts, name=None, tclass=None,
             live_name=None, random_addr=False, extra=None):
        key = self.db.dev_key(radio, kind, dev_id)
        w = self.watch
        if self.mode == "watch" and w is not None:
            self._watch_seen(w, key, radio, tclass or kind, rssi, ts, live_name or name,
                             random_addr or (radio == "wifi" and _laa(dev_id)), extra)
        if tclass:
            self.kinds[key] = tclass
        # RAM only, capped; cleared at stop except for devices that raised an alert (Phase 6 #2)
        if key in self.plain or len(self.plain) < 5000:
            self.plain[key] = dev_id.lower()
        self._seen_keys = getattr(self, "_seen_keys", set())
        if self._early():
            self.present_at_start.add(key)
        return {"radio": radio, "dev_key": key, "ts": ts, "rssi": rssi, "lat": lat, "lon": lon,
                "cell": geo.cell_id(lat, lon) if lat is not None and lon is not None else "nofix",
                "name": name if (radio == "wifi" and kind == "ap") else None,   # privacy (#9)
                "kind": tclass or kind}

    def _store_obs(self, obs) -> None:
        if not obs or self.sid is None:
            return
        if self.mode == "watch":
            self._area_feed(obs)
        sid = self.sid
        if self.db.add_cells(sid, obs) >= CELL_CAP and not getattr(self, "_capping", False):
            self._capping = True
            self._alert("cap", "high", None, None, f"session reached {CELL_CAP} rows; collection stopped")
            threading.Thread(target=self.stop, kwargs={"status": "capped", "sid": sid}, daemon=True).start()

    def _alert(self, kind, severity, dev_key, dev_plain, detail, fix=None) -> bool:
        if self.sid is None:
            return False               # a collector finishing after stop: nothing to attach it to
        fix = fix or self.gps.fix()
        ts = self._now(fix)
        new = self.db.add_alert(self.sid, ts, kind, severity, dev_key or "-", dev_plain, detail,
                                fix.get("lat"), fix.get("lon"), kismet_poll.alert_bucket(ts))
        if new and self.notifier is not None and getattr(self.notifier, "enabled", False) and \
                (severity == "high" or self.mode == "sentry" or
                 (self.mode == "watch" and severity == "medium")):   # parked: jamming / Wi-Fi attacks
            try:
                self.notifier.send(f"{kind}:{dev_key}", kind, severity, f"{phrase_for(kind)} — {detail}",
                                   ts, fix.get("lat"), fix.get("lon"))
            except Exception as exc:
                self._note(f"notify: {type(exc).__name__}")
        return new

    def _quiet(self, fix) -> bool:
        if fix.get("lat") is None:
            return False
        return any(geo.haversine_m(fix["lat"], fix["lon"], z.get("lat", 0), z.get("lon", 0))
                   <= float(z.get("radius_m", 200)) for z in self.quiet_zones)

    # ---- collectors --------------------------------------------------------
    def tick_track(self) -> None:
        fix = self.gps.fix()
        if not getattr(self, "_persistent_reader", False):
            self._sample()          # no boot sampler (tests / ad-hoc): sample here instead
        if fix.get("lat") is None or (fix.get("mode") or 0) < 2 or self.sid is None or self.track is None:
            return
        self._recent_pts.append((fix["lat"], fix["lon"]))
        if self.mode == "drive" and self.alpr_warner is not None:
            hit = self.alpr_warner.update(self._now(fix), fix["lat"], fix["lon"], fix.get("speed") or 0,
                                          fix.get("track"), list(self._recent_pts))
            if hit:
                self.alpr_near = {"id": str(hit["id"]), "dist_m": int(hit["dist_m"]), "mono": self.mono()}
        p = self.track.offer(self._now(fix), fix["lat"], fix["lon"], fix.get("mode"))
        if p:
            self.db.add_track(self.sid, p["ts"], p["lat"], p["lon"], p["fixq"], fix.get("degraded"))

    def tick_kismet(self) -> None:
        fix = self.gps.fix()
        obs = []
        raw = self.runner(kismet_poll.devices_argv(self.hw, since_s=KISMET_EVERY_S), 15)
        ok = bool(raw and raw.strip().startswith(("[", "{")))
        for d in kismet_poll.parse_devices(raw):
            if not d.get("dev_id"):
                continue
            # Where WE are now (Kismet's location is a lifetime average) and OUR time base, so
            # Wi-Fi observations line up with the track and stops (review #3, #4).
            obs.append(self._obs("wifi", d.get("kind"), d["dev_id"], d.get("rssi"), fix.get("lat"),
                                 fix.get("lon"), self._now(fix), name=d.get("name")))
        self._store_obs(obs)
        if ok:   # a successful poll is a window even when nothing was heard
            self._expo_window("wifi", [{"dev_key": o["dev_key"], "plain": self.plain.get(o["dev_key"]),
                                        "name": o.get("name"), "kind": o.get("kind")} for o in obs])
        for a in kismet_poll.parse_alerts(self.runner(kismet_poll.alerts_argv(self.hw), 15)):
            dev = a.get("dev_id")
            self._alert(a["kind"], a.get("severity", "medium"), dev, dev, a.get("detail"), fix)

    def tick_ble(self) -> None:
        argv = [sys.executable, "-m", "havokbox.helpers.ble_scan", "--sniffle-dir",
                self.hw.get("sniffle_dir", ""), "--port", self.hw.get("sniffle_port", ""),
                "--seconds", str(BLE_WINDOW_S), "--work-dir", self.hw.get("work_dir", "")]
        out = self.runner(argv, BLE_WINDOW_S + 30)
        ble_ok = False
        try:
            parsed = json.loads(out) if out else None
            devices = parsed.get("devices", []) if isinstance(parsed, dict) else []
            ble_ok = isinstance(parsed, dict) and not parsed.get("error")
        except (ValueError, AttributeError):
            devices = []
        fix = self.gps.fix()
        ts = self._now(fix)
        obs = [self._obs("ble", None, d["addr"], d.get("rssi"), fix.get("lat"), fix.get("lon"),
                         ts, tclass=trackers.classify(d), live_name=d.get("name"),
                         random_addr=bool(d.get("random"))) for d in devices if d.get("addr")]
        self._store_obs(obs)
        if ble_ok:
            by_addr = {d["addr"].lower(): d for d in devices if d.get("addr")}
            self._expo_window("ble", [{"dev_key": o["dev_key"], "plain": self.plain.get(o["dev_key"]),
                                       "name": (by_addr.get(self.plain.get(o["dev_key"]) or "") or {}).get("name"),
                                       "random": (by_addr.get(self.plain.get(o["dev_key"]) or "") or {}).get("random"),
                                       "kind": o.get("kind")} for o in obs])
        self._ble_hook(devices, fix, ts)
        if not devices:
            self._stop.wait(5)   # no dongle / no output: don't spin

    # ---- watch mode (parked neighborhood monitor) ---------------------------------
    def _watch_init(self) -> None:
        if self.mode != "watch":
            self.watch = self.jam = None
            return
        seed = {}
        area = self.area
        # Radios the area cache hasn't fully learned keep learning (silently) until they've had
        # 30 min of watching in total; short watches add up (area_learn).
        self._watch_learn = {r: (area.settled_s(r) if area is not None else 0.0)
                             for r in ("ble", "wifi", "ism", "tpms", "lora")
                             if area is None or area.settled_s(r) < watch.LEARN_S}
        try:
            since = self.wall() - 7 * 24 * 3600
            for r in self.db.query("SELECT f.band, f.median_db FROM rf_floor f JOIN wardrive_sessions s "
                                   "ON s.id=f.session_id WHERE s.mode='watch' AND f.ts >= ? ORDER BY f.ts",
                                   (since,)):
                seed.setdefault(r["band"], []).append(r["median_db"])
        except Exception as exc:
            self._note(f"watch history: {type(exc).__name__}")
        self.watch = watch.Live(knows=(lambda radio, key: area.knows(radio, key)) if area else None)
        self.jam = watch.Jamming(seed)
        self._watch_i = 0
        self._last_watch_floor = None

    def _watch_seen(self, w, key, radio, kind, rssi, ts, name, random_addr, extra) -> None:
        r = w.seen(key, radio, kind, rssi, ts, name, random_addr, extra)
        if not r:
            return
        learning = self._watch_learning(radio)
        if learning:
            w.mark(r, familiar=True)     # this radio is still learning what's normal here
        if w.is_new_alert(r, 0 if learning else watch.LEARN_S):
            w.mark(r, flagged=True)
            what = WATCH_KIND_NAMES.get(r.get("kind") or radio, WATCH_RADIO_NAMES.get(radio, "device"))
            # The alert row has no name: the area log (area_new) has the label; screen adds it from RAM.
            self._alert("new_device", "medium", key, None,
                        f"New {what} close by for {int((r['last'] - r['first']) // 60)} min, "
                        f"{int(r['rssi'])} dBm")

    def _area_feed(self, obs) -> None:
        """Remember everything a watch hears; the first sighting of a device is logged as new."""
        area, w = self.area, self.watch
        if area is None or w is None:
            return
        entries = []
        for o in obs:
            r = w.row(o["dev_key"]) or {}
            label = r.get("name")
            plain = self.plain.get(o["dev_key"])
            rnd = bool(r.get("random")) or (o["radio"] == "wifi" and _laa(plain))   # hotspots rotate too
            entries.append({"radio": o["radio"], "dev_key": o["dev_key"], "random": rnd,
                            "label": f"{label} ({plain})" if label and plain and o["radio"] in ("ble", "wifi")
                            else (label or plain),
                            "detail": " ".join(x for x in (
                                f"{int(o['rssi'])} dBm" if isinstance(o.get("rssi"), (int, float)) else "",
                                r.get("extra") or "") if x)})
        by_radio: dict[str, list] = {}
        for e in entries:
            by_radio.setdefault(e["radio"], []).append(e)
        for radio, es in by_radio.items():
            try:
                area.observe(es, "watch", learning=self._watch_learning(radio))
            except Exception as exc:
                self._note(f"area cache: {type(exc).__name__}")

    def _watch_learning(self, radio: str) -> bool:
        prior = getattr(self, "_watch_learn", {}).get(radio)
        if prior is None:
            return False
        return prior + (self.mono() - (self.started_mono or self.mono())) < watch.LEARN_S

    def _watch_save_learning(self) -> None:
        """Bank this watch's learning time so short watches add up to the 30 min."""
        area = self.area
        if self.mode != "watch" or area is None:
            return
        age = self.mono() - (self.started_mono or self.mono())
        for radio in getattr(self, "_watch_learn", {}):
            try:
                area.add_learning(radio, age)
            except Exception as exc:
                self._note(f"area learning: {type(exc).__name__}")

    def tick_watch_sdr(self) -> None:
        """One SDR thread: rtl_433 windows round the three bands, a floor sweep every 5 min."""
        if self._last_watch_floor is None or self.mono() - self._last_watch_floor >= WATCH_FLOOR_EVERY_S:
            self._last_watch_floor = self.mono()
            self.tick_watch_floor()
        if self._stop.is_set():
            return
        freq = watch.ISM_FREQS[self._watch_i % len(watch.ISM_FREQS)]
        self._watch_i += 1
        recs = watch.parse_ism(self.runner(watch.ism_argv(freq, watch.ISM_WINDOW_S, self.hw),
                                           watch.ISM_WINDOW_S + 15))
        fix = self.gps.fix()
        ts = self._now(fix)
        obs = []
        for r in recs:
            radio = "tpms" if r["kind"] == "tpms" else "ism"
            obs.append(self._obs(radio, radio, f"{r['model']}:{r['id']}", r.get("rssi"), fix.get("lat"),
                                 fix.get("lon"), ts, tclass=r["kind"], live_name=r["model"],
                                 extra=freq.rstrip("M") + " MHz"))
        self._store_obs(obs)

    def tick_watch_floor(self) -> None:
        if self.sid is None:
            return
        fix = self.gps.fix()
        for band in watch.JAM_BANDS:
            if self._stop.is_set():
                return
            m = rf_floor.parse_medians(self.runner(rf_floor.sweep_argv(band, hw=self.hw), 30))
            db = m.get("median_db")
            if db is None:
                continue
            self.db.add_rf(self.sid, self._now(fix), band, db, fix.get("lat"), fix.get("lon"))
            jam = self.jam
            detail = jam.observe(band, db) if jam is not None else None
            if detail:
                self._alert("jamming", "medium", f"band:{band}", None, detail, fix)

    def tick_watch_mesh(self) -> None:
        """LoRa nodes the Meshtastic bridge has heard (read its snapshot; never touches the radio)."""
        if not self.mesh_nodes_path:
            return
        try:
            with open(self.mesh_nodes_path) as fh:
                snap = json.load(fh)
        except (OSError, ValueError):
            return
        fix = self.gps.fix()
        now = self._now(fix)
        obs = []
        for n in (snap.get("nodes") or [])[:200] if isinstance(snap, dict) else []:
            if not isinstance(n, dict) or not n.get("id"):
                continue
            heard = n.get("last_heard_s")
            if not isinstance(heard, (int, float)) or heard > watch.LIVE_WINDOW_S:
                continue
            snr = n.get("snr")
            obs.append(self._obs("lora", "lora", str(n["id"]), None, fix.get("lat"), fix.get("lon"),
                                 now - heard, tclass="mesh", live_name=n.get("name") or n.get("short"),
                                 extra=f"SNR {snr:.0f} dB" if isinstance(snr, (int, float)) else None))
        self._store_obs(obs)

    def watch_view(self) -> dict:
        now = self._now()
        w, j = self.watch, self.jam
        if self.mode != "watch" or w is None:
            return {"running": False}
        w.prune(now)
        return {"running": True, "started_s": int(self.mono() - (self.started_mono or self.mono())),
                "learning": self.mono() - (self.started_mono or self.mono()) < watch.LEARN_S,
                "radar": w.radar(now), "bands": j.state() if j else []}

    def watch_name(self, dev_key: str) -> str | None:
        w = self.watch
        return w.name_of(dev_key) if w is not None else None

    def tick_rf(self) -> None:
        fix = self.gps.fix()
        for band in rf_floor.BANDS:
            if self._stop.is_set():
                return
            m = rf_floor.parse_medians(self.runner(rf_floor.sweep_argv(band, hw=self.hw), 30))
            if m.get("median_db") is not None:
                self.db.add_rf(self.sid, self._now(fix), band, m["median_db"], fix.get("lat"), fix.get("lon"))

    # ---- exposure report (how trackable am I) ------------------------------------
    EXPO_MIN_WINDOWS = 30
    EXPO_MIN_SPEED = 5.0       # m/s: drops the home AP, parked cars and red lights
    EXPO_CAP = 2000

    def _moving(self) -> bool:
        return ((self.gps.fix().get("speed") or 0) > self.EXPO_MIN_SPEED)

    def _expo_window(self, radio: str, devices: list[dict]) -> None:
        """One completed window while moving: count it and every device heard in it."""
        if self.mode != "drive" or not self._moving():
            return
        acc = self._expo.setdefault(radio, {"windows": 0, "devs": {}})
        acc["windows"] += 1
        for d in devices:
            key = d["dev_key"]
            e = acc["devs"].get(key)
            if e is None:
                if len(acc["devs"]) >= self.EXPO_CAP:
                    continue
                e = acc["devs"][key] = {"n": 0, "plain": d.get("plain"), "name": d.get("name"),
                                        "random": bool(d.get("random")), "kind": d.get("kind")}
            e["n"] += 1
            if d.get("name") and not e.get("name"):
                e["name"] = d["name"]

    @staticmethod
    def _advice(radio, kind, random_addr, name) -> str:
        if radio == "tpms":
            return ("Tire sensors broadcast fixed IDs and can't be turned off. That's normal; "
                    "it's why the box watches for other cars' sensors following you.")
        if radio == "wifi" and kind == "ap":
            return (f"Hotspot {name or ''} broadcasts a fixed ID everywhere you drive. Turn it off "
                    "when you don't need it, or rename it so it doesn't identify the car.").replace("  ", " ")
        if radio == "wifi":
            return "A Wi-Fi device in the car probes with a fixed address. Check its MAC randomisation setting."
        if random_addr:
            return "Bluetooth device using rotating addresses — harder to track."
        return "Bluetooth device with a fixed public address — check what it is and whether it needs to advertise."

    def build_exposure(self) -> dict | None:
        """At the end of a drive >= 5 km. Live card keeps plaintext (RAM); stored copy keeps it
        only for devices marked yours (Phase 6 #3)."""
        if self.mode != "drive" or not self.sid or not self.track or self.track.distance_m < 5000:
            return None
        mine = {k for (_, k) in self.db.mine_keys()}
        live, stored, rotating = [], [], 0
        for radio, acc in self._expo.items():
            w = acc["windows"]
            if w < self.EXPO_MIN_WINDOWS:
                continue
            for key, e in acc["devs"].items():
                if e["n"] / w < 0.8:
                    continue
                if radio == "ble" and e["random"]:
                    rotating += 1          # can't be "yours" by id: count only
                    continue
                cand_radio = "tpms" if radio.startswith("tpms") else radio
                self.db.add_candidate(cand_radio, key, self.sid)
                drives = self.db.candidate_sessions(cand_radio, key)
                static = not (radio == "ble" and e["random"])
                disp = "tpms" if radio.startswith("tpms") else radio
                entry = {"radio": disp, "class": e.get("kind") or disp,
                         "identifier": "static" if static else "rotating", "dev_key": key,
                         "drives": drives, "yours": key in mine,
                         # stored advice is name-free: a passenger's "John's iPhone" never lands on disk
                         "advice": self._advice(disp, e.get("kind"), e["random"], None)}
                live.append({**entry, "advice": self._advice(disp, e.get("kind"), e["random"], e.get("name")),
                             "id": e.get("plain"), "name": e.get("name"),
                             "note": None if key in mine else
                             ("rode along in 2+ drives — mark as yours" if drives >= 2
                              else "may be a passenger's")})
                stored.append({**entry, **({"id": e.get("plain"), "name": e.get("name")} if key in mine else {}),
                               "label": "yours" if key in mine else "not marked as yours"})
        report = {"session": self.sid, "distance_m": self.track.distance_m,
                  "windows": {r: a["windows"] for r, a in self._expo.items()},
                  "rotating_ble": rotating, "items": stored}
        self.db.save_exposure(self.sid, report)
        self.last_exposure = {**report, "items": live}     # RAM only: latest drive
        return self.last_exposure

    # ---- SDR owner (Guard #11): one thread, TPMS windows + a floor sweep every 10 min ----
    def _tpms_window(self, seconds: int = 50) -> list:
        from . import tpms
        freq = tpms.FREQS[self._sdr_i % len(tpms.FREQS)]
        self._sdr_i += 1
        self._last_freq = freq
        return tpms.parse_window(self.runner(tpms.window_argv(freq, seconds, self.hw), seconds + 15))

    def _store_tpms(self, recs) -> None:
        fix = self.gps.fix()
        ts = self._now(fix)
        freq = getattr(self, "_last_freq", "315M")
        self._tpms_windows[freq] += 1
        obs = []
        for r in recs:
            key_plain = f"{r['model']}:{r['id']}"
            o = self._obs("tpms", "tpms", key_plain, r.get("rssi"), fix.get("lat"), fix.get("lon"), ts)
            self._tpms_heard[o["dev_key"]][freq] += 1
            obs.append(o)
        self._store_obs(obs)
        # per band: a 315 MHz sensor is judged against 315 MHz windows only (review #6)
        self._expo_window(f"tpms_{freq}", [{"dev_key": o["dev_key"], "plain": self.plain.get(o["dev_key"]),
                                            "kind": "tpms"} for o in obs])

    def tick_sdr(self) -> None:
        if self._last_floor is None or self.mono() - self._last_floor >= 600:
            self._last_floor = self.mono()
            self.tick_rf()
        if not self._stop.is_set():
            self._store_tpms(self._tpms_window(50))

    def tick_sdr_sentry(self) -> None:
        recs = self._tpms_window(30)
        mine = {k for (r, k) in self.db.mine_keys() if r == "tpms"}
        heard = {self.db.dev_key("tpms", "tpms", f"{r['model']}:{r['id']}") for r in recs}
        if mine & heard:   # your own tires transmitting = wheels turning (Guard #6)
            self._car_moved("your tire sensors woke up — the wheels are turning")
        self._stop.wait(270)

    def _record_own_tpms(self) -> None:
        """Offer sensors heard in >=80 % of TPMS windows over >=5 km as 'your tires' (Guard #12)."""
        if self.mode != "drive" or not self.sid or not self.track or self.track.distance_m < 5000:
            return
        for key, by_freq in self._tpms_heard.items():
            # a sensor transmits on ONE band: judge it against windows on that band only
            for freq, n in by_freq.items():
                w = self._tpms_windows.get(freq, 0)
                if w >= 3 and n / w >= 0.8:
                    self.db.add_candidate("tpms", key, self.sid)
                    break

    # ---- sentry (Guard #6, #7) ------------------------------------------------
    def _car_moved(self, why: str) -> None:
        if not self._moved_alerted:
            self._moved_alerted = True
            self._alert("car_moved", "high", "car", None, why)

    def tick_sentry(self) -> None:
        fix = self.gps.fix()
        now = self.mono()
        good = fix.get("lat") is not None and (fix.get("mode") or 0) >= 2
        if self.anchor is None:
            if good:
                self._anchor_fixes.append((fix["lat"], fix["lon"]))
            if now - self.started_mono >= 120 and self._anchor_fixes:
                lats = sorted(p[0] for p in self._anchor_fixes)
                lons = sorted(p[1] for p in self._anchor_fixes)
                self.anchor = (lats[len(lats) // 2], lons[len(lons) // 2])
        elif good:
            d = geo.haversine_m(self.anchor[0], self.anchor[1], fix["lat"], fix["lon"])
            limit = max(75.0, 3 * (fix.get("eph") or 0))
            self._far_count = self._far_count + 1 if d > limit else 0
            if self._far_count >= 3:
                self._car_moved(f"the car is {int(d)} m from where it was parked")
            spd = fix.get("speed") or 0
            if spd > 2:
                self._fast_since = self._fast_since or now
                if now - self._fast_since >= 10:
                    self._car_moved("the car is moving")
            else:
                self._fast_since = None
        if self._quiet(fix):
            return   # home/work: only car-moved alerts
        # trackers held near the car >= 10 min with RSSI > -75
        rows = self.db.query("SELECT dev_key, kind, MAX(best_rssi) AS rssi, MIN(first_ts) AS first, "
                             "MAX(last_ts) AS last FROM device_cells WHERE session_id=? AND radio='ble' "
                             "AND kind IN ('findmy_separated','google_dult','tile','smarttag','chipolo') "
                             "GROUP BY dev_key", (self.sid,))
        mine = {k for (_, k) in self.db.mine_keys()} | {self.db.dev_key("ble", None, m) for m in self.mine_ids}
        for r in rows:
            if r["dev_key"] in mine:
                continue   # your own Tile/AirTag left in the car
            if (r["rssi"] or -999) > -75 and (r["last"] - r["first"]) >= 600:
                self._alert("sentry_tracker", "high", r["dev_key"], self.plain.get(r["dev_key"]),
                            f"{TRACKER_NAMES.get(r['kind'], 'A tracker')} has been near the car for "
                            f"{int((r['last'] - r['first']) // 60)} min")

    # ---- ALPR -------------------------------------------------------------------
    def load_alpr(self) -> int:
        from . import alpr
        cams = alpr.load(self.alpr_path) if self.alpr_path else []
        self.alpr_index = alpr.Index(cams) if cams else None
        return len(cams)

    def _new_warner(self):
        if self.alpr_index is None:
            return None
        from . import alpr
        return alpr.Warner(self.alpr_index)

    def refresh_alpr(self, bbox=None, transport=None) -> int:
        from . import alpr
        bbox = bbox or alpr.DEFAULT_BBOX
        cams = alpr.validate(alpr.fetch(bbox, transport=transport), bbox)
        if not cams:
            raise WardriveError("no cameras returned; kept the previous copy")
        alpr.save_atomic(self.alpr_path, cams)
        return self.load_alpr()

    # ---- guard state ---------------------------------------------------------------
    def stationary_for(self) -> float:
        """Seconds the box has been below 1.5 m/s with a fix (0 if moving)."""
        now = self.mono()
        t = 0.0
        for m, spd in reversed(self._speed_hist):
            if spd is None or spd >= 1.5:
                break
            t = now - m
        return t

    def no_fix_for(self) -> float:
        fix = self.gps.fix()
        if (fix.get("mode") or 0) >= 2:
            return 0.0
        last_good = next((m for m, s in reversed(self._speed_hist) if s is not None), None)
        return self.mono() - last_good if last_good is not None else float("inf")

    def can_touch(self) -> bool:
        """Server-side touch lock (Guard #3): stationary >= 5 s, or no fix for > 60 s."""
        return self.stationary_for() >= 5 or self.no_fix_for() > 60

    def tick_follow(self) -> None:
        since = self._now() - 24 * 3600
        pts = self.db.query("SELECT ts, lat, lon FROM track WHERE ts >= ? AND session_id IN "
                            "(SELECT id FROM wardrive_sessions WHERE COALESCE(ended, ?) >= ?) ORDER BY ts",
                            (since, self._now(), since))
        stops = geo.find_stops(pts)
        if len(stops) < 2:
            return
        sessions = [r["id"] for r in self.db.query(
            "SELECT id FROM wardrive_sessions WHERE COALESCE(ended, ?) >= ?", (self._now(), since))]
        rows = []
        for sess in sessions:   # PK(session_id, ...) prefix: an index range, not a table scan
            rows += self.db.query("SELECT radio, dev_key, kind, first_ts, last_ts, best_rssi, lat, lon "
                                  "FROM device_cells WHERE session_id=? AND last_ts >= ? AND lat IS NOT NULL "
                                  "AND (kind IS NULL OR kind != 'ap')", (sess, since))
        by_dev: dict[str, dict] = {}
        for r in rows:
            d = by_dev.setdefault(r["dev_key"], {"kind": self.kinds.get(r["dev_key"]) or
                                                 (r["kind"] if r["kind"] in TRACKER_KINDS else None),
                                                 "radio": r["radio"], "obs": []})
            for ts in (r["first_ts"], r["last_ts"]):
                d["obs"].append({"ts": ts, "lat": r["lat"], "lon": r["lon"], "rssi": r["best_rssi"]})
        mine = {self.db.dev_key("ble", None, m) for m in self.mine_ids} | \
               {self.db.dev_key("wifi", "client", m) for m in self.mine_ids} | \
               {k for (_, k) in self.db.mine_keys()}
        for a in followme.assess(stops, by_dev, mine=mine, present_at_start=self.present_at_start):
            if by_dev.get(a["dev_key"], {}).get("radio") == "tpms":
                # TPMS range is 10-50 m and sensors are shared by every car: medium at most (#10)
                self._alert("follow_tpms", "medium", a["dev_key"], None,
                            f"A car's tire sensors were at {a['stops_matched']} of your stops "
                            f"{a['span_m'] / 1000:.1f} km apart")
                continue
            what = TRACKER_NAMES.get(a.get("tracker"), "A device")
            detail = (f"{what} seen at {a['stops_matched']} of your stops "
                      f"{a['span_m'] / 1000:.1f} km apart"
                      + (" (was nearby when the drive started — confirm if it's yours)"
                         if a.get("present_at_start") else ""))
            self._alert("follow", a["severity"], a["dev_key"], self.plain.get(a["dev_key"]), detail)


TRACKER_KINDS = {"findmy_separated", "google_dult", "tile", "smarttag", "chipolo"}

WATCH_MESH_EVERY_S = 60


def _laa(mac) -> bool:
    """Locally administered (randomised) MAC: second hex digit is 2, 6, A or E."""
    m = str(mac or "").strip().lower()
    return len(m) >= 2 and m[1] in "26ae"

WATCH_FLOOR_EVERY_S = 300
WATCH_RADIO_NAMES = {"ble": "Bluetooth device", "wifi": "Wi-Fi device", "ism": "radio sensor",
                     "tpms": "tire sensor", "lora": "LoRa mesh node"}
WATCH_KIND_NAMES = {"tpms": "tire sensor", "weather": "weather sensor", "security": "alarm sensor",
                    "doorbell": "doorbell", "smoke": "smoke alarm", "meter": "utility meter",
                    "keyfob": "key fob", "sensor": "radio sensor", "mesh": "LoRa mesh node",
                    "ap": "Wi-Fi network", "client": "Wi-Fi device"}

PHRASES = {   # spoken on the tablet: 6 words or fewer (Guard #1)
    "new_device": "New device close by",
    "jamming": "Possible radio jamming",
    "drone": "Drone staying near you",
    "cell_suspicious": "Possible fake cell tower",
    "follow": "Device following you",
    "follow_tpms": "Car may be following you",
    "car_moved": "Your car is moving",
    "sentry_tracker": "Tracker near your car",
    "cap": "Drive log is full",
}


def phrase_for(kind: str) -> str:
    if kind in PHRASES:
        return PHRASES[kind]
    return "Wi-Fi attack nearby"   # Kismet attack headers (DEAUTHFLOOD, BCASTDISCON, ...)
TRACKER_NAMES = {
    "findmy_separated": "AirTag / Find My tracker (away from its owner)",
    "google_dult": "Google Find My Device tracker",
    "tile": "Tile tracker",
    "smarttag": "Samsung SmartTag",
    "chipolo": "Chipolo tracker",
}
