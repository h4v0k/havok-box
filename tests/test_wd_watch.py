"""Watch mode: parked neighborhood monitor (BLE, Wi-Fi, rtl_433 sensors, LoRa, jamming), receive only."""
import json
import os
import unittest

from havokbox.wardrive import watch
from tests.test_wd_service import FakeRunner, ServiceTest


def ism(*recs):
    return "\n".join(json.dumps(r) for r in recs)


class WatchRunner(FakeRunner):
    def __init__(self):
        super().__init__()
        self.ism = ""
        self.floor = {}          # band -> median dB to return

    def __call__(self, argv, timeout):
        if argv and argv[0] == "rtl_433":
            self.calls.append(argv)
            return self.ism
        if argv and argv[0] == "rtl_power":
            self.calls.append(argv)
            f = argv[argv.index("-f") + 1]
            band = {"314": "315", "432": "433", "902": "915"}.get(f.split("M")[0], "x")
            v = self.floor.get(band)
            return "" if v is None else f"2026-12-02, 21:00:00, 1, 2, 5000, 10, {v}, {v}, {v}\n"
        return super().__call__(argv, timeout)


# ---- pure helpers ------------------------------------------------------------------
class PureTest(unittest.TestCase):
    def test_parse_ism_keeps_only_model_id_rssi_kind(self):
        out = ism({"model": "Acurite-Tower", "id": 1234, "temperature_C": 21.5, "rssi": -40.1},
                  {"model": "Acurite-Tower", "id": 1234, "rssi": -30.0},
                  {"model": "Ford", "type": "TPMS", "id": "0xabc", "rssi": -70},
                  {"model": "Honeywell-Security", "id": 99, "rssi": -55},
                  {"model": "", "id": 1}, {"no": "model"}, "garbage")
        recs = {r["model"]: r for r in watch.parse_ism(out)}
        self.assertEqual(set(recs), {"Acurite-Tower", "Ford", "Honeywell-Security"})
        self.assertEqual(recs["Acurite-Tower"], {"model": "Acurite-Tower", "id": "1234", "rssi": -30.0,
                                                 "kind": "weather"})
        self.assertEqual(recs["Ford"]["kind"], "tpms")
        self.assertEqual(recs["Honeywell-Security"]["kind"], "security")
        self.assertNotIn("temperature_C", json.dumps(recs))

    def test_ism_argv_is_receive_only_and_pinned(self):
        a = watch.ism_argv("433.92M", 40, {})
        self.assertEqual(a[0], "rtl_433")
        self.assertIn("-T", a)
        with self.assertRaises(ValueError):
            watch.ism_argv("27M")

    def test_jamming_needs_baseline_then_three_high_sweeps(self):
        j = watch.Jamming()
        for _ in range(watch.JAM_MIN_BASELINE):
            self.assertIsNone(j.observe("433", -40.0))
        self.assertIsNone(j.observe("433", -20.0))
        self.assertIsNone(j.observe("433", -20.0))
        detail = j.observe("433", -20.0)
        self.assertIn("433 MHz", detail)
        self.assertIsNone(j.observe("433", -20.0))                  # once, not every sweep
        st = {b["band"]: b for b in j.state()}
        self.assertTrue(st["433"]["jamming"])
        self.assertEqual(st["433"]["baseline_db"], -40.0)            # jammer never became normal
        self.assertTrue(st["315"]["learning"])
        j.observe("433", -40.0)
        self.assertFalse({b["band"]: b for b in j.state()}["433"]["jamming"])

    def test_jamming_seeded_from_history(self):
        j = watch.Jamming({"915": [-50.0] * 12, "bogus": [1]})
        self.assertEqual(j.baseline("915"), -50.0)

    def test_new_device_rule(self):
        live = watch.Live(familiar={"old"})
        r = live.seen("k1", "ble", None, -50, 1000.0, name="Phone")
        self.assertFalse(live.is_new_alert(r, watch.LEARN_S + 1))   # not lingered yet
        r = live.seen("k1", "ble", None, -50, 1000.0 + watch.NEW_MIN_SPAN_S)
        self.assertFalse(live.is_new_alert(r, 60))                  # still learning
        self.assertTrue(live.is_new_alert(r, watch.LEARN_S + 1))
        far = live.seen("k2", "ble", None, -90, 0.0)
        far = live.seen("k2", "ble", None, -90, 500.0)
        self.assertFalse(live.is_new_alert(far, watch.LEARN_S + 1))  # far away
        old = live.seen("old", "ble", None, -40, 0.0)
        old = live.seen("old", "ble", None, -40, 500.0)
        self.assertFalse(live.is_new_alert(old, watch.LEARN_S + 1))  # familiar
        rnd = live.seen("k3", "ble", None, -40, 0.0, random_addr=True)
        rnd = live.seen("k3", "ble", None, -40, 500.0)
        self.assertFalse(live.is_new_alert(rnd, watch.LEARN_S + 1))  # rotating address

    def test_radar_rings_sorted_and_stale_dropped(self):
        live = watch.Live()
        live.seen("a", "ble", None, -80, 1000.0)
        live.seen("b", "wifi", "ap", -45, 1000.0, name="Home")
        live.seen("c", "ism", "weather", -70, 1000.0)
        live.seen("d", "ble", None, -30, 1000.0 - watch.LIVE_WINDOW_S - 5)
        rows = live.radar(1000.0)
        self.assertEqual([r["ring"] for r in rows], ["close", "near", "far"])
        self.assertEqual(rows[0]["name"], "Home")
        live.prune(1000.0)
        self.assertNotIn("d", live.rows)


# ---- service + API -------------------------------------------------------------------
class WatchServiceTest(ServiceTest):
    def setUp(self):
        super().setUp()
        self.run = WatchRunner()
        self.wd.runner = self.run

    def test_start_watch_holds_radios_passive_only(self):
        code, r = self.h.watch_toggle({"on": True})
        self.assertEqual((code, r["status"]), (200, "watching"))
        self.assertEqual(self.wd.mode, "watch")
        self.assertTrue(self.h.api.orch.passive_only)
        self.assertEqual(self.h.scan({"space": "ble"})[0], 409)
        names = [fn.__name__ for fn, _ in self.wd._collectors()]
        self.assertIn("tick_watch_sdr", names)
        self.assertNotIn("tick_follow", names)
        self.assertEqual(self.h.watch_toggle({"on": "yes"})[0], 400)

    def test_watch_refused_while_a_drive_runs(self):
        self.wd.start(mode="drive")
        code, r = self.h.watch_toggle({"on": True})
        self.assertEqual(code, 409)
        self.assertEqual(self.h.watch_state()[1]["other_mode"], "drive")

    def test_sensors_and_ble_show_on_radar_with_names_in_ram_only(self):
        self.wd.start(mode="watch")
        self.run.ism = ism({"model": "Acurite-Tower", "id": 7, "rssi": -50, "temperature_C": 20})
        self.run.ble = [{"addr": "AA:BB:CC:DD:EE:01", "rssi": -45, "name": "Neighbor Speaker"}]
        self.wd._last_watch_floor = self.mono[0]          # skip the floor sweep this tick
        self.wd.tick_watch_sdr()
        self.wd.tick_ble()
        st = self.h.watch_state()[1]
        names = {r["name"] for r in st["radar"]}
        self.assertEqual(names, {"Acurite-Tower", "Neighbor Speaker"})
        self.assertFalse(any(r["new"] for r in st["radar"]))   # heard while learning = settled in
        dump = json.dumps(self.db.query("SELECT * FROM device_cells"))
        self.assertNotIn("Neighbor Speaker", dump)
        self.assertNotIn("aa:bb:cc:dd:ee:01", dump)
        self.wd.stop()
        self.assertFalse(self.h.watch_state()[1]["running"])
        self.assertIsNone(self.wd.watch)

    def attach_area(self):
        from havokbox.area import AreaCache
        self.area = AreaCache(self.store, self.db.dev_key, clock=lambda: self.wall[0])
        self.wd.area = self.area
        self.h.area = self.area

    def test_new_device_alert_after_learning_and_remembered_next_time(self):
        self.attach_area()
        self.wd.start(mode="watch")
        self.run.ble = [{"addr": "AA:BB:CC:DD:EE:02", "rssi": -50, "name": "Neighbor TV"}]
        self.wd.tick_ble()                                 # first-ever watch: learning, silent
        self.mono[0] += watch.LEARN_S + 10
        self.wall[0] += watch.LEARN_S + 10
        self.wd.tick_ble()
        st = self.h.watch_state()[1]
        self.assertEqual((st["alerts"], st["area"]["new"]), ([], []))
        self.assertEqual(st["area"]["remembered"], {"ble": 1})
        self.run.ble = [{"addr": "AA:BB:CC:DD:EE:03", "rssi": -50, "name": "Stranger"}]
        self.wd.tick_ble()
        self.mono[0] += watch.NEW_MIN_SPAN_S + 1
        self.wall[0] += watch.NEW_MIN_SPAN_S + 1
        self.wd.tick_ble()
        st = self.h.watch_state()[1]
        self.assertEqual([a["kind"] for a in st["alerts"]], ["new_device"])
        self.assertEqual(st["alerts"][0]["severity"], "medium")
        self.assertEqual(st["alerts"][0]["name"], "Stranger")
        self.assertEqual([n["label"] for n in st["area"]["new"]], ["Stranger (aa:bb:cc:dd:ee:03)"])
        self.assertNotIn("Stranger", json.dumps(self.db.query("SELECT * FROM alerts")))
        self.wd.stop()
        # next watch: no learning period (Bluetooth already learned) and the stranger is known now
        self.wd.start(mode="watch")
        self.assertNotIn("ble", self.wd._watch_learn)
        self.run.ble = [{"addr": "AA:BB:CC:DD:EE:03", "rssi": -50, "name": "Stranger"},
                        {"addr": "AA:BB:CC:DD:EE:04", "rssi": -80, "name": "Far Thing"}]
        self.wd.tick_ble()
        st = self.h.watch_state()[1]
        self.assertEqual({r["name"]: r["new"] for r in st["radar"]}, {"Stranger": False, "Far Thing": True})
        self.assertEqual(st["area"]["new"][0]["label"], "Far Thing (aa:bb:cc:dd:ee:04)")   # logged right away

    def test_dashboard_scan_feeds_the_same_cache(self):
        self.attach_area()
        self.wd.start(mode="watch")
        self.run.ble = [{"addr": "AA:BB:CC:DD:EE:05", "rssi": -50}]
        self.wd.tick_ble()
        self.wd.stop()
        self.assertTrue(self.area.knows("ble", self.db.dev_key("ble", None, "aa:bb:cc:dd:ee:05")))
        # the short watch only half-learned Bluetooth: the next scan settles it silently...
        self.assertEqual(self.area.observe_finding("ble", "ble_devices", {"devices": [
            {"addr": "AA:BB:CC:DD:EE:05"}, {"addr": "AA:BB:CC:DD:EE:06", "name": "Car"}]}), [])
        # ...and from then on every scan flags what's new
        new = self.area.observe_finding("ble", "ble_devices", {"devices": [
            {"addr": "AA:BB:CC:DD:EE:06"}, {"addr": "AA:BB:CC:DD:EE:07", "name": "Van"}]})
        self.assertEqual([n["label"] for n in new], ["Van (aa:bb:cc:dd:ee:07)"])

    def test_short_watches_add_up_to_the_learning_period(self):
        self.attach_area()
        for _ in range(3):                                  # three 12-minute watches = 36 min
            self.wd.start(mode="watch")
            self.run.ble = [{"addr": "AA:BB:CC:DD:EE:08", "rssi": -50}]
            self.wd.tick_ble()
            self.mono[0] += 12 * 60
            self.wall[0] += 12 * 60
            self.wd.stop()
        self.assertGreaterEqual(self.area.settled_s("ble"), watch.LEARN_S)
        self.wd.start(mode="watch")
        self.assertNotIn("ble", self.wd._watch_learn)

    def test_watch_ack_endpoint(self):
        self.attach_area()
        self.area.observe_finding("ble", "ble_devices", {"devices": [{"addr": "AA:00:00:00:00:01"}]})
        self.area.observe_finding("ble", "ble_devices", {"devices": [{"addr": "AA:00:00:00:00:02"}]})
        nid = self.area.recent_new()[0]["id"]
        self.assertEqual(self.h.watch_ack({"kind": "new", "id": nid})[0], 200)
        self.assertTrue(self.area.recent_new()[0]["acked"])
        self.assertEqual(self.h.watch_ack({"kind": "x", "id": 1})[0], 400)
        self.assertEqual(self.h.area_forget({})[0], 400)
        self.assertEqual(self.h.area_forget({"confirm": "forget"})[0], 200)
        self.assertEqual(self.area.summary()["remembered"], {})

    def test_rotating_wifi_macs_never_new(self):
        self.wd.start(mode="watch")
        self.mono[0] += watch.LEARN_S + 10
        self.run.kismet_devices = [{"kismet.device.base.macaddr": "DA:11:22:33:44:55",
                                    "kismet.device.base.type": "Wi-Fi Client",
                                    "kismet.device.base.signal": {"kismet.common.signal.last_signal": -40}}]
        for _ in range(3):
            self.wd.tick_kismet()
            self.mono[0] += 100
            self.wall[0] += 100
        st = self.h.watch_state()[1]
        self.assertEqual([r["radio"] for r in st["radar"]], ["wifi"])   # heard, shown...
        self.assertEqual(st["alerts"], [])                               # ...but never "new"

    def test_watch_never_caches_hotspot_aps(self):
        self.attach_area()
        self.wd.start(mode="watch")
        self.run.kismet_devices = [{"kismet.device.base.macaddr": "02:11:22:33:44:55",
                                    "kismet.device.base.type": "Wi-Fi AP",
                                    "kismet.device.base.signal": {"kismet.common.signal.last_signal": -40}}]
        self.wd.tick_kismet()
        self.assertEqual(self.area.summary()["remembered"], {})

    def test_jamming_alert_from_floor_sweeps(self):
        self.wd.start(mode="watch")
        self.run.floor = {"315": -60, "433": -60, "915": -60}
        for _ in range(watch.JAM_MIN_BASELINE):
            self.wd.tick_watch_floor()
        self.run.floor["433"] = -40
        for _ in range(watch.JAM_CONSEC):
            self.wd.tick_watch_floor()
        st = self.h.watch_state()[1]
        self.assertIn("jamming", [a["kind"] for a in st["alerts"]])
        self.assertTrue({b["band"]: b for b in st["bands"]}["433"]["jamming"])
        rows = self.db.query("SELECT band FROM rf_floor")
        self.assertTrue(rows)

    def test_watch_notifies_jamming_not_new_devices(self):
        sent = []
        class N:
            enabled = True
            def send(self, key, kind, severity, text, ts, lat=None, lon=None):
                sent.append((kind, severity))
        self.wd.notifier = N()
        self.wd.start(mode="watch")
        self.wd._alert("new_device", "low", "h:x", None, "x")
        self.wd._alert("jamming", "medium", "band:433", None, "y")
        self.assertEqual(sent, [("jamming", "medium")])

    def test_late_collector_after_stop_is_harmless(self):
        self.wd.start(mode="watch")
        self.wd.stop()
        self.assertFalse(self.wd._alert("new_device", "low", "h:x", None, "x"))
        self.wd.tick_watch_floor()          # jam is gone: no crash
        self.assertEqual(self.h.watch_toggle({"on": False}), (200, {"status": "idle"}))

    def test_jamming_seed_drops_past_interference(self):
        j = watch.Jamming({"433": [-60.0] * 12 + [-30.0] * 3})
        self.assertEqual(j.baseline("433"), -60.0)
        self.assertEqual(len(j.hist["433"]), 12)

    def test_mesh_nodes_read_from_bridge_snapshot(self):
        p = os.path.join(self.dir, "nodes.json")
        with open(p, "w") as fh:
            json.dump({"nodes": [{"id": "!abcd1234", "name": "Base", "snr": 7.5, "last_heard_s": 30},
                                 {"id": "!old", "name": "Old", "last_heard_s": 99999}]}, fh)
        self.wd.mesh_nodes_path = p
        self.wd.start(mode="watch")
        self.wd.tick_watch_mesh()
        rows = self.h.watch_state()[1]["radar"]
        self.assertEqual([(r["radio"], r["name"], r["extra"]) for r in rows], [("lora", "Base", "SNR 8 dB")])

    def test_watch_state_when_idle(self):
        st = self.h.watch_state()[1]
        self.assertTrue(st["available"])
        self.assertFalse(st["running"])
        self.assertEqual(st["alerts"], [])


if __name__ == "__main__":
    unittest.main()
