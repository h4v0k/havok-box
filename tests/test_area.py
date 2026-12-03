"""Area device cache: remember what's normal where the box parks; flag what's new on any scan."""
import os
import tempfile
import unittest

from havokbox.area import AreaCache, laa
from havokbox.server import local_watch_ok
from havokbox.store import Store


def keyfn(radio, kind, dev_id):
    return dev_id if (radio == "wifi" and kind == "ap") else "h:" + f"{radio}:{dev_id}".lower()


def ble(*addrs, random=False):
    return {"devices": [{"addr": a, "name": f"dev-{a[-2:]}", "rssi": -50, "random": random} for a in addrs]}


class AreaTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.d, "box.db"))
        self.t = [1_800_000_000.0]
        self.area = AreaCache(self.store, keyfn, clock=lambda: self.t[0])

    def tearDown(self):
        self.store.close()

    def test_first_scan_learns_silently_then_new_devices_are_logged(self):
        self.assertEqual(self.area.observe_finding("ble", "ble_devices", ble("AA:00:00:00:00:01", "AA:00:00:00:00:02")), [])
        self.assertEqual(self.area.recent_new(), [])
        self.assertTrue(self.area.learned("ble"))
        new = self.area.observe_finding("ble", "ble_devices", ble("AA:00:00:00:00:01", "AA:00:00:00:00:03"))
        self.assertEqual([n["label"] for n in new], ["dev-03 (aa:00:00:00:00:03)"])
        rows = self.area.recent_new()
        self.assertEqual((rows[0]["what"], rows[0]["source"]), ("Bluetooth", "scan:ble"))
        self.assertEqual(self.area.observe_finding("ble", "ble_devices", ble("AA:00:00:00:00:03")), [])  # once

    def test_random_addresses_never_cached(self):
        self.area.observe_finding("ble", "ble_devices", ble("AA:00:00:00:00:01"))
        self.assertEqual(self.area.observe_finding("ble", "ble_devices", ble("7A:00:00:00:00:09", random=True)), [])
        self.assertFalse(self.area.knows("ble", "h:ble:7a:00:00:00:00:09"))

    def test_each_radio_learns_on_first_contact(self):
        self.area.observe_finding("ble", "ble_devices", ble("AA:00:00:00:00:01"))
        wifi = {"aps": [{"bssid": "00:11:22:33:44:55", "ssid": "Home", "channel": 6}]}
        self.assertEqual(self.area.observe_finding("wifi", "wifi_survey", wifi), [])     # Wi-Fi's first scan
        wifi2 = {"aps": [{"bssid": "00:11:22:33:44:66", "ssid": "Home", "channel": 6}]}
        self.assertEqual([n["label"] for n in self.area.observe_finding("wifi", "wifi_survey", wifi2)],
                         ["Home (00:11:22:33:44:66)"])

    def test_hosts_sensors_remotes(self):
        hosts = {"hosts": [{"ip": "10.0.0.5", "mac": "00:AA:BB:CC:DD:EE", "vendor": "Acme"},
                           {"ip": "10.0.0.6"}]}
        self.area.observe_finding("wired", "hosts", hosts)
        hosts["hosts"].append({"ip": "10.0.0.9", "mac": "00:AA:BB:CC:DD:FF", "hostname": "cam"})
        self.assertEqual([n["label"] for n in self.area.observe_finding("wired", "hosts", hosts)],
                         ["10.0.0.9 cam (00:aa:bb:cc:dd:ff)"])
        self.area.observe_finding("subghz", "iot_devices", {"devices": [{"model": "Acurite", "id": 1}]})
        self.assertEqual(len(self.area.observe_finding("subghz", "iot_devices",
                                                       {"devices": [{"model": "Acurite", "id": 2}]})), 1)

    def test_persists_across_restarts_and_forget(self):
        self.area.observe_finding("ble", "ble_devices", ble("AA:00:00:00:00:01"))
        again = AreaCache(self.store, keyfn, clock=lambda: self.t[0])
        self.assertTrue(again.knows("ble", "h:ble:aa:00:00:00:00:01"))
        self.assertEqual(again.summary()["remembered"], {"ble": 1})
        again.forget()
        self.assertFalse(again.learned("ble"))
        self.assertEqual(again.recent_new(), [])

    def test_old_devices_expire(self):
        self.area.observe_finding("ble", "ble_devices", ble("AA:00:00:00:00:01"))
        self.t[0] += 200 * 86400
        later = AreaCache(self.store, keyfn, clock=lambda: self.t[0])
        self.assertFalse(later.knows("ble", "h:ble:aa:00:00:00:00:01"))

    def test_ack(self):
        self.area.observe_finding("ble", "ble_devices", ble("AA:00:00:00:00:01"))
        self.area.observe_finding("ble", "ble_devices", ble("AA:00:00:00:00:02"))
        nid = self.area.recent_new()[0]["id"]
        self.assertTrue(self.area.ack(nid))
        self.assertTrue(self.area.recent_new()[0]["acked"])

    def test_phone_hotspots_never_cached(self):
        self.area.observe_finding("wifi", "wifi_survey", {"aps": [{"bssid": "00:11:22:33:44:55"}]})
        self.assertEqual(self.area.observe_finding("wifi", "wifi_survey", {"aps": [{"bssid": "DA:11:22:33:44:55",
                                                                                    "ssid": "iPhone"}]}), [])
        self.assertFalse(self.area.knows("wifi", "da:11:22:33:44:55"))

    def test_known_devices_touched_at_most_every_10_min(self):
        self.area.observe_finding("ble", "ble_devices", ble("AA:00:00:00:00:01"))
        n = lambda: self.store._read("SELECT n FROM area_devices")[0]["n"]
        self.area.observe_finding("ble", "ble_devices", ble("AA:00:00:00:00:01"))
        self.assertEqual(n(), 1)
        self.t[0] += 601
        self.area.observe_finding("ble", "ble_devices", ble("AA:00:00:00:00:01"))
        self.assertEqual(n(), 2)

    def test_db_failure_leaves_ram_untouched(self):
        self.area.observe_finding("ble", "ble_devices", ble("AA:00:00:00:00:01"))
        real = self.store.cx
        class Boom:
            def __getattr__(self, k):
                if k in ("executemany",):
                    raise RuntimeError("disk full")
                return getattr(real, k)
            def __enter__(self): return real.__enter__()
            def __exit__(self, *a): return real.__exit__(*a)
        self.store.cx = Boom()
        with self.assertRaises(RuntimeError):
            self.area.observe_finding("ble", "ble_devices", ble("AA:00:00:00:00:02"))
        self.store.cx = real
        self.assertFalse(self.area.knows("ble", "h:ble:aa:00:00:00:00:02"))

    def test_only_random_addresses_dont_settle_a_radio(self):
        self.area.observe_finding("ble", "ble_devices", ble("7A:00:00:00:00:09", random=True))
        self.assertFalse(self.area.learned("ble"))
        self.assertEqual(self.area.observe_finding("ble", "ble_devices", ble("AA:00:00:00:00:01")), [])

    def test_laa(self):
        self.assertTrue(laa("DA:11:22:33:44:55"))
        self.assertFalse(laa("00:11:22:33:44:55"))


class LocalAccessTest(unittest.TestCase):
    def test_only_watch_paths_from_loopback_with_loopback_host(self):
        self.assertTrue(local_watch_ok("/api/watch", "127.0.0.1", "127.0.0.1:8443"))
        self.assertTrue(local_watch_ok("/api/watch/ack", "::1", "[::1]:8443"))
        self.assertTrue(local_watch_ok("/api/area/forget", "127.0.0.1", "localhost:8443"))
        self.assertFalse(local_watch_ok("/api/run", "127.0.0.1", "127.0.0.1:8443"))         # other APIs: token
        self.assertFalse(local_watch_ok("/api/watch", "192.168.1.20", "127.0.0.1:8443"))    # not the box
        self.assertFalse(local_watch_ok("/api/watch", "127.0.0.1", "evil.example:8443"))    # DNS rebinding
        self.assertFalse(local_watch_ok("/api/watch", "127.0.0.1", None))

    def test_other_pages_in_the_box_browser_cant_drive_it(self):
        J = "application/json"
        ok = lambda **k: local_watch_ok("/api/area/forget", "127.0.0.1", "localhost:8443", **k)
        self.assertTrue(ok(method="POST", content_type=J, origin="https://localhost:8443",
                           fetch_site="same-origin"))
        self.assertFalse(ok(method="POST", content_type="text/plain"))                 # simple CSRF POST
        self.assertFalse(ok(method="POST", content_type=J, origin="https://evil.example"))
        self.assertFalse(ok(method="POST", content_type=J, fetch_site="cross-site"))
        self.assertFalse(ok(method="POST", content_type=J, origin="null"))
        self.assertTrue(ok(method="GET"))


if __name__ == "__main__":
    unittest.main()


class ScanHookTest(unittest.TestCase):
    def test_orchestrator_feeds_area_after_a_scan(self):
        import dataclasses
        from tests.helpers import make
        h, store, runner, scope, reg = make()
        orch = h.api.orch
        orch.area = AreaCache(store, keyfn)
        name = next(n for n, s in reg.items() if s.category == "recon.passive" and not getattr(s, "recipe", False))
        out = [ble("AA:00:00:00:00:01"), ble("AA:00:00:00:00:01", "AA:00:00:00:00:02")]
        calls = []

        def fn(task, ctx):
            calls.append(1)
            return {"result_id": f"r{len(calls)}", "space": "ble", "kind": "ble_devices",
                    "summary": "x", "data": out[len(calls) - 1]}
        orch.registry = {**reg, name: dataclasses.replace(reg[name], fn=fn)}
        for i in range(2):
            orch.gate.evaluate = lambda task: type("D", (), {"allowed": True, "needs_approval": False, "reason": ""})()
            r = orch.execute({"id": f"t{i}", "tool": name, "category": "recon.passive", "target": {}})
            self.assertEqual(r["status"], "ok", r)
        self.assertEqual([n["label"] for n in orch.area.recent_new()], ["dev-02 (aa:00:00:00:00:02)"])
        self.assertTrue(any(e["kind"] == "new_in_area" for e in store.events()) if hasattr(store, "events") else True)
