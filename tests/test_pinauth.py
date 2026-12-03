"""PIN login: hashed PIN, signed 30-day session cookie, throttled guesses, CSRF guard."""
import unittest

from havokbox import pinauth
from havokbox.pinauth import PinGate, check_pin, hash_pin
from havokbox.server import same_origin_json
from tests.helpers import make


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


class PinTest(unittest.TestCase):
    def setUp(self):
        self.h = hash_pin("4242", iters=1000)
        self.c = Clock()
        self.g = PinGate(self.h, "secret", clock=self.c)

    def test_hash_never_contains_the_pin_or_dollar(self):
        self.assertNotIn("4242", self.h)
        self.assertNotIn("$", self.h)
        self.assertTrue(check_pin("4242", self.h))
        self.assertFalse(check_pin("4243", self.h))
        self.assertFalse(check_pin("", self.h))
        with self.assertRaises(ValueError):
            hash_pin("12a4")

    def test_session_cookie_lasts_30_days_and_dies_with_a_new_pin(self):
        ok, _ = self.g.login("1.2.3.4", "4242")
        self.assertTrue(ok)
        cookie = self.g.new_session()
        self.assertTrue(self.g.valid(cookie))
        self.assertFalse(self.g.valid(cookie[:-1] + ("0" if cookie[-1] != "0" else "1")))
        self.assertFalse(self.g.valid("9999999999.deadbeef"))
        self.c.t += pinauth.SESSION_S + 1
        self.assertFalse(self.g.valid(cookie))
        self.c.t -= pinauth.SESSION_S + 1
        other = PinGate(hash_pin("9999", iters=1000), "secret", clock=self.c)
        self.assertFalse(other.valid(cookie))

    def test_guesses_are_throttled_per_address_and_box_wide(self):
        for _ in range(pinauth.PER_IP_TRIES):
            self.assertEqual(self.g.login("1.1.1.1", "0000"), (False, "Wrong PIN."))
        ok, msg = self.g.login("1.1.1.1", "4242")             # even the right PIN waits
        self.assertFalse(ok)
        self.assertIn("Try again", msg)
        self.assertTrue(self.g.login("2.2.2.2", "4242")[0])   # other devices unaffected
        self.c.t += pinauth.LOCK_BASE_S + 1
        self.assertTrue(self.g.login("1.1.1.1", "4242")[0])
        for i in range(pinauth.GLOBAL_TRIES):                  # many addresses guessing
            self.g.login(f"10.0.0.{i}", "0000")
        self.assertIn("Try again", self.g.login("3.3.3.3", "4242")[1])

    def test_lockout_doubles(self):
        for _ in range(2):
            for _ in range(pinauth.PER_IP_TRIES):
                self.g.login("1.1.1.1", "0000")
            first = self.g.wait_s("1.1.1.1")
            self.c.t += first + 1
        for _ in range(pinauth.PER_IP_TRIES):
            self.g.login("1.1.1.1", "0000")
        self.assertGreaterEqual(self.g.wait_s("1.1.1.1"), pinauth.LOCK_BASE_S * 4 - 1)

    def test_no_pin_set_refuses(self):
        g = PinGate("", "secret")
        self.assertFalse(g.enabled)
        self.assertIn("hb-pin", g.login("1.1.1.1", "4242")[1])
        self.assertFalse(g.valid(g.new_session()))


class HandlerTest(unittest.TestCase):
    def test_cookie_reaches_api_and_wrong_cookie_doesnt(self):
        h = make()[0]
        h.cfg.pin_hash = hash_pin("4242", iters=1000)
        cookie = h.pin.new_session()
        self.assertTrue(h.authorized(None, "/api/run", cookie))
        self.assertFalse(h.authorized(None, "/api/run", "1.bad"))
        self.assertFalse(h.authorized(None, "/api/run", None))


class Req:
    def __init__(self, **headers):
        self.headers = {k.replace("_", "-"): v for k, v in headers.items()}


class CsrfTest(unittest.TestCase):
    def test_same_origin_json_only(self):
        J = "application/json"
        self.assertTrue(same_origin_json(Req(content_type=J, host="192.168.1.54:8443",
                                             origin="https://192.168.1.54:8443", sec_fetch_site="same-origin")))
        self.assertTrue(same_origin_json(Req(content_type=J, host="x")))
        self.assertFalse(same_origin_json(Req(content_type="text/plain", host="x")))
        self.assertFalse(same_origin_json(Req(content_type=J, host="192.168.1.54:8443", origin="https://evil.example")))
        self.assertFalse(same_origin_json(Req(content_type=J, host="x", sec_fetch_site="cross-site")))


if __name__ == "__main__":
    unittest.main()
