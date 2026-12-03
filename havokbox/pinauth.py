"""PIN login for the dashboard, Watch and Guard screens (replaces typed tokens).

- The PIN is stored only as a salted PBKDF2 hash (HAVOKBOX_PIN_HASH in the box env file), set with
  `sudo hb-pin`. It never goes in the repo.
- A correct PIN gets a signed session cookie (HttpOnly, SameSite=Strict, Secure on HTTPS) good for
  30 days, so you type it rarely. Changing the PIN logs every device out.
- A 4-digit PIN is guessable, so guesses are throttled: 5 wrong tries from one address locks it out
  (5 min, doubling to 1 h), and 20 wrong tries box-wide in 10 min locks everyone out for 10 min.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import threading
import time

PIN_RE = re.compile(r"^\d{4,12}$")
ITER = 200_000
SESSION_S = 30 * 86400
COOKIE = "hb_session"
PER_IP_TRIES = 5
LOCK_BASE_S = 300
LOCK_MAX_S = 3600
GLOBAL_TRIES = 20
GLOBAL_WINDOW_S = 600
GLOBAL_LOCK_S = 600


def hash_pin(pin: str, salt: bytes | None = None, iters: int = ITER) -> str:
    if not PIN_RE.match(pin or ""):
        raise ValueError("PIN must be 4-12 digits")
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, iters)
    return f"pbkdf2:{iters}:{salt.hex()}:{dk.hex()}"   # no "$": safe in systemd EnvironmentFile


def check_pin(pin: str, stored: str) -> bool:
    try:
        algo, iters, salt, want = stored.split(":")
        if algo != "pbkdf2" or not PIN_RE.match(pin or ""):
            return False
        dk = hashlib.pbkdf2_hmac("sha256", pin.encode(), bytes.fromhex(salt), int(iters))
        return hmac.compare_digest(dk.hex(), want)
    except (ValueError, AttributeError):
        return False


class PinGate:
    def __init__(self, pin_hash: str, secret: str | bytes, clock=time.time):
        self.pin_hash = pin_hash or ""
        key = secret.encode() if isinstance(secret, str) else (secret or b"")
        # The PIN hash is part of the key: a new PIN invalidates every old cookie.
        self.key = hashlib.sha256(b"hb-session|" + key + b"|" + self.pin_hash.encode()).digest()
        self.clock = clock
        self._mu = threading.Lock()
        self._fails: dict[str, list] = {}          # ip -> [count, locked_until, strikes]
        self._global: list[float] = []
        self._global_until = 0.0

    @property
    def enabled(self) -> bool:
        return bool(self.pin_hash)

    # ---- sessions -----------------------------------------------------------
    def _sign(self, exp: int) -> str:
        return hmac.new(self.key, str(exp).encode(), hashlib.sha256).hexdigest()

    def new_session(self) -> str:
        exp = int(self.clock() + SESSION_S)
        return f"{exp}.{self._sign(exp)}"

    def valid(self, cookie: str | None) -> bool:
        if not self.enabled or not cookie or "." not in cookie:
            return False
        exp_s, sig = cookie.split(".", 1)
        if not exp_s.isdigit() or int(exp_s) < self.clock():
            return False
        return hmac.compare_digest(sig, self._sign(int(exp_s)))

    # ---- login with throttling ------------------------------------------------
    def wait_s(self, ip: str) -> int:
        now = self.clock()
        with self._mu:
            until = max(self._global_until, (self._fails.get(ip) or [0, 0, 0])[1])
        return max(0, int(until - now + 0.999))

    def login(self, ip: str, pin: str) -> tuple[bool, str]:
        """-> (ok, message). Never says whether the PIN was close."""
        now = self.clock()
        if not self.enabled:
            return False, "No PIN is set on the box yet. Run: sudo hb-pin"
        wait = self.wait_s(ip)
        if wait:
            return False, f"Too many wrong PINs. Try again in {max(1, wait // 60)} min."
        ok = check_pin(str(pin or ""), self.pin_hash)
        with self._mu:
            if ok:
                self._fails.pop(ip, None)
                return True, "ok"
            rec = self._fails.setdefault(ip, [0, 0.0, 0])
            rec[0] += 1
            if rec[0] >= PER_IP_TRIES:
                rec[2] += 1
                rec[1] = now + min(LOCK_MAX_S, LOCK_BASE_S * (2 ** (rec[2] - 1)))
                rec[0] = 0
            self._global = [t for t in self._global if t > now - GLOBAL_WINDOW_S] + [now]
            if len(self._global) >= GLOBAL_TRIES:
                self._global_until = now + GLOBAL_LOCK_S
                self._global = []
            if len(self._fails) > 5000:
                self._fails = {k: v for k, v in self._fails.items() if v[1] > now}
        return False, "Wrong PIN."
