"""
App lock: a PIN, an idle timer and an optional authenticator app (TOTP).

What it protects against: someone sitting down at an unlocked computer and
reading a client's engagement. While locked, the API itself refuses every
request (HTTP 423), so hiding the page or calling the API by hand gets
nothing. What it does not do: encrypt the files. Someone who can copy the
data folder can read it, so disk encryption (BitLocker) is still needed; the
Settings page says so.

- The PIN is stored as a scrypt hash with a random salt, never as text.
- Five wrong tries start a wait that doubles each time, kept on disk so that
  restarting Fortis does not reset it.
- The second step is a standard six-digit code (RFC 6238), so any
  authenticator app works. Each code is accepted once.
- Ten one-time recovery codes cover a lost phone or a forgotten PIN. Using
  one removes the lock, so a new PIN has to be chosen.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import threading
import time
from typing import Dict, List, Optional, Tuple

from . import config, prefs

_MUTEX = threading.RLock()
_STATE = {"unlocked": False, "last": 0.0, "pending_totp": None}
FREE_TRIES = 5
MAX_WAIT = 15 * 60
_SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1, "maxmem": 64 * 1024 * 1024}


def _path() -> str:
    return os.path.join(config.DATA_DIR, "lock.json")


def _read() -> Dict:
    try:
        with open(_path(), encoding="utf-8") as fh:
            d = json.load(fh)
            return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(d: Dict) -> None:
    os.makedirs(config.DATA_DIR, exist_ok=True)
    tmp = _path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(d, fh)
    os.replace(tmp, _path())


def _hash(text: str, salt: bytes) -> str:
    return hashlib.scrypt(text.encode("utf-8"), salt=salt, dklen=32, **_SCRYPT).hex()


def enabled() -> bool:
    return bool(_read().get("pin"))


def has_totp() -> bool:
    return bool(_read().get("totp"))


# ---- TOTP (RFC 6238, SHA-1, 30 s, 6 digits: what authenticator apps use) ---------

def totp_at(secret: str, counter: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def _totp_counter(secret: str, code: str, after: int, now: Optional[float] = None) -> Optional[int]:
    """The time step this code is valid for, one step of clock drift either
    way, newer than the last step used (so a code seen over a shoulder is dead)."""
    step = int((now or time.time()) // 30)
    for c in (step, step - 1, step + 1):
        if c > after and hmac.compare_digest(totp_at(secret, c), (code or "").strip().replace(" ", "")):
            return c
    return None


# ---- state --------------------------------------------------------------------------

def is_locked(now: Optional[float] = None) -> bool:
    with _MUTEX:
        if not enabled():
            return False
        if not _STATE["unlocked"]:
            return True
        minutes = prefs.get("lock_minutes")
        if minutes and (now or time.time()) - _STATE["last"] > minutes * 60:
            _STATE["unlocked"] = False
            return True
        return False


def touch() -> None:
    _STATE["last"] = time.time()


def export_needs_pin() -> bool:
    return bool(prefs.get("lock_export") and enabled())


def lock_now() -> None:
    with _MUTEX:
        _STATE["unlocked"] = False


def status() -> Dict:
    d = _read()
    return {"enabled": enabled(), "locked": is_locked(), "second_step": has_totp(), "wait": wait_seconds(),
            "recovery_left": len(d.get("recovery", []))}


def wait_seconds(now: Optional[float] = None) -> int:
    return max(0, int(round(_read().get("until", 0) - (now or time.time()))))


def _fail(d: Dict) -> None:
    d["fails"] = d.get("fails", 0) + 1
    if d["fails"] >= FREE_TRIES:
        d["until"] = time.time() + min(MAX_WAIT, 30 * 2 ** (d["fails"] - FREE_TRIES))
    _write(d)


def _check_pin(d: Dict, pin: str) -> bool:
    return hmac.compare_digest(_hash(pin or "", bytes.fromhex(d["salt"])), d["pin"])


def verify_pin(pin: str) -> bool:
    """For "ask before export" and changing the lock. Wrong tries count."""
    with _MUTEX:
        d = _read()
        if not d.get("pin") or wait_seconds():
            return False
        if _check_pin(d, pin):
            if d.get("fails"):
                d["fails"] = 0
                _write(d)
            return True
        _fail(d)
        return False


def unlock(pin: str = "", code: str = "", recovery: str = "") -> Tuple[bool, str]:
    with _MUTEX:
        d = _read()
        if not d.get("pin"):
            return True, "No lock is set."
        if wait_seconds():
            return False, f"Too many wrong tries. Wait {wait_seconds()} seconds."
        if recovery:
            h = _hash(recovery.strip().upper().replace("-", ""), bytes.fromhex(d["salt"]))
            if any(hmac.compare_digest(h, r) for r in d.get("recovery", [])):
                _write({})
                _STATE.update(unlocked=True, last=time.time())
                return True, "Recovery code accepted. The lock is off: set a new PIN in Settings."
            _fail(d)
            return False, "That recovery code is not valid."
        ok = _check_pin(d, pin)
        counter = None
        if ok and d.get("totp"):
            counter = _totp_counter(d["totp"], code, d.get("totp_used", 0))
            ok = counter is not None
        if not ok:
            _fail(d)
            w = wait_seconds()
            # one message for both steps: do not reveal which one was right
            return False, "That did not match." + (f" Wait {w} seconds before trying again." if w else "")
        d.update(fails=0, until=0)
        if counter:
            d["totp_used"] = counter
        _write(d)
        _STATE.update(unlocked=True, last=time.time())
        return True, "Unlocked."


def set_pin(pin: str) -> List[str]:
    """Sets or changes the PIN. Returns new recovery codes, shown once."""
    if not (pin or "").isdigit() or not 6 <= len(pin) <= 12:
        raise ValueError("The PIN must be 6 to 12 digits.")
    if len(set(pin)) == 1 or pin in "01234567890123456789" or pin in "98765432109876543210":
        raise ValueError("Choose a PIN that is harder to guess than repeated or consecutive digits.")
    with _MUTEX:
        d = _read()
        salt = secrets.token_bytes(16)
        codes = ["".join(secrets.choice("ABCDEFGHJKMNPQRSTVWXYZ23456789") for _ in range(10)) for _ in range(10)]
        d.update(salt=salt.hex(), pin=_hash(pin, salt), recovery=[_hash(c, salt) for c in codes], fails=0, until=0)
        _write(d)
        _STATE.update(unlocked=True, last=time.time())
        return [f"{c[:5]}-{c[5:]}" for c in codes]


def remove() -> None:
    with _MUTEX:
        _write({})
        _STATE.update(unlocked=True, last=time.time())


def start_totp() -> Dict:
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    _STATE["pending_totp"] = secret
    uri = f"otpauth://totp/Fortis:this%20computer?secret={secret}&issuer=Fortis"
    return {"secret": secret, "uri": uri, "qr": _qr_png(uri)}


def confirm_totp(code: str) -> bool:
    """Turned on only after the app has shown it can produce a right code, so
    nobody locks themselves out with a mistyped secret."""
    with _MUTEX:
        secret = _STATE["pending_totp"]
        d = _read()
        c = _totp_counter(secret, code, 0) if secret and d.get("pin") else None
        if c is None:
            return False
        d.update(totp=secret, totp_used=c)
        _write(d)
        _STATE["pending_totp"] = None
        return True


def remove_totp() -> None:
    with _MUTEX:
        d = _read()
        d.pop("totp", None)
        d.pop("totp_used", None)
        _write(d)


def _qr_png(text: str) -> str:
    """QR code as a data URI; empty when OpenCV (an OCR dependency) is absent,
    in which case the secret is typed in by hand."""
    try:
        import cv2
        import numpy as np
        m = cv2.QRCodeEncoder.create().encode(text)
        m = np.pad(np.kron(m, np.ones((6, 6), dtype=np.uint8)), 24, constant_values=255)
        ok, buf = cv2.imencode(".png", m)
        return "data:image/png;base64," + base64.b64encode(buf.tobytes()).decode() if ok else ""
    except Exception:
        return ""


# ---- enforcement ----------------------------------------------------------------------

_OPEN_PATHS = ("/ui", "/lock/", "/favicon")


class AppLockGuard:
    """ASGI middleware: while locked, only the page itself and the unlock
    endpoints answer. Requests already running (a long report) finish."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        path = scope.get("path", "")
        if scope["type"] != "http" or path == "/" or path.startswith(_OPEN_PATHS) or not is_locked():
            return await self.app(scope, receive, send)
        body = b'{"detail": "Fortis is locked."}'
        await send({"type": "http.response.start", "status": 423,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})
