"""
Tamper-evident activity log.

A consultant may have to show who exported a client's file, or that nobody
did. Each entry carries a keyed hash (HMAC-SHA-256) of itself and of the
entry before it, so editing, deleting, inserting or reordering an entry
breaks the chain at that point, and cutting off the newest entries is caught
by a separate record of the last one.

Entries say what was done, never what was said: no message text, no
indicator, no file content.

Limit, stated in the Settings page too: the key is on the same computer, so
this detects a changed database file, not an administrator who rewrites the
log and the key together. That needs a log server.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
from typing import Dict, List

from . import config, store

_MUTEX = threading.RLock()
_TABLE = """CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, at TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL, hash TEXT NOT NULL)"""
KEEP = 5000
START = "0" * 64


def _file(name: str) -> str:
    return os.path.join(config.DATA_DIR, name)


def _key() -> bytes:
    p = _file("audit.key")
    try:
        with open(p, "rb") as fh:
            k = fh.read()
        if len(k) >= 32:
            return k
    except OSError:
        pass
    k = secrets.token_bytes(32)
    os.makedirs(config.DATA_DIR, exist_ok=True)
    with open(p, "wb") as fh:
        fh.write(k)
    return k


def _link(key: bytes, prev: str, i: int, at: str, action: str, detail: str) -> str:
    return hmac.new(key, json.dumps([prev, i, at, action, detail]).encode(), hashlib.sha256).hexdigest()


def _head() -> Dict:
    try:
        with open(_file("audit.head"), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def record(action: str, detail: str = "") -> None:
    """Never raises: a failed log entry must not break the action itself."""
    try:
        with _MUTEX, store._conn() as conn:
            conn.execute(_TABLE)
            last = conn.execute("SELECT id, hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            i, prev = (last["id"] + 1, last["hash"]) if last else (1, START)
            at, detail = store._now(), store.clean(detail)[:200]
            h = _link(_key(), prev, i, at, action, detail)
            conn.execute("INSERT INTO audit (id, at, action, detail, hash) VALUES (?, ?, ?, ?, ?)", (i, at, action, detail, h))
            with open(_file("audit.head"), "w", encoding="utf-8") as fh:
                json.dump({"id": i, "hash": h}, fh)
    except Exception:
        pass


def entries(limit: int = 200) -> List[Dict]:
    with store._conn() as conn:
        conn.execute(_TABLE)
        return [dict(r) for r in conn.execute("SELECT id, at, action, detail FROM audit ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()]


def verify() -> Dict:
    """{"ok": True, "entries": n} or {"ok": False, "at": id, "why": ...}"""
    with _MUTEX, store._conn() as conn:
        conn.execute(_TABLE)
        rows = conn.execute("SELECT * FROM audit ORDER BY id").fetchall()
    key, prev, want = _key(), START, 1
    for r in rows:
        if r["id"] != want:
            return {"ok": False, "entries": len(rows), "at": want, "why": f"Entry {want} is missing."}
        if not hmac.compare_digest(_link(key, prev, r["id"], r["at"], r["action"], r["detail"]), r["hash"]):
            return {"ok": False, "entries": len(rows), "at": r["id"], "why": f"Entry {r['id']} was changed."}
        prev, want = r["hash"], want + 1
    head = _head()
    if head and (head.get("id"), head.get("hash")) != ((rows[-1]["id"], rows[-1]["hash"]) if rows else (None, None)):
        return {"ok": False, "entries": len(rows), "at": want, "why": "The newest entries were removed."}
    return {"ok": True, "entries": len(rows)}


def clear() -> None:
    with _MUTEX, store._conn() as conn:
        conn.execute(_TABLE)
        conn.execute("DELETE FROM audit")
    try:
        os.remove(_file("audit.head"))
    except OSError:
        pass
