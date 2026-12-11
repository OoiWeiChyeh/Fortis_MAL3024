"""
Alert delivery: which alerts are announced, when, and where.

- Below the chosen priority: shown in the queue, not announced.
- In quiet hours: held, and sent as one digest when they end. P1 always goes
  through: an exploited system does not wait for morning.
- Webhook (Slack, Teams or any endpoint that takes JSON): off until an
  address is entered, because it is the one thing in Fortis that sends data
  out. By default the message says only how many alerts of which priority;
  titles, which can name a client's system, need a second switch. Redirects
  are refused, so a trusted address cannot pass the message on.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import urllib.error
import urllib.request
from datetime import datetime
from typing import Dict, List, Optional

from . import config, prefs

log = logging.getLogger("fortis.notify")
_MUTEX = threading.RLock()
_ORDER = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}
last_delivery: Dict = {}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def in_quiet_hours(now: Optional[datetime] = None) -> bool:
    a, b = prefs.get("quiet_from"), prefs.get("quiet_to")
    if not a or not b or a == b:
        return False
    t = (now or datetime.now()).strftime("%H:%M")
    return a <= t < b if a < b else (t >= a or t < b)      # 22:00 to 07:00 spans midnight


def announced(priority: str) -> bool:
    return _ORDER.get(priority, 9) <= _ORDER[prefs.get("notify_min")]


def _box() -> str:
    return os.path.join(config.DATA_DIR, "notify_outbox.json")


def held() -> List[Dict]:
    try:
        with open(_box(), encoding="utf-8") as fh:
            d = json.load(fh)
            return d if isinstance(d, list) else []
    except (OSError, ValueError):
        return []


def _hold(items: List[Dict]) -> None:
    with open(_box(), "w", encoding="utf-8") as fh:
        json.dump(items[-200:], fh)


def message(items: List[Dict]) -> str:
    counts = ", ".join(f"{sum(i['priority'] == p for i in items)} {p}" for p in _ORDER if any(i["priority"] == p for i in items))
    text = f"Fortis: {len(items)} new alert{'s' if len(items) != 1 else ''} ({counts}). Open the priority queue."
    if prefs.get("webhook_details"):
        from .textstyle import tidy
        text += "\n" + "\n".join(f"- {i['priority']} {tidy(i['title'])}" for i in items[:10])
    return text


def send(items: List[Dict]) -> bool:
    url = prefs.get("webhook_url")
    if not url or not items or prefs.offline():
        return False
    body = {"content" if "discord.com/" in url else "text": message(items)}
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json", "User-Agent": "Fortis"})
    try:
        with _OPENER.open(req, timeout=6) as r:
            ok = 200 <= r.status < 300
            why = "" if ok else f"HTTP {r.status}"
    except urllib.error.HTTPError as e:
        ok, why = False, f"HTTP {e.code}"
    except Exception as e:
        ok, why = False, e.__class__.__name__
    last_delivery.update(at=datetime.now().isoformat(timespec="seconds"), ok=ok, why=why, alerts=len(items))
    if not ok:
        log.warning("webhook delivery failed: %s", why)
    return ok


def on_alert(priority: str, title: str, now: Optional[datetime] = None, wait: bool = False) -> str:
    """Called for every new alert. Returns what was done with it."""
    if not announced(priority):
        return "queue only"
    if not prefs.get("webhook_url") or prefs.offline():
        return "shown"
    item = {"priority": priority, "title": title[:200]}
    with _MUTEX:
        if priority != "P1" and in_quiet_hours(now):
            _hold(held() + [item])
            return "held"
    if wait:
        return "sent" if send([item]) else "failed"
    threading.Thread(target=send, args=([item],), daemon=True).start()
    return "sending"


def flush(now: Optional[datetime] = None) -> int:
    """Sends what quiet hours held back. Kept if delivery fails."""
    with _MUTEX:
        items = held()
        if not items or in_quiet_hours(now):
            return 0
        if send(items):
            _hold([])
            return len(items)
        return 0
