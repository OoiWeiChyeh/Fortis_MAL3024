"""
Background loop for settings that work on a timer: deleting old chats,
sending the quiet-hours digest, and the scheduled KEV check. One loop that
reads the settings each time, so a change takes effect without a restart.
"""
from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Dict

from . import notify, prefs, store
from .config import settings

log = logging.getLogger("fortis.housekeeping")
EVERY = 60            # seconds
_last_kev = {"at": 0.0}


def purge_old_chats(days: int) -> int:
    if days <= 0:
        return 0
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with store._conn() as conn:
        return conn.execute("DELETE FROM chat_messages WHERE created_at < ?", (cutoff,)).rowcount


def kev_hours() -> float:
    """The environment variable still works for unattended installs."""
    return prefs.get("kev_hours") or settings.kev_watch_hours


def tick(now: float = None) -> Dict:
    done: Dict = {}
    n = purge_old_chats(prefs.get("history_days"))
    if n:
        from . import audit
        audit.record("history deleted", f"{n} messages older than {prefs.get('history_days')} days")
        done["chats_deleted"] = n
    sent = notify.flush()
    if sent:
        done["digest"] = sent
    hours = kev_hours()
    now = now or time.time()
    if hours > 0 and not prefs.offline() and now - _last_kev["at"] >= max(hours, 0.25) * 3600:
        _last_kev["at"] = now
        from .agents import kev_watch
        r = kev_watch.run_watch(source="download")
        log.info("KEV watch %s: %d new entries, %d alerts", r.catalog_version, r.new_entries, r.alerts)
        done["kev"] = r.new_entries
    return done


async def loop() -> None:
    await asyncio.sleep(30)                      # let startup finish first
    while True:
        try:
            await asyncio.to_thread(tick)
        except Exception as e:                   # network down, disk full: try again next time
            log.warning("housekeeping: %s", e)
        await asyncio.sleep(EVERY)
