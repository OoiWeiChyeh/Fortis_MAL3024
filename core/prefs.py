"""
User settings (the Settings dialog), kept in <data folder>/settings.json.

Rules this module keeps:
- one schema: every setting has a type, allowed values and a default here,
  and anything else is refused, so a hand-edited or damaged file cannot put
  Fortis into an undefined state (a bad value falls back to its default);
- every setting does something, and the place that enforces it is named in
  the schema. A switch that only changes the screen is not a setting;
- secrets never go in this file: the PIN lives hashed in core/applock.py.
"""
from __future__ import annotations

import json
import os
import re
import threading
from typing import Any, Callable, Dict, List, Optional

from . import config

_LOCK = threading.RLock()
_WE_SET = False        # whether Fortis itself set HF_HUB_OFFLINE
_CACHE: Dict[str, Any] = {"path": None, "mtime": None, "data": {}}

FRAMEWORKS = ("NIST_CSF", "ISO_27001", "CIS_CONTROLS", "OWASP_TOP10", "PCI_DSS", "SOC_2", "NIST_800-53", "GDPR", "HIPAA",
              "CIS_BENCHMARKS", "CWE_TOP25", "MITRE_ATTACK")


def _choice(*values) -> Callable[[Any], Any]:
    def check(v):
        if v not in values:
            raise ValueError("must be one of " + ", ".join(map(str, values)))
        return v
    return check


def _bool(v):
    if not isinstance(v, bool):
        raise ValueError("must be true or false")
    return v


def _text(limit: int):
    def check(v):
        if not isinstance(v, str):
            raise ValueError("must be text")
        v = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", v).strip()
        if len(v) > limit:
            raise ValueError(f"must be at most {limit} characters")
        return v
    return check


def _time(v):
    if v == "" or (isinstance(v, str) and re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", v)):
        return v
    raise ValueError("must be a time such as 22:00, or empty")


def _webhook(v):
    from urllib.parse import urlsplit
    v = _text(500)(v)
    if not v:
        return v
    u = urlsplit(v)
    local = u.hostname in ("127.0.0.1", "localhost")
    if u.scheme != "https" and not (u.scheme == "http" and local):
        raise ValueError("must be an https:// address")
    if not u.hostname or u.username or u.password:
        raise ValueError("must be a plain https:// address without a user name")
    return v


def _frameworks(v):
    if not isinstance(v, list) or any(x not in FRAMEWORKS for x in v):
        raise ValueError("unknown framework")
    return [f for f in FRAMEWORKS if f in v]


def _profiles(v):
    if not isinstance(v, dict):
        raise ValueError("must be an object")
    return {str(k)[:80]: _text(1000)(t) for k, t in list(v.items())[:500] if str(t).strip()}


# key: (check, default, where it is enforced)
SCHEMA: Dict[str, tuple] = {
    # security
    "lock_minutes": (_choice(0, 1, 5, 15, 30), 5, "core/applock.py: idle time before the app locks, 0 = only when asked"),
    "lock_export": (_bool, False, "core/routers/export.py: ask for the PIN before saving a file"),
    "clipboard_seconds": (_choice(0, 30, 60), 0, "server/static/index.html: clears what Copy put on the clipboard"),
    "safe_links": (_bool, True, "server/static/index.html: shows where an outside link goes before it opens"),
    "warn_commands": (_bool, True, "core/cmdguard.py: flags commands that can disrupt a live system"),
    # alerts
    "notify_min": (_choice("P1", "P2", "P3", "P4"), "P2", "core/notify.py: least urgent alert that is announced"),
    "quiet_from": (_time, "", "core/notify.py"),
    "quiet_to": (_time, "", "core/notify.py"),
    "webhook_url": (_webhook, "", "core/notify.py"),
    "webhook_details": (_bool, False, "core/notify.py: include the alert title, which can name a client's system"),
    "kev_hours": (_choice(0, 24, 168), 0, "core/housekeeping.py: how often the CISA KEV catalogue is downloaded and checked"),
    # advisor
    "answer_format": (_choice("standard", "executive", "steps", "incident"), "standard", "core/rag.py"),
    "strict_sources": (_bool, False, "core/rag.py"),
    "org_rules": (_text(1500), "", "core/rag.py"),
    "frameworks": (_frameworks, [], "core/vectorstore.py: metadata filter, empty = all"),
    "profiles": (_profiles, {}, "core/rag.py: what each client runs, by engagement id"),
    # privacy
    "save_history": (_bool, True, "core/store.py"),
    "history_days": (_choice(0, 7, 30, 90), 0, "core/housekeeping.py"),
    "mask_secrets": (_bool, True, "core/store.py and core/exporter.py, with core/redact.py"),
    "offline": (_bool, False, "every outgoing connection"),
    # reports
    "export_format": (_choice("pdf", "docx", "md"), "pdf", "Export dialog"),
    "export_tlp": (_choice("", "TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"), "", "core/exporter.py"),
    "org_name": (_text(80), "", "core/exporter.py"),
    # appearance
    "text_size": (_choice(100, 115, 130, 150), 100, "server/static/index.html"),
    "high_contrast": (_bool, False, "server/static/index.html"),
    "motion": (_choice("system", "reduce"), "system", "server/static/index.html: animations, as well as the computer's own setting"),
}


def path() -> str:
    return os.path.join(config.DATA_DIR, "settings.json")


def _load() -> Dict[str, Any]:
    with _LOCK:
        p = path()
        try:
            mtime = os.stat(p).st_mtime_ns
        except OSError:
            mtime = None
        if _CACHE["path"] == p and _CACHE["mtime"] == mtime:
            return _CACHE["data"]
        raw: Dict[str, Any] = {}
        if mtime is not None:
            try:
                with open(p, encoding="utf-8") as fh:
                    raw = json.load(fh)
            except (OSError, ValueError):
                raw = {}
        data = {}
        for key, (check, default, _) in SCHEMA.items():
            try:
                data[key] = check(raw[key]) if isinstance(raw, dict) and key in raw else default
            except ValueError:
                data[key] = default
        _CACHE.update(path=p, mtime=mtime, data=data)
        return data


def get(key: str) -> Any:
    return _load()[key]


def all_prefs() -> Dict[str, Any]:
    return dict(_load())


def update(changes: Dict[str, Any]) -> List[str]:
    """Validates and saves. All or nothing: one bad value saves none.
    Returns the keys that changed."""
    with _LOCK:
        data = all_prefs()
        changed = []
        for key, value in changes.items():
            if key not in SCHEMA:
                raise ValueError(f"unknown setting '{key}'")
            try:
                value = SCHEMA[key][0](value)
            except ValueError as e:
                raise ValueError(f"{key} {e}")
            if data[key] != value:
                data[key] = value
                changed.append(key)
        if changed:
            os.makedirs(config.DATA_DIR, exist_ok=True)
            tmp = path() + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=1)
            os.replace(tmp, path())
            _CACHE.update(path=None)
            if "offline" in changed:
                apply_offline()
        return changed


def reset() -> None:
    with _LOCK:
        try:
            os.remove(path())
        except OSError:
            pass
        _CACHE.update(path=None)


def offline() -> bool:
    return bool(get("offline"))


def apply_offline() -> None:
    """Also stops the model libraries from checking Hugging Face for newer
    files, which they otherwise do every time a cached model is loaded."""
    global _WE_SET
    on = offline()
    if not on and not _WE_SET:
        return                         # leave the user's own HF_HUB_OFFLINE alone
    import sys
    if on and os.environ.get("HF_HUB_OFFLINE") != "1":
        os.environ["HF_HUB_OFFLINE"], _WE_SET = "1", True
    elif not on:
        os.environ.pop("HF_HUB_OFFLINE", None)
        _WE_SET = False
    const = sys.modules.get("huggingface_hub.constants")
    if const is not None:
        const.HF_HUB_OFFLINE = os.environ.get("HF_HUB_OFFLINE") == "1"


def profile(engagement_id: Optional[str]) -> str:
    return get("profiles").get(engagement_id or "", "")
