"""
Lightweight persistence for the client/engagement concept. Deliberately
plain sqlite3 (no ORM) â€” this is a single-user-ish local tool and the schema
is small and stable.

Concepts:
- Client: an organization/person you're advising (e.g. "Acme Corp").
- Engagement: a bounded piece of work for a client (e.g. "Q3 2026 Config
  Review"). Documents, chat history context, and reports are scoped to an
  engagement, not to a chat window, so switching Open WebUI chats, or
  coming back a week later, doesn't lose your uploaded material.
- active_engagement: which engagement a given Open WebUI user currently has
  selected, so the pipe doesn't need to ask every turn.
"""
import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import List, Dict, Optional

from .config import settings

CHAT_HISTORY_CAP = 500  # newest turns kept per engagement

_SCHEMA = """
CREATE TABLE IF NOT EXISTS clients (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS engagements (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES clients(id),
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    notes TEXT DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(client_id, name)
);

CREATE TABLE IF NOT EXISTS active_engagement (
    user_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id)
);

CREATE TABLE IF NOT EXISTS chat_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_chat_messages_engagement
    ON chat_messages(engagement_id, id);

-- Triaged advisories, the priority queue ("what needs attention now").
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    priority TEXT NOT NULL,
    why TEXT NOT NULL,
    next_step TEXT NOT NULL,
    links_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_engagement ON alerts(engagement_id, status);

-- Which engagement each original file on disk belongs to (core/uploads.py).
CREATE TABLE IF NOT EXISTS uploads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    filename TEXT NOT NULL,
    disk_name TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_uploads_engagement ON uploads(engagement_id, filename);

-- In-app feedback (usability and accessibility); stays on this machine.
CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL,
    message TEXT NOT NULL,
    assistive_tech TEXT NOT NULL DEFAULT '',
    context TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
"""

ENVIRONMENTS = ("live", "lab")
ALERT_STATUSES = ("open", "done")
PRIORITY_ORDER = {"P1": 1, "P2": 2, "P3": 3, "P4": 4}


@contextmanager
def _conn():
    conn = sqlite3.connect(settings.db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with _conn() as conn:
        conn.executescript(_SCHEMA)
        # Idempotent migration for databases created before environments
        # existed. Existing engagements default to "live": treating unknown
        # data as real client data is the safe assumption.
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(engagements)")}
        if "environment" not in cols:
            try:
                conn.execute("ALTER TABLE engagements ADD COLUMN environment TEXT NOT NULL DEFAULT 'live'")
            except sqlite3.OperationalError:  # another process added it first
                pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def clean(text: str) -> str:
    """Hostile input can carry unpaired surrogates (a JSON \\ud800 escape
    decodes to one), which sqlite3's utf-8 binding rejects outright. Replace
    them so crafted strings 500 the API; valid text is byte-identical."""
    if isinstance(text, str) and text:
        return text.encode("utf-8", errors="replace").decode("utf-8")
    return text


def _slugify(text: str, max_len: int = 40) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug[:max_len].strip("-") or "item"


# ---- Clients ----------------------------------------------------------

def get_or_create_client(name: str) -> Dict:
    name = clean(name).strip()
    with _conn() as conn:
        row = conn.execute("SELECT * FROM clients WHERE name = ?", (name,)).fetchone()
        if row:
            return dict(row)

        base_slug = _slugify(name)
        client_id = base_slug
        suffix = 2
        while conn.execute("SELECT 1 FROM clients WHERE id = ?", (client_id,)).fetchone():
            client_id = f"{base_slug}-{suffix}"
            suffix += 1

        conn.execute(
            "INSERT INTO clients (id, name, created_at) VALUES (?, ?, ?)",
            (client_id, name, _now()),
        )
        return {"id": client_id, "name": name, "created_at": _now()}


def list_clients() -> List[Dict]:
    with _conn() as conn:
        rows = conn.execute("SELECT * FROM clients ORDER BY name").fetchall()
        return [dict(r) for r in rows]


# ---- Engagements --------------------------------------------------------

def create_engagement(client_name: str, engagement_name: str, notes: str = "", environment: str = "live") -> Dict:
    if environment not in ENVIRONMENTS:
        raise ValueError(f"environment must be one of {ENVIRONMENTS}")
    client = get_or_create_client(clean(client_name))
    engagement_name = clean(engagement_name).strip()
    notes = clean(notes)
    with _conn() as conn:
        existing = conn.execute(
            "SELECT * FROM engagements WHERE client_id = ? AND name = ?",
            (client["id"], engagement_name),
        ).fetchone()
        if existing:
            return dict(existing)

        base_id = f"{client['id']}-{_slugify(engagement_name)}"
        eng_id = base_id
        suffix = 2
        while conn.execute("SELECT 1 FROM engagements WHERE id = ?", (eng_id,)).fetchone():
            eng_id = f"{base_id}-{suffix}"
            suffix += 1

        conn.execute(
            "INSERT INTO engagements (id, client_id, name, status, notes, created_at, environment) "
            "VALUES (?, ?, ?, 'active', ?, ?, ?)",
            (eng_id, client["id"], engagement_name, notes, _now(), environment),
        )
        return {
            "id": eng_id, "client_id": client["id"], "name": engagement_name,
            "status": "active", "notes": notes, "created_at": _now(), "environment": environment,
        }


def list_engagements(client_id: Optional[str] = None) -> List[Dict]:
    with _conn() as conn:
        if client_id:
            rows = conn.execute(
                "SELECT e.*, c.name AS client_name FROM engagements e "
                "JOIN clients c ON c.id = e.client_id WHERE e.client_id = ? "
                "ORDER BY e.created_at DESC",
                (client_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT e.*, c.name AS client_name FROM engagements e "
                "JOIN clients c ON c.id = e.client_id ORDER BY e.created_at DESC"
            ).fetchall()
        return [dict(r) for r in rows]


def get_engagement(engagement_id: str) -> Optional[Dict]:
    with _conn() as conn:
        row = conn.execute(
            "SELECT e.*, c.name AS client_name FROM engagements e "
            "JOIN clients c ON c.id = e.client_id WHERE e.id = ?",
            (clean(engagement_id),),
        ).fetchone()
        return dict(row) if row else None


def find_engagement_by_names(client_name: str, engagement_name: str) -> Optional[Dict]:
    with _conn() as conn:
        row = conn.execute(
            "SELECT e.*, c.name AS client_name FROM engagements e "
            "JOIN clients c ON c.id = e.client_id "
            "WHERE c.name = ? AND e.name = ?",
            (clean(client_name).strip(), clean(engagement_name).strip()),
        ).fetchone()
        return dict(row) if row else None


def set_engagement_status(engagement_id: str, status: str) -> None:
    with _conn() as conn:
        conn.execute("UPDATE engagements SET status = ? WHERE id = ?", (clean(status), clean(engagement_id)))


def delete_engagement(engagement_id: str) -> None:
    with _conn() as conn:
        conn.execute("DELETE FROM active_engagement WHERE engagement_id = ?", (clean(engagement_id),))
        conn.execute("DELETE FROM chat_messages WHERE engagement_id = ?", (clean(engagement_id),))
        conn.execute("DELETE FROM engagements WHERE id = ?", (clean(engagement_id),))


# ---- Original uploads, per engagement -----------------------------------

def record_upload(engagement_id: str, filename: str, disk_name: str) -> None:
    with _conn() as conn:
        conn.execute("INSERT OR IGNORE INTO uploads (engagement_id, filename, disk_name, created_at) VALUES (?, ?, ?, ?)",
                     (clean(engagement_id), clean(filename), clean(disk_name), _now()))


def upload_disk_names(engagement_id: str, filename: Optional[str] = None) -> List[str]:
    """Newest first."""
    sql, args = "SELECT disk_name FROM uploads WHERE engagement_id = ?", [clean(engagement_id)]
    if filename is not None:
        sql += " AND filename = ?"
        args.append(clean(filename))
    with _conn() as conn:
        return [r["disk_name"] for r in conn.execute(sql + " ORDER BY id DESC", args).fetchall()]


def all_upload_disk_names() -> set:
    with _conn() as conn:
        return {r["disk_name"] for r in conn.execute("SELECT disk_name FROM uploads").fetchall()}


def forget_uploads(engagement_id: str) -> None:
    with _conn() as conn:
        conn.execute("DELETE FROM uploads WHERE engagement_id = ?", (clean(engagement_id),))


# ---- Active engagement per user -----------------------------------------

def set_active_engagement(user_id: str, engagement_id: str) -> None:
    with _conn() as conn:
        conn.execute(
            "INSERT INTO active_engagement (user_id, engagement_id) VALUES (?, ?) "
            "ON CONFLICT(user_id) DO UPDATE SET engagement_id = excluded.engagement_id",
            (clean(user_id), clean(engagement_id)),
        )


def get_active_engagement(user_id: str) -> Optional[Dict]:
    with _conn() as conn:
        row = conn.execute(
            "SELECT engagement_id FROM active_engagement WHERE user_id = ?", (clean(user_id),)
        ).fetchone()
        if not row:
            return None
        return get_engagement(row["engagement_id"])


def clear_active_engagement(user_id: str) -> None:
    with _conn() as conn:
        conn.execute("DELETE FROM active_engagement WHERE user_id = ?", (clean(user_id),))


# ---- Chat history per engagement -----------------------------------------

def append_chat_message(engagement_id: str, role: str, content: str) -> int:
    """Stores one chat turn. Validates engagement existence (raises KeyError)
    so a race with engagement deletion cannot orphan rows. Older turns beyond
    CHAT_HISTORY_CAP are pruned."""
    if role not in ("user", "assistant"):
        raise ValueError(f"Invalid chat role: {role!r}")
    if not get_engagement(engagement_id):
        raise KeyError(f"Engagement '{engagement_id}' not found.")
    from . import prefs
    if not prefs.get("save_history"):
        return 0                       # Settings: nothing said here is kept
    content = clean(content)
    if prefs.get("mask_secrets"):
        from .redact import mask
        content = mask(content)[0]
    with _conn() as conn:
        cur = conn.execute(
            "INSERT INTO chat_messages (engagement_id, role, content, created_at) "
            "VALUES (?, ?, ?, ?)",
            (clean(engagement_id), role, content, _now()),
        )
        conn.execute(
            "DELETE FROM chat_messages WHERE engagement_id = ? AND id NOT IN ("
            "SELECT id FROM chat_messages WHERE engagement_id = ? "
            "ORDER BY id DESC LIMIT ?)",
            (clean(engagement_id), clean(engagement_id), CHAT_HISTORY_CAP),
        )
        return cur.lastrowid


def get_chat_history(engagement_id: str, limit: int = CHAT_HISTORY_CAP) -> List[Dict]:
    """Returns persisted turns oldest-first, capped at the most recent *limit*."""
    if not get_engagement(engagement_id):
        raise KeyError(f"Engagement '{engagement_id}' not found.")
    with _conn() as conn:
        rows = conn.execute(
            "SELECT role, content, created_at FROM ("
            "  SELECT id, role, content, created_at FROM chat_messages"
            "  WHERE engagement_id = ? ORDER BY id DESC LIMIT ?"
            ") ORDER BY id ASC",
            (clean(engagement_id), max(1, int(limit))),
        ).fetchall()
        return [dict(r) for r in rows]


def clear_chat_history(engagement_id: str) -> int:
    if not get_engagement(engagement_id):
        raise KeyError(f"Engagement '{engagement_id}' not found.")
    with _conn() as conn:
        cur = conn.execute(
            "DELETE FROM chat_messages WHERE engagement_id = ?", (clean(engagement_id),)
        )
        return cur.rowcount


# ---- Priority queue (triaged advisories) ------------------------------------

def add_alert(engagement_id: str, title: str, priority: str, why: str, next_step: str,
              links: Optional[Dict[str, str]] = None) -> int:
    if priority not in PRIORITY_ORDER:
        raise ValueError("priority must be P1..P4")
    now = _now()
    with _conn() as conn:
        cur = conn.execute(
            "INSERT INTO alerts (engagement_id, title, priority, why, next_step, links_json, status, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?)",
            (clean(engagement_id), clean(title)[:300], priority, clean(why)[:1000], clean(next_step)[:1000],
             json.dumps(links or {}), now, now),
        )
        alert_id = int(cur.lastrowid)
    try:
        from . import notify
        notify.on_alert(priority, title)
    except Exception:                  # delivery must never lose the alert itself
        pass
    return alert_id


def list_alerts(engagement_id: Optional[str] = None, status: Optional[str] = None) -> List[Dict]:
    """Most urgent first: open before done, then P1..P4, then newest."""
    sql = ("SELECT a.*, e.name AS engagement_name, e.environment, c.name AS client_name FROM alerts a "
           "JOIN engagements e ON e.id = a.engagement_id JOIN clients c ON c.id = e.client_id")
    where, args = [], []
    if engagement_id:
        where.append("a.engagement_id = ?")
        args.append(clean(engagement_id))
    if status:
        where.append("a.status = ?")
        args.append(status)
    if where:
        sql += " WHERE " + " AND ".join(where)
    with _conn() as conn:
        rows = [dict(r) for r in conn.execute(sql, args).fetchall()]
    for r in rows:
        try:
            r["links"] = json.loads(r.pop("links_json") or "{}")
        except ValueError:
            r["links"] = {}
    rows.sort(key=lambda r: (r["status"] != "open", PRIORITY_ORDER.get(r["priority"], 9), -_ts(r["created_at"])))
    return rows


def _ts(iso: str) -> float:
    try:
        return datetime.fromisoformat(iso).timestamp()
    except (TypeError, ValueError):
        return 0.0


def set_alert_status(alert_id: int, status: str) -> bool:
    if status not in ALERT_STATUSES:
        raise ValueError(f"status must be one of {ALERT_STATUSES}")
    with _conn() as conn:
        cur = conn.execute("UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?", (status, _now(), int(alert_id)))
        return cur.rowcount > 0


# ---- Feedback ---------------------------------------------------------------

FEEDBACK_CATEGORIES = ("accessibility", "usability", "wrong-answer", "bug", "other")


def add_feedback(category: str, message: str, assistive_tech: str = "", context: str = "") -> int:
    if category not in FEEDBACK_CATEGORIES:
        raise ValueError(f"category must be one of {FEEDBACK_CATEGORIES}")
    message = clean(message or "").strip()
    if not message:
        raise ValueError("message is required")
    with _conn() as conn:
        cur = conn.execute(
            "INSERT INTO feedback (category, message, assistive_tech, context, created_at) VALUES (?, ?, ?, ?, ?)",
            (category, message[:4000], clean(assistive_tech or "")[:200], clean(context or "")[:500], _now()),
        )
        return int(cur.lastrowid)


def list_feedback() -> List[Dict]:
    with _conn() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM feedback ORDER BY id DESC").fetchall()]


def data_counts() -> Dict[str, int]:
    with _conn() as conn:
        def n(sql):
            return int(conn.execute(sql).fetchone()[0])
        return {
            "clients": n("SELECT COUNT(*) FROM clients"),
            "engagements": n("SELECT COUNT(*) FROM engagements"),
            "chat_messages": n("SELECT COUNT(*) FROM chat_messages"),
            "alerts": n("SELECT COUNT(*) FROM alerts"),
            "feedback": n("SELECT COUNT(*) FROM feedback"),
        }
