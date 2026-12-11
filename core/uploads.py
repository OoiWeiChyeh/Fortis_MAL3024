"""
Original uploaded files, resolved per engagement.

The search index stores chunks; triage, the KEV watch and the indicator hunt
need the original file (a CSV inventory, a log). Originals are stored as
<8 hex>_<name>, and until this module existed they were found by name alone,
newest first, across every engagement. Two clients who both uploaded
"assets.csv" therefore got each other's inventory: alerts about the wrong
company, and one client's host names shown in another's brief.

Now every upload is recorded with the engagement it belongs to, and only that
engagement can resolve it. Files uploaded before the record existed are used
only when exactly one unclaimed file has that name; otherwise the lookup
refuses and the user is asked to upload it again. Guessing would risk a
cross-client disclosure, which is worse than one repeated upload.
"""
from __future__ import annotations

import os
import re
from typing import Optional

from . import store
from .config import settings

_PREFIX = re.compile(r"^[0-9a-f]{8}_")


def raw_upload(engagement_id: str, filename: str) -> Optional[str]:
    """Path of the newest original with this name in THIS engagement."""
    safe = os.path.basename(filename)
    for disk_name in store.upload_disk_names(engagement_id, safe):
        path = os.path.join(settings.upload_dir, disk_name)
        if os.path.isfile(path):
            return path
    try:
        on_disk = [n for n in os.listdir(settings.upload_dir) if _PREFIX.match(n) and n[9:] == safe]
    except OSError:
        return None
    claimed = store.all_upload_disk_names()
    unclaimed = [n for n in on_disk if n not in claimed]
    return os.path.join(settings.upload_dir, unclaimed[0]) if len(unclaimed) == 1 else None


def delete_originals(engagement_id: str) -> int:
    """Removes the engagement's recorded originals from disk. Deleting an
    engagement used to leave them behind, although the privacy panel said its
    documents were removed."""
    removed = 0
    root = os.path.realpath(settings.upload_dir)
    for disk_name in store.upload_disk_names(engagement_id):
        path = os.path.realpath(os.path.join(root, os.path.basename(disk_name)))
        if os.path.dirname(path) == root and os.path.isfile(path):
            try:
                os.remove(path)
                removed += 1
            except OSError:
                continue
    store.forget_uploads(engagement_id)
    return removed

