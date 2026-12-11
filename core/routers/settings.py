"""
Settings, app lock and activity log endpoints.

    GET  /settings                 POST /settings {changes}
    GET  /settings/audit           GET  /settings/about
    POST /settings/export-data     POST /settings/wipe {"confirm": "DELETE EVERYTHING"}
    POST /settings/test-webhook
    GET  /lock/status              POST /lock/unlock | now | activity | pin | remove | totp/start | totp/confirm | totp/remove
"""
from __future__ import annotations

import asyncio
import io
import json
import os
import zipfile
from datetime import datetime
from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import applock, audit, config, notify, prefs, store, uploads, vectorstore
from ..config import settings as cfg

router = APIRouter(tags=["settings"])


# ---- settings ---------------------------------------------------------------------

@router.get("/settings")
async def get_settings():
    return {"values": prefs.all_prefs(), "frameworks": list(prefs.FRAMEWORKS), "lock": applock.status(),
            "webhook": dict(notify.last_delivery), "held": len(notify.held())}


@router.post("/settings")
async def set_settings(changes: Dict[str, Any]):
    pin = str(changes.pop("pin", "") or "")
    weaker = ((prefs.get("lock_export") and changes.get("lock_export") is False)
              or (prefs.get("lock_minutes") != 0 and changes.get("lock_minutes") == 0))
    if weaker and applock.enabled() and not applock.verify_pin(pin):
        # or whoever sits down at an unlocked computer could switch it off
        raise HTTPException(403, "Enter your PIN to weaken the lock.")
    try:
        changed = prefs.update(changes)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if changed:
        audit.record("settings changed", ", ".join(changed))      # names only, never values
    return {"changed": changed, "values": prefs.all_prefs()}


@router.post("/settings/test-webhook")
async def test_webhook():
    if prefs.offline():
        raise HTTPException(400, "Offline mode is on, so nothing can be sent.")
    if not prefs.get("webhook_url"):
        raise HTTPException(400, "Enter a webhook address first.")
    ok = await asyncio.to_thread(notify.send, [{"priority": "P4", "title": "Test alert from Fortis"}])
    if not ok:
        raise HTTPException(502, f"The test message was not accepted ({notify.last_delivery.get('why') or 'no answer'}).")
    return {"status": "sent"}


@router.get("/settings/audit")
async def get_audit(limit: int = 200):
    return {"entries": audit.entries(max(1, min(limit, 1000))), "check": audit.verify()}


@router.get("/settings/about")
async def about():
    from ..intel.enrich import catalogue_versions
    from ..main import app
    v = catalogue_versions()
    return {"version": app.version, "attack": v.get("attack"), "kev": v.get("kev"), "embedding_model": cfg.embedding_model,
            "offline": prefs.offline()}


class ExportDataRequest(BaseModel):
    pin: str = ""


@router.post("/settings/export-data")
async def export_data(req: ExportDataRequest):
    """Everything Fortis holds about the user's work, as one zip of JSON."""
    if applock.export_needs_pin() and not applock.verify_pin(req.pin):
        raise HTTPException(403, "Enter your PIN to export.")

    def build() -> str:
        buf = io.BytesIO()
        engs = store.list_engagements()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            def put(name, obj):
                z.writestr(name, json.dumps(obj, indent=1, ensure_ascii=False, default=str))
            put("engagements.json", [dict(e, files=vectorstore.list_engagement_files(e["id"])) for e in engs])
            put("chats.json", {e["id"]: store.get_chat_history(e["id"]) for e in engs})
            put("alerts.json", store.list_alerts())
            put("feedback.json", store.list_feedback())
            put("activity_log.json", audit.entries(100_000))
            p = prefs.all_prefs()
            if p["webhook_url"]:
                p["webhook_url"] = "(set)"           # the address is a credential
            put("settings.json", p)
        name = f"fortis-data-{datetime.now():%Y%m%d%H%M%S}.zip"
        with open(os.path.join(cfg.report_dir, name), "wb") as fh:
            fh.write(buf.getvalue())
        return name
    name = await asyncio.to_thread(build)
    audit.record("all data exported", name)
    return {"filename": name, "download_url": f"/report/download/{name}", "path": os.path.abspath(os.path.join(cfg.report_dir, name))}


class WipeRequest(BaseModel):
    confirm: str = ""
    pin: str = ""


@router.post("/settings/wipe")
async def wipe(req: WipeRequest):
    """Deletes every engagement, document, chat, alert and report. Models and
    the PIN are kept. Only folders inside the Fortis data folder are emptied."""
    if req.confirm != "DELETE EVERYTHING":
        raise HTTPException(400, "Type DELETE EVERYTHING to confirm.")
    if applock.enabled() and not applock.verify_pin(req.pin):
        raise HTTPException(403, "Enter your PIN to delete everything.")

    def go() -> Dict:
        n = 0
        for e in store.list_engagements():
            vectorstore.clear_engagement(e["id"])
            uploads.delete_originals(e["id"])
            store.delete_engagement(e["id"])
            n += 1
        files = 0
        root = os.path.realpath(config.DATA_DIR)
        for folder in (cfg.upload_dir, cfg.report_dir):
            real = os.path.realpath(folder)
            # a folder the user pointed somewhere else (REPORT_DIR) may hold
            # their own files, so it is left alone
            if os.path.dirname(real) != root:
                continue
            for f in os.listdir(real):
                p = os.path.join(real, f)
                if os.path.isfile(p):
                    try:
                        os.remove(p)
                        files += 1
                    except OSError:
                        pass
        with store._conn() as conn:
            conn.execute("DELETE FROM feedback")
            conn.execute("DELETE FROM clients WHERE id NOT IN (SELECT client_id FROM engagements)")
        prefs.reset()
        audit.clear()
        audit.record("everything deleted", f"{n} engagements, {files} files")
        return {"engagements": n, "files": files}
    return await asyncio.to_thread(go)


# ---- app lock -----------------------------------------------------------------------

class UnlockRequest(BaseModel):
    pin: str = ""
    code: str = ""
    recovery: str = ""


class PinRequest(BaseModel):
    pin: str = ""
    current: str = ""


class CodeRequest(BaseModel):
    code: str = ""
    current: str = ""


def _current(pin: str) -> None:
    if applock.enabled() and not applock.verify_pin(pin):
        w = applock.wait_seconds()
        raise HTTPException(403, "The current PIN is not right." + (f" Wait {w} seconds." if w else ""))


@router.get("/lock/status")
async def lock_status():
    return applock.status()


@router.post("/lock/unlock")
async def lock_unlock(req: UnlockRequest):
    ok, why = await asyncio.to_thread(applock.unlock, req.pin, req.code, req.recovery)
    audit.record("unlocked" if ok else "unlock failed", "recovery code" if req.recovery else "")
    if not ok:
        raise HTTPException(403, why)
    return {"message": why, **applock.status()}


@router.post("/lock/now")
async def lock_now():
    if not applock.enabled():
        raise HTTPException(400, "Set a PIN first.")
    applock.lock_now()
    audit.record("locked")
    return applock.status()


@router.post("/lock/activity")
async def lock_activity():
    """The page reports that someone is using it. It cannot unlock anything."""
    if not applock.is_locked():
        applock.touch()
    return {"locked": applock.is_locked()}


def _open_only() -> None:
    # /lock/ answers while locked, so these must refuse for themselves
    if applock.is_locked():
        raise HTTPException(423, "Fortis is locked.")


@router.post("/lock/pin")
async def lock_pin(req: PinRequest):
    _open_only()
    _current(req.current)
    try:
        codes = await asyncio.to_thread(applock.set_pin, req.pin)
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit.record("PIN set")
    return {"recovery_codes": codes, **applock.status()}


@router.post("/lock/remove")
async def lock_remove(req: PinRequest):
    _open_only()
    _current(req.current)
    applock.remove()
    audit.record("PIN removed")
    return applock.status()


@router.post("/lock/totp/start")
async def totp_start(req: PinRequest):
    _open_only()
    if not applock.enabled():
        raise HTTPException(400, "Set a PIN first.")
    _current(req.current)
    return applock.start_totp()


@router.post("/lock/totp/confirm")
async def totp_confirm(req: CodeRequest):
    _open_only()
    if not applock.confirm_totp(req.code):
        raise HTTPException(400, "That code did not match. Check the clock on your phone and try the next code.")
    audit.record("authenticator app added")
    return applock.status()


@router.post("/lock/totp/remove")
async def totp_remove(req: PinRequest):
    _open_only()
    _current(req.current)
    applock.remove_totp()
    audit.record("authenticator app removed")
    return applock.status()
