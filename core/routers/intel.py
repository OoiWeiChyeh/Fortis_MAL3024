"""
Threat-intel endpoints: deterministic IOC extraction and the advisory
triage agent (core/agents/triage.py).

    POST /intel/iocs    {"text": "..."}                     -> enriched indicators
    POST /intel/triage  {"engagement_id": "...", "text": "..." | "filename": "..."}
    POST /intel/hunt    {"engagement_id": "...", "text" | "filename" | "alert_id"}  -> indicators seen in the logs
    POST /intel/watch   {"source": "local"|"download", "since": "YYYY-MM-DD", "dry_run": false}
    GET  /intel/watch   -> last runs of the KEV watch agent

Triage uses the engagement's uploaded asset inventory (any uploaded CSV with
a product column) for exposure, and writes four artefacts to the reports
folder, served by the existing /report/download route: the brief (.md), a
STIX 2.1 bundle, Sigma rules and an ATT&CK Navigator layer.
"""
from __future__ import annotations

import hashlib
import os
import re
from typing import Dict, List, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import audit, prefs, store, vectorstore
from ..config import settings
from ..intel import exports
from ..intel.enrich import catalogue_versions, enrich_text
from ..intel.inventory import Asset, parse_inventory
from ..textstyle import tidy
from ..uploads import raw_upload

router = APIRouter(prefix="/intel", tags=["intel"])

MAX_ADVISORY_CHARS = 60_000


class IocRequest(BaseModel):
    text: str


class TriageRequest(BaseModel):
    engagement_id: str
    text: Optional[str] = None
    filename: Optional[str] = None


def engagement_inventory(engagement_id: str) -> List[Asset]:
    assets: List[Asset] = []
    for name in vectorstore.list_engagement_files(engagement_id):
        if not name.lower().endswith(".csv"):
            continue
        path = raw_upload(engagement_id, name)
        if not path:
            continue
        try:
            with open(path, encoding="utf-8-sig", errors="replace") as fh:
                assets += parse_inventory(fh.read())
        except OSError:
            continue
    return assets


def _advisory_text(engagement_id: str, text: Optional[str], filename: Optional[str]) -> str:
    if filename:
        if filename not in vectorstore.list_engagement_files(engagement_id):
            raise HTTPException(404, f"'{store.clean(filename)}' is not uploaded to this engagement.")
        path = raw_upload(engagement_id, filename)
        if not path:
            raise HTTPException(404, "The original upload is no longer on disk; upload it again.")
        from ..ingestion import extract_text
        text = extract_text(path)
    text = store.clean(text or "").strip()
    if len(text) < 40:
        raise HTTPException(400, "Paste the advisory text (or name an uploaded advisory file) to triage.")
    return text[:MAX_ADVISORY_CHARS]


def _write_artefacts(result, text: str) -> Dict[str, str]:
    slug = re.sub(r"[^a-z0-9]+", "-", result.title.lower()).strip("-")[:40] or "advisory"
    base = f"triage-{slug}-{hashlib.sha256(text.encode('utf-8', 'replace')).hexdigest()[:8]}"
    tech = [t["id"] for t in result.techniques]
    cves = [c["cve"] for c in result.cves]
    files = {
        "STIX 2.1 bundle": (f"{base}.stix.json", exports.dumps(exports.stix_bundle(result.title, result.iocs, tech, cves, result.narrative))),
        "Sigma rules": (f"{base}.sigma.yml", "---\n".join(exports.sigma_rules(result.title, result.iocs, tech, result.priority)) or "# no indicators\n"),
        "ATT&CK Navigator layer": (f"{base}.layer.json", exports.dumps(exports.navigator_layer(
            result.title, tech, {t["id"]: t.get("evidence") or "named in advisory" for t in result.techniques}))),
    }
    links = {}
    for label, (name, content) in files.items():
        with open(os.path.join(settings.report_dir, name), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        links[label] = f"/report/download/{name}"
    from ..agents.triage import render_markdown
    result.markdown = tidy(render_markdown(result, links))  # house style in the chat and the .md file
    with open(os.path.join(settings.report_dir, f"{base}.md"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(result.markdown)
    links["Triage brief (.md)"] = f"/report/download/{base}.md"
    return links


async def run_triage(engagement_id: str, text: Optional[str] = None, filename: Optional[str] = None) -> Dict:
    eng = store.get_engagement(engagement_id)
    if not eng:
        raise HTTPException(404, f"Engagement '{store.clean(engagement_id)}' not found.")
    advisory = _advisory_text(engagement_id, text, filename)
    from ..agents.triage import triage

    client = (dict(eng).get("client_name") or "the client")
    result = await triage(advisory, inventory=engagement_inventory(engagement_id), client=client,
                          hunter=_hunter(engagement_id, advisory, filename or ""))
    links = _write_artefacts(result, advisory)
    g = result.guidance
    # into the priority queue: what matters most right now, why, next step
    alert_id = store.add_alert(engagement_id, result.title, result.priority, g["why"], g["next_step"], links)
    audit.record("advisory triaged", f"{engagement_id}, {result.priority}")
    return {**result.to_dict(), "links": links, "alert_id": alert_id}


def _hunter(engagement_id: str, advisory: str, filename: str):
    """The triage agent hands over to the hunt agent when this engagement has
    logs. None when it has none, so triage without logs is unchanged."""
    from ..agents import hunt as H
    from ..intel import feeds

    logs = H.engagement_logs(engagement_id, exclude=filename)
    if not logs:
        return None
    known = {a.name.lower(): a.name for a in engagement_inventory(engagement_id) if len(a.name) > 3}

    def go() -> Dict:
        rep = H.hunt(feeds.load(advisory), logs, known)
        return {**rep.to_dict(), "markdown": H.brief_section(rep), **(H.alert_text(rep) if rep.sightings else {})}
    return go


class HuntRequest(BaseModel):
    engagement_id: str
    text: Optional[str] = None
    filename: Optional[str] = None
    alert_id: Optional[int] = None     # hunt for the indicators of a triaged advisory in the queue


@router.post("/hunt")
async def hunt_endpoint(req: HuntRequest):
    """Searches this engagement's logs for indicators from pasted text, an
    uploaded advisory, STIX bundle or MISP event, or a queue alert. No model."""
    return await run_hunt(req.engagement_id, req.text, req.filename, req.alert_id)


async def run_hunt(engagement_id: str, text: Optional[str] = None, filename: Optional[str] = None,
                   alert_id: Optional[int] = None) -> Dict:
    import asyncio
    from ..agents import hunt as H

    if not store.get_engagement(engagement_id):
        raise HTTPException(404, f"Engagement '{store.clean(engagement_id)}' not found.")
    title = filename or ""
    if alert_id is not None:
        alert = next((a for a in store.list_alerts(engagement_id) if a["id"] == alert_id), None)
        if not alert:
            raise HTTPException(404, "No such alert in this engagement.")
        name = os.path.basename(alert["links"].get("STIX 2.1 bundle", ""))
        path = os.path.join(settings.report_dir, name)
        if not name or not os.path.isfile(path):
            raise HTTPException(400, "This alert has no indicator list to search for.")
        with open(path, encoding="utf-8") as fh:
            text, title = fh.read(), alert["title"]
    elif filename:
        if filename not in vectorstore.list_engagement_files(engagement_id):
            raise HTTPException(404, f"'{store.clean(filename)}' is not uploaded to this engagement.")
        path = raw_upload(engagement_id, filename)
        if not path:
            raise HTTPException(404, "The original upload is no longer on disk; upload it again.")
        from ..ingestion import extract_text
        text = await asyncio.to_thread(extract_text, path)
    text = store.clean(text or "").strip()
    if not text:
        raise HTTPException(400, "Paste the indicators, or name an uploaded advisory, STIX bundle or MISP event.")
    rep, extra = await asyncio.to_thread(H.run_hunt, engagement_id, text[:4_000_000], title=title, exclude=filename or "")
    audit.record("logs searched", f"{engagement_id}, {len(rep.sightings)} sightings")
    return {**rep.to_dict(), **extra}


class WatchRequest(BaseModel):
    source: str = "local"          # local | download
    since: Optional[str] = None    # replay: entries added on/after this date count as new
    engagement_id: Optional[str] = None
    dry_run: bool = False


@router.post("/watch")
async def watch(req: WatchRequest):
    """Runs the KEV watch agent now (core/agents/kev_watch.py)."""
    import asyncio
    from datetime import date
    from ..agents import kev_watch

    if req.source not in ("local", "download"):
        raise HTTPException(400, "source must be 'local' or 'download'.")
    if req.since:
        try:
            date.fromisoformat(req.since)
        except ValueError:
            raise HTTPException(400, "since must be a date like 2026-09-01.")
    if req.engagement_id and not store.get_engagement(req.engagement_id):
        raise HTTPException(404, "No such engagement.")
    if req.source == "download" and prefs.offline():
        raise HTTPException(400, "Offline mode is on (Settings, Privacy), so the catalogue was not downloaded.")
    try:
        r = await asyncio.to_thread(kev_watch.run_watch, source=req.source, since=req.since,
                                    engagement_ids=[req.engagement_id] if req.engagement_id else None, dry_run=req.dry_run)
    except OSError as e:
        raise HTTPException(502, f"Could not fetch the CISA KEV feed ({e.__class__.__name__}). The local catalogue is unchanged.")
    return {**r.to_dict(), "markdown": tidy(kev_watch.render_report(r))}


@router.get("/watch")
async def watch_status():
    from ..agents import kev_watch
    return kev_watch.status()


class AlertUpdate(BaseModel):
    status: str  # open | done


@router.get("/alerts")
async def alerts(engagement_id: Optional[str] = None, status: Optional[str] = None):
    """Triaged advisories, most urgent first (open before done, P1..P4)."""
    if status and status not in store.ALERT_STATUSES:
        raise HTTPException(400, "status must be 'open' or 'done'.")
    return {"alerts": store.list_alerts(engagement_id, status)}


@router.post("/alerts/{alert_id}")
async def update_alert(alert_id: int, req: AlertUpdate):
    if req.status not in store.ALERT_STATUSES:
        raise HTTPException(400, "status must be 'open' or 'done'.")
    if not store.set_alert_status(alert_id, req.status):
        raise HTTPException(404, "No such alert.")
    return {"id": alert_id, "status": req.status}


@router.post("/iocs")
async def iocs(req: IocRequest):
    text = store.clean(req.text or "")[:MAX_ADVISORY_CHARS]
    return {"catalogues": catalogue_versions(), "iocs": enrich_text(text)}


@router.post("/triage")
async def triage_endpoint(req: TriageRequest):
    from ..report_intent import is_stub_backend

    if is_stub_backend():
        raise HTTPException(409, "Triage needs a loaded model (the stub backend would write placeholder narrative).")
    return await run_triage(req.engagement_id, req.text, req.filename)
