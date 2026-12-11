"""
POST /export: the Export button. Writes the conversation case file, a single
reply, or the model-written security report as PDF, Word or Markdown into
the reports folder, and returns where it is (served by /report/download).

The conversation and reply exports need no model. The report export uses the
same builder as /report/generate, so the placeholder-report gate still
applies to it.
"""
from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import applock, audit, exporter, prefs, store
from .report import generate_report_result

router = APIRouter(prefix="/export", tags=["export"])


class ExportRequest(BaseModel):
    engagement_id: str
    kind: str = "conversation"          # conversation | message | report
    format: str = "pdf"                 # pdf | docx | md
    text: Optional[str] = None          # the reply, for kind="message"
    title: Optional[str] = None
    tlp: Optional[str] = None           # default follows the engagement
    defang: bool = True
    focus_instructions: str = ""
    allow_stub: bool = False
    pin: str = ""                       # when Settings asks for the PIN before export


@router.get("/options")
async def export_options(engagement_id: str = ""):
    eng = store.get_engagement(engagement_id) if engagement_id else None
    return {"formats": list(exporter.FORMATS), "kinds": list(exporter.KINDS),
            "tlp": [{"label": t, "meaning": exporter.TLP_MEANING[t]} for t in exporter.TLP_LEVELS],
            "default_tlp": exporter.default_tlp(eng), "default_format": prefs.get("export_format"),
            "ask_pin": applock.export_needs_pin()}


@router.post("")
async def export(req: ExportRequest):
    import asyncio

    fmt = (req.format or "").lower().lstrip(".")
    if fmt not in exporter.FORMATS:
        raise HTTPException(400, f"format must be one of {list(exporter.FORMATS)}")
    if req.kind not in exporter.KINDS:
        raise HTTPException(400, f"kind must be one of {list(exporter.KINDS)}")
    eng = store.get_engagement(req.engagement_id)
    if not eng:
        raise HTTPException(404, f"Engagement '{store.clean(req.engagement_id)}' not found.")
    tlp = (req.tlp or exporter.default_tlp(eng)).upper()
    if tlp not in exporter.TLP_LEVELS:
        raise HTTPException(400, f"tlp must be one of {list(exporter.TLP_LEVELS)}")

    if applock.export_needs_pin() and not applock.verify_pin(req.pin):
        raise HTTPException(403, "Enter your PIN to export.")

    if req.kind == "report":
        result = await generate_report_result(eng["id"], fmt, req.focus_instructions, allow_stub=req.allow_stub, pin_checked=True)
        if "error" in result:
            raise HTTPException(result.get("status", 400), result["error"])
        return result | {"kind": "report"}

    label = f"{eng['client_name']}, {eng['name']}"
    if req.kind == "message":
        text = (req.text or "").strip()
        if not text:
            raise HTTPException(400, "Nothing to export: the reply is empty.")
        if len(text) > exporter.MAX_TEXT:
            raise HTTPException(413, "That reply is too long to export.")
        title = (req.title or "Fortis reply").strip()[:120]
        markdown, hint = text, f"{eng['id']}-reply"
        title = f"{title}: {label}"
    else:
        markdown = await asyncio.to_thread(exporter.case_file, eng["id"])
        title, hint = f"Case file: {label}", f"{eng['id']}-case-file"
    try:
        result = await asyncio.to_thread(exporter.export_markdown, markdown, fmt, title=title, tlp=tlp,
                                         defang=req.defang, name_hint=hint)
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit.record("exported", f"{req.kind} as {fmt}, {tlp}: {result['filename']}")
    return result | {"kind": req.kind}
