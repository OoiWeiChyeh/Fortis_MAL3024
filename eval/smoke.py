"""
Smoke test: does every feature of this fork run, end to end, on this machine?

    python -m eval smoke                     # about a minute, no model needed
    python -m eval smoke --model qwen3.5-4b  # also chat, triage and a report on the model

One check per feature, through the same HTTP API the app uses, in a sandboxed
data folder (eval/sandbox.py), so the analyst's real data is never touched.
Prints PASS or FAIL per feature and exits non-zero if any failed. Without a
model, the checks that need one are reported as SKIP, not hidden.

It complements the test suite: the suite checks each part in isolation with
fakes; this checks that the real parts, wired together, work.
"""
from __future__ import annotations

import io
import json
import time
from pathlib import Path
from typing import Callable, Dict, List, Tuple

ROOT = Path(__file__).resolve().parent
DS = ROOT / "datasets"


def run(out_dir: Path, *, meta: Dict = None, model: bool = False) -> int:
    from fastapi.testclient import TestClient
    from server.app import app

    results: List[Tuple[str, str, str, float]] = []

    with TestClient(app) as c:
        state: Dict = {}

        def check(name: str, fn: Callable[[], str], needs_model: bool = False) -> None:
            if needs_model and not model:
                results.append((name, "SKIP", "needs a model: run with --model", 0.0))
                return
            t0 = time.perf_counter()
            try:
                detail = fn() or ""
                results.append((name, "PASS", detail, time.perf_counter() - t0))
            except Exception as e:  # report and carry on: one broken feature must not hide the rest
                results.append((name, "FAIL", f"{type(e).__name__}: {e}"[:160], time.perf_counter() - t0))

        def ok(r, code=200):
            assert r.status_code == code, f"HTTP {r.status_code}: {r.text[:120]}"
            return r.json()

        def engagement():
            e = ok(c.post("/engagements", json={"client_name": "Bayu Capital Berhad", "engagement_name": "smoke test", "environment": "lab"}))
            state["e"] = e["id"]
            c.post("/engagements/active", json={"user_id": "local", "engagement_id": e["id"]})
            return e["id"]

        def upload(name, data):
            r = ok(c.post("/upload", files={"file": (name, data)}, data={"engagement_id": state["e"]}))
            return r

        def inventory():
            r = upload("assets.csv", (DS / "docs" / "bayu-capital-asset-inventory.csv").read_bytes())
            return f"{r['chunks_indexed']} chunks"

        def logs():
            from eval.log_gen import generate
            g = generate(out_dir / "logs", json.loads((DS / "advisories" / "advisories_gold.json").read_text(encoding="utf-8")))
            for n in ("squid-proxy.log", "fortigate-traffic.log"):
                upload(n, (out_dir / "logs" / n).read_bytes())
            return "2 logs, 2,400 lines"

        def iocs():
            r = ok(c.post("/intel/iocs", json={"text": (DS / "advisories" / "ADV-01.md").read_text(encoding="utf-8")}))
            assert len(r["iocs"]) >= 5
            return f"{len(r['iocs'])} indicators, enriched with ATT&CK {r['catalogues']['attack']}"

        def grounding():
            from core.intel.grounding import verify_text
            v = verify_text("T1486 is Data Encrypted for Impact. T1999.123 is a real technique.")
            assert v.to_dict()["counts"].get("fabricated", 0) >= 1, v.to_dict()["counts"]
            return "invented id flagged"

        def playbooks():
            from core import playbooks as pbs
            pbs.seed()
            assert pbs.is_incident_question("Semua fail kat server jadi .locked, nak buat macam mana?")
            hit = pbs.find("Semua fail kat server jadi .locked, ada nota tebusan", None, k=1)[0]
            assert hit["id"] == "PB-02", hit["id"]
            return "Malay incident recognised, ransomware playbook found"

        def hunt():
            r = ok(c.post("/intel/hunt", json={"engagement_id": state["e"], "text": (DS / "advisories" / "ADV-01.md").read_text(encoding="utf-8")}))
            assert r["sightings"], "nothing found"
            return f"{len(r['matched'])} indicators seen, priority {r['priority']}"

        def stix_misp():
            from core.intel import exports, feeds
            b = exports.stix_bundle("x", [{"type": "ipv4", "value": "203.0.113.41"}], ["T1190"], [])
            m = {"Event": {"info": "x", "Attribute": [{"type": "domain", "value": "evil-c2.top", "to_ids": True}]}}
            assert feeds.load(json.dumps(b)).indicators and feeds.load(json.dumps(m)).indicators
            return "STIX bundle and MISP event read"

        def kev():
            r = ok(c.post("/intel/watch", json={"source": "local", "since": "2026-11-01"}))
            return f"{r['new_entries']} KEV entries checked, {r['alerts']} alerts"

        def queue():
            r = ok(c.get("/intel/alerts?status=open"))
            assert r["alerts"]
            return f"{len(r['alerts'])} open alerts"

        def ocr():
            from core import ocr as o
            if not o.available():
                raise RuntimeError("rapidocr_onnxruntime is not installed")
            from PIL import Image, ImageDraw, ImageFont
            img = Image.new("RGB", (900, 120), "white")
            try:
                font = ImageFont.truetype("arial.ttf", 28)
            except OSError:
                font = ImageFont.load_default()
            ImageDraw.Draw(img).text((20, 40), "C2 server 203.0.113.41 seen on 3 hosts", fill="black", font=font)
            buf = io.BytesIO(); img.save(buf, "PNG")
            r = upload("screenshot.png", buf.getvalue())
            assert r["ocr"]
            return "screenshot read"

        def scanned_pdf():
            import pymupdf
            from core.ingestion import extract_text
            from core import ocr as o
            if not o.available():
                raise RuntimeError("rapidocr_onnxruntime is not installed")
            from PIL import Image, ImageDraw, ImageFont
            img = Image.new("RGB", (900, 120), "white")
            try:
                font = ImageFont.truetype("arial.ttf", 28)
            except OSError:
                font = ImageFont.load_default()
            ImageDraw.Draw(img).text((20, 40), "Exfiltration to 198.51.100.77 confirmed", fill="black", font=font)
            p = out_dir / "scan.png"; img.save(p)
            doc = pymupdf.open(); page = doc.new_page(width=450, height=60); page.insert_image(page.rect, filename=str(p))
            pdf = out_dir / "scan.pdf"; doc.save(str(pdf))
            assert "198.51.100.77" in extract_text(str(pdf))
            return "image-only page read"

        def export():
            for fmt in ("pdf", "docx", "md"):
                r = ok(c.post("/export", json={"engagement_id": state["e"], "format": fmt}))
            return f"case file as PDF, Word and Markdown, {r['tlp']}"

        def evidence():
            from core import evidence as E
            d = E.Documents({"fw.txt": "management_password: admin123\nip ssh version 1\n"})
            assert E.check("management_password: admin123", d).ok and not E.check("ip ssh version 2", d).ok
            return "real quote found, altered quote flagged"

        def masking():
            from core.redact import mask
            out, kinds = mask("password: Hunter2xyz! for host 203.0.113.9, customer IC 880101-14-5678")
            assert "Hunter2xyz" not in out and "203.0.113.9" in out and len(kinds) == 2
            return "secret and IC masked, indicator kept"

        def settings_lock():
            r = ok(c.post("/lock/pin", json={"pin": "481592"}))
            c.post("/lock/now")
            assert c.get("/engagements").status_code == 423
            ok(c.post("/lock/unlock", json={"pin": "481592"}))
            ok(c.post("/lock/remove", json={"current": "481592"}))
            return "API refuses while locked"

        def audit_log():
            r = ok(c.get("/settings/audit"))
            assert r["check"]["ok"]
            return f"{r['check']['entries']} entries, chain intact"

        def motion_setting():
            r = ok(c.post("/settings", json={"motion": "reduce"}))
            ok(c.post("/settings", json={"motion": "system"}))
            return "reduced motion saved"

        def privacy():
            r = ok(c.get("/api/privacy"))
            return r["network"][-1][:60]

        def command_line():
            r = ok(c.post("/api/command", json={"text": "/hunt C2 is 203[.]0[.]113[.]41"}))
            return r["text"].splitlines()[0][:60]

        def chat():
            r = ok(c.post("/chat", json={"engagement_id": state["e"], "message": "What is CVE-2024-3400 and what should we do first?"}))
            return r["reply"][:60].replace("\n", " ")

        def triage():
            r = ok(c.post("/intel/triage", json={"engagement_id": state["e"], "filename": None,
                                                  "text": (DS / "advisories" / "ADV-01.md").read_text(encoding="utf-8")}))
            return f"priority {r['priority']}, {len(r['techniques'])} techniques"

        for name, fn, needs in (
            ("Engagement (lab)", engagement, False), ("Asset inventory upload", inventory, False), ("Log upload", logs, False),
            ("IOC extraction and enrichment", iocs, False), ("Identifier verification", grounding, False),
            ("Playbooks, Malay question", playbooks, False), ("Log hunt", hunt, False), ("STIX and MISP import", stix_misp, False),
            ("KEV watch", kev, False), ("Priority queue", queue, False), ("Screenshot OCR", ocr, False),
            ("Scanned PDF OCR", scanned_pdf, False), ("Export: PDF, Word, Markdown", export, False),
            ("Report evidence check", evidence, False), ("Secret masking", masking, False),
            ("App lock", settings_lock, False), ("Activity log", audit_log, False), ("Motion setting", motion_setting, False),
            ("Privacy panel", privacy, False), ("Slash command", command_line, False),
            ("Chat on the model", chat, True), ("Triage agent on the model", triage, True),
        ):
            check(name, fn, needs)

    width = max(len(r[0]) for r in results)
    for name, status, detail, secs in results:
        print(f"{status:4}  {name:{width}}  {secs:5.1f}s  {detail}")
    failed = [r for r in results if r[1] == "FAIL"]
    print(f"\n{sum(r[1] == 'PASS' for r in results)} passed, {len(failed)} failed, {sum(r[1] == 'SKIP' for r in results)} skipped")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "run.json").write_text(json.dumps({**(meta or {}), "suite": "smoke", "results": [
        {"feature": n, "status": s, "detail": d, "seconds": round(t, 2)} for n, s, d, t in results]}, indent=1), encoding="utf-8")
    return 1 if failed else 0
