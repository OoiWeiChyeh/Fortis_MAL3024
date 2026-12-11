"""Evidence check on report findings: labels, report integration, and the PDF
that crashed on quoted code."""
import asyncio
import json

import pytest
from fastapi.testclient import TestClient

from core import evidence as E
from core.reports.schema import Finding, SecurityReport

DOC = """! Firewall
hostname: fw-prod-01
management_password: admin123
ip ssh version 1

User passwords must be rotated every 90 days.

CCTV recordings must be retained for 90 days.

New staff finish training within 30 days.

MFA is required for all privileged accounts.
"""
DOCS = E.Documents({"fw.txt": DOC})


@pytest.mark.parametrize("ev,status,line", [
    ("management_password: admin123", "found", 3),
    ('The file contains "ip ssh version 1" on the device', "found", 4),
    ("[fw.txt, chunk 0] hostname: fw-prod-01", "found", 2),
    ("Passwords of users are rotated each 90 days", "paraphrased", 6),
    ("management_password: admin456", "differs", 3),
    ("ip ssh version 11", "differs", 4),
    ("CCTV recordings must be retained for 30 days.", "differs", 8),      # 30 days is in another rule
    ("MFA is not required for privileged accounts.", "differs", 12),
    ("RDP port 3389 is open to the internet.", "not found", None),
    ("", "not found", None),
])
def test_labels(ev, status, line):
    c = E.check(ev, DOCS)
    assert (c.status, c.line) == (status, line), c
    assert c.sentence()


def test_one_unsupported_quote_is_enough_to_flag_the_finding():
    assert not E.check('"ip ssh version 1" and "telnet open to all hosts"', DOCS).ok


def _finding(**kw):
    return Finding(**{"title": "T", "severity": "High", "description": "d", "evidence": "ip ssh version 1", "remediation": "r", **kw})


def _report(*findings):
    return SecurityReport(title="R", client_context="c", scope="s", executive_summary="e", findings=list(findings),
                          overall_risk_rating="High", recommendations_summary=[])


def test_report_labels_are_set_by_code_and_bad_controls_removed():
    r = _report(_finding(evidence_check="Found in everything, trust me.", evidence="No such thing exists here at all", title="Invented"),
                _finding(framework="NIST_CSF", control_id="PR.AA-03", source_file="wrong.txt"),
                _finding(framework="NIST_CSF", control_id="PR.ZZ-99"), _finding(framework="CIS_CONTROLS", control_id="CIS-4"),
                _finding(framework="CIS_CONTROLS", control_id="CIS-99"), _finding(framework="OWASP_TOP10", control_id="A05:2025"))
    s = E.check_report(r, {"fw.txt": DOC})
    assert r.findings[0].evidence_check.startswith("Check before sending") and s["to_check"] == ["Invented"]
    assert r.findings[1].source_file == "fw.txt" and r.findings[1].control_id == "PR.AA-03"
    assert [f.control_id for f in r.findings[2:]] == [None, "CIS-4", None, "A05:2025"]
    assert s["confirmed"] == 5 and len(s["controls_removed"]) == 2


def test_pdf_report_survives_quoted_code(tmp_path):
    """Regression: evidence with < or & stopped the PDF with a ValueError."""
    from core.reports.pdf_report import render_pdf
    import pymupdf
    out = render_pdf(_report(_finding(evidence='if (a < b && c) { "<script>alert(1)</script>" }', title="XSS <b>", evidence_check="Found in a.py, line 1.")),
                     str(tmp_path / "r.pdf"))
    with pymupdf.open(out) as d:
        text = "".join(p.get_text() for p in d)
    assert "<script>alert(1)</script>" in text and "Evidence check:" in text


@pytest.mark.parametrize("fmt", ["docx", "pdf", "md"])
def test_every_report_format_shows_the_check(tmp_path, fmt):
    from core.routers.report import _RENDERERS
    path = str(tmp_path / f"r.{fmt}")
    _RENDERERS[fmt][0](_report(_finding(evidence_check="Found in fw.txt, line 4.")), path)
    if fmt == "md":
        text = open(path, encoding="utf-8").read()
    elif fmt == "pdf":
        import pymupdf
        text = "".join(p.get_text() for p in pymupdf.open(path))
    else:
        import docx
        text = "\n".join(p.text for p in docx.Document(path).paragraphs)
    assert "Found in fw.txt, line 4." in text


def test_slides_list_the_findings_to_check(tmp_path):
    from core.reports.pptx_report import render_pptx
    import pptx
    path = render_pptx(_report(_finding(title="Open RDP", evidence_check="Check before sending: not found.")), str(tmp_path / "r.pptx"))
    text = "\n".join(s.text_frame.text for sl in pptx.Presentation(path).slides for s in sl.shapes if s.has_text_frame)
    assert "Open RDP: Check before sending" in text


def test_report_reply_states_how_much_is_confirmed(monkeypatch):
    from core import analysis
    from core.main import app
    from core.report_intent import format_report_reply
    from core.routers.report import generate_report_result

    async def fake_chat(messages, **kw):
        return json.dumps({"title": "R", "client_context": "c", "scope": "s", "executive_summary": "e", "overall_risk_rating": "High",
                           "recommendations_summary": [], "findings": [
                               {"title": "Weak SSH", "severity": "High", "description": "d", "evidence": "ip ssh version 1", "remediation": "r"},
                               {"title": "Open RDP", "severity": "High", "description": "d", "evidence": "RDP port 3389 is open", "remediation": "r"}]})
    monkeypatch.setattr(analysis, "chat", fake_chat)
    with TestClient(app) as c:
        e = c.post("/engagements", json={"client_name": "Evidence Bhd", "engagement_name": "x"}).json()["id"]
        c.post("/upload", files={"file": ("fw.txt", DOC.encode())}, data={"engagement_id": e})
        r = asyncio.run(generate_report_result(e, "md", allow_stub=True))
    assert r["evidence"]["confirmed"] == 1 and r["evidence"]["to_check"] == ["Open RDP"]
    reply = format_report_reply(r, False)
    assert "1 of 2 findings confirmed" in reply and "**Check before sending:** Open RDP" in reply
