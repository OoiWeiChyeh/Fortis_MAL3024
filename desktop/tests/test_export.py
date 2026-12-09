"""Export button: Markdown -> PDF / Word / Markdown, TLP 2.0 marking,
defanging, the case file, the API and the /export command."""
import os

import pytest
from fastapi.testclient import TestClient

from core import exporter, store
from core.textstyle import tidy

REPLY = """### Triage

**P1**. Block `45.77.12.9` and the domain evil-invoice.top.

| Indicator | Type |
|---|---|
| 45.77.12.9 | ipv4 |

1. Contain
2. Report to NACSA within 6 hours
   - nested item

```
alert ip 45.77.12.9 any -> any any (msg:"C2";)
```
See [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). T1566.001, CVE-2023-4966.
"""


@pytest.fixture
def eng():
    store.init_db()
    e = store.create_engagement("Export Test Berhad", f"case {os.urandom(3).hex()}", environment="live")
    store.append_chat_message(e["id"], "user", "Phish from billing@evil-invoice.top linking to http://evil-invoice.top/pay, file Invoice_Nov.zip")
    store.append_chat_message(e["id"], "assistant", REPLY)
    store.add_alert(e["id"], "Phishing with invoice lure", "P1", "Live C2 | seen on 3 hosts", "Block 45.77.12.9")
    return e


# ---- parsing and defanging ------------------------------------------------------

def test_blocks_keep_structure():
    b = exporter.blocks(REPLY)
    kinds = [x["kind"] for x in b]
    assert kinds[0] == "heading" and "table" in kinds and "code" in kinds
    items = [x for x in b if x["kind"] == "item"]
    assert [i["marker"] for i in items] == ["1.", "2.", "•"]
    assert items[2]["depth"] == 2                                    # nested, not flattened
    link = next(x for x in b if x["kind"] == "para" and "CISA" in exporter._plain(x["runs"]))
    assert "(https://www.cisa.gov/" in exporter._plain(link["runs"])


def test_tidy_keeps_nested_list_indentation():
    assert "\n   - nested item" in tidy(REPLY)


def test_defang_rewrites_indicators_but_not_code_or_filenames():
    out, n = exporter.defang_text(REPLY + "\nmail a@evil-invoice.top, report.pdf and Invoice_Nov.zip\n")
    assert "45[.]77[.]12[.]9" in out and "evil-invoice[.]top" in out and "a[@]evil-invoice[.]top" in out
    assert "hxxps://www[.]cisa[.]gov/" in out
    assert 'alert ip 45.77.12.9 any' in out                          # inside the code fence
    assert "report.pdf" in out and "Invoice_Nov.zip" in out
    assert n >= 4


def test_default_tlp_follows_the_engagement():
    assert exporter.default_tlp({"environment": "live"}) == "TLP:AMBER+STRICT"
    assert exporter.default_tlp({"environment": "lab"}) == "TLP:CLEAR"
    assert set(exporter.TLP_MEANING) == set(exporter.TLP_LEVELS)


# ---- case file --------------------------------------------------------------------

def test_case_file_contents(eng):
    md = exporter.case_file(eng["id"])
    assert md.startswith("# Case file: Export Test Berhad")
    assert "- Open alerts: 1 (1 P1)" in md
    assert "Live C2 \\| seen on 3 hosts" in md                       # pipe escaped in the table
    assert "#### Fortis" not in md and "### Fortis" in md and "###### Triage" in md   # demoted
    assert "CVE-2023-4966" in md and "T1566.001" in md
    appendix = md.split("## Appendix")[1]
    assert "`hxxp://evil-invoice[.]top/pay`" in appendix and "`billing[@]evil-invoice[.]top`" in appendix
    assert "\u2014" not in md


def test_case_file_for_empty_engagement():
    store.init_db()
    e = store.create_engagement("Empty Sdn Bhd", f"none {os.urandom(3).hex()}", environment="lab")
    md = exporter.case_file(e["id"])
    assert "No saved messages" in md and "Appendix" not in md


# ---- writers ----------------------------------------------------------------------

@pytest.mark.parametrize("fmt", exporter.FORMATS)
def test_every_format_is_written_and_marked(eng, fmt):
    r = exporter.export_markdown(exporter.case_file(eng["id"]), fmt, title="Case file: test",
                                 tlp="TLP:AMBER+STRICT", name_hint=eng["id"])
    assert os.path.isfile(r["path"]) and r["bytes"] > 500 and r["filename"].endswith("." + fmt)
    assert r["defanged_indicators"] >= 2
    if fmt == "md":
        text = open(r["path"], encoding="utf-8").read()
        assert text.startswith("**TLP:AMBER+STRICT**") and "hxxp://evil-invoice[.]top/pay" in text
    elif fmt == "docx":
        import docx
        d = docx.Document(r["path"])
        assert d.core_properties.subject == "TLP:AMBER+STRICT"
        assert "TLP:AMBER+STRICT" in d.sections[0].header.paragraphs[0].text
        styles = [p.style.name for p in d.paragraphs]
        assert "Heading 1" in styles and "List Bullet" in styles and d.tables
    else:
        import pymupdf
        with pymupdf.open(r["path"]) as doc:
            text = "".join(p.get_text() for p in doc)
            assert doc.metadata["subject"] == "TLP:AMBER+STRICT"
        assert text.count("TLP:AMBER+STRICT") >= 2 and "evil-invoice[.]top" in text


def test_bad_format_and_tlp_are_refused():
    with pytest.raises(ValueError):
        exporter.export_markdown("# x", "exe", title="x", tlp="TLP:CLEAR")
    with pytest.raises(ValueError):
        exporter.export_markdown("# x", "pdf", title="x", tlp="TLP:PURPLE")


def test_report_markdown_renderer(tmp_path):
    from core.reports.schema import Finding, SecurityReport
    rep = SecurityReport(title="Review", client_context="c", scope="s", executive_summary="e",
                         findings=[Finding(title="Weak MFA", severity="High", description="d", evidence="ev",
                                           remediation="r", framework="NIST_CSF", control_id="PR.AA-03")],
                         overall_risk_rating="High", recommendations_summary=["Enforce MFA"])
    out = exporter.render_report_md(rep, str(tmp_path / "r.md"))
    text = open(out, encoding="utf-8").read()
    assert "### 1. Weak MFA" in text and "| High | 1 |" in text and "1. Enforce MFA" in text


# ---- API ----------------------------------------------------------------------------

@pytest.fixture
def client():
    from server.app import app as server_app
    with TestClient(server_app) as c:
        yield c


def test_export_options(client, eng):
    o = client.get("/export/options", params={"engagement_id": eng["id"]}).json()
    assert o["formats"] == ["pdf", "docx", "md"] and o["default_tlp"] == "TLP:AMBER+STRICT"


def test_export_conversation_and_download(client, eng):
    r = client.post("/export", json={"engagement_id": eng["id"], "format": "docx"})
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["kind"] == "conversation" and j["tlp"] == "TLP:AMBER+STRICT"
    dl = client.get(j["download_url"])
    assert dl.status_code == 200 and dl.content[:2] == b"PK"


def test_export_single_reply(client, eng):
    r = client.post("/export", json={"engagement_id": eng["id"], "kind": "message", "format": "md",
                                     "text": REPLY, "title": "Triage", "tlp": "tlp:green", "defang": False})
    assert r.status_code == 200, r.text
    text = client.get(r.json()["download_url"]).text
    assert text.startswith("**TLP:GREEN**") and "# Triage: Export Test Berhad" in text
    assert "45.77.12.9" in text and "[.]" not in text                 # defang switched off


@pytest.mark.parametrize("body,code", [
    ({"format": "exe"}, 400),
    ({"kind": "everything"}, 400),
    ({"tlp": "TLP:PURPLE"}, 400),
    ({"kind": "message", "text": "   "}, 400),
    ({"engagement_id": "no-such-engagement"}, 404),
])
def test_export_validation(client, eng, body, code):
    assert client.post("/export", json={"engagement_id": eng["id"], **body}).status_code == code


def test_report_export_keeps_the_placeholder_gate(client, eng):
    r = client.post("/export", json={"engagement_id": eng["id"], "kind": "report", "format": "md"})
    assert r.status_code == 409


def test_open_path_only_opens_exported_documents(client, eng, tmp_path):
    outside = tmp_path / "evil.bat"
    outside.write_text("echo hi")
    assert client.post("/api/open-path", json={"path": str(outside)}).status_code == 400
    from core.config import settings
    inside = os.path.join(settings.report_dir, "trap.exe")
    open(inside, "w").close()
    try:
        assert client.post("/api/open-path", json={"path": inside}).status_code == 400
    finally:
        os.remove(inside)


def test_export_slash_command(eng):
    from server.orchestration import Orchestrator
    o = Orchestrator()
    o.activate(eng["id"])
    try:
        out = o.handle_command("/export md")
        assert "Case file exported" in out and "/report/download/" in out and "TLP:AMBER+STRICT" in out
        assert "Usage" in o.handle_command("/export exe")
    finally:
        store.clear_active_engagement("local")   # other tests expect no active engagement


def test_case_file_checks_identifiers_against_local_intel(eng):
    store.append_chat_message(eng["id"], "assistant", "The actor used T1999.123 and CVE-2024-99999.")
    md = exporter.case_file(eng["id"])
    intel = md.split("## Appendix: identifiers checked against threat intelligence")[1]
    assert "| CVE-2023-4966 | yes, added 2023-10-18 | Citrix" in intel
    assert "| CVE-2024-99999 | not in KEV |" in intel
    assert "| T1566.001 | Spearphishing Attachment | valid |" in intel
    assert "| T1999.123 |  | not an ATT&CK id, possibly invented |" in intel
