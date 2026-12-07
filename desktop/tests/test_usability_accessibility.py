"""Usability and accessibility features: plain-text house style, audience
levels, lab/live environments, the priority queue, plain-language triage
guidance, privacy panel, feedback channel and the UI invariants behind them."""
import json
import re
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core import store
from core.textstyle import StreamTidy, tidy, tidy_obj

ROOT = Path(__file__).resolve().parents[2]
HTML = (ROOT / "server" / "static" / "index.html").read_text(encoding="utf-8")
JS = HTML[HTML.rindex("<script>"):]
EMOJI = re.compile("[\U0001F000-\U0001FAFF\u2600-\u27BF\u2B50\uFE0F]")


@pytest.fixture
def client():
    from server.app import app
    with TestClient(app) as c:
        yield c


# ---- house style: no emoji, no em dashes ------------------------------------

def test_tidy_rewrites_dashes_and_icons_but_not_code():
    assert tidy("Patch now \u2014 attackers are active.") == "Patch now, attackers are active."
    assert tidy("2019\u20142024") == "2019-2024"
    assert tidy("\u2705 done") == "Verified: done"
    assert tidy("\u26A0\uFE0F Check") == "Warning: Check"
    assert tidy("Great \U0001F680 work") == "Great work"
    assert tidy("`a \u2014 b` and \u2014 prose") == "`a \u2014 b` and, prose"
    assert tidy("```\nx \u2014 \U0001F680\n```") == "```\nx \u2014 \U0001F680\n```"


@pytest.mark.parametrize("size", [1, 2, 3, 7])
def test_stream_tidy_matches_whole_text(size):
    text = "Risk \u2014 high. Act now \U0001F6A8 please \u2014 today. Range 3\u20144."
    s = StreamTidy()
    out = "".join(s.feed(text[i:i + size]) for i in range(0, len(text), size)) + s.finish()
    assert out == tidy(text)


def test_tidy_obj_reaches_nested_report_fields():
    rep = {"title": "Audit \u2014 Q3", "findings": [{"remediation": "Enable MFA \u2705"}], "n": 3}
    assert tidy_obj(rep) == {"title": "Audit, Q3", "findings": [{"remediation": "Enable MFA Verified:"}], "n": 3}


def test_fixed_user_facing_text_has_no_emoji_or_em_dash():
    from core.guard import NOTICE
    from core.intel.grounding import verification_note, verify_text
    from core.report_intent import format_report_reply  # noqa: F401  (module imports cleanly)
    for text in (NOTICE, verification_note(verify_text("Phishing (T1566)")),
                 verification_note(verify_text("T1999 and CVE-2031-0001"))):
        assert "\u2014" not in text and not EMOJI.search(text), text
    visible = re.sub(r"<script[\s\S]*?</script>|<style[\s\S]*?</style>", "", HTML)
    assert "\u2014" not in visible and not EMOJI.search(visible)
    js_strings = re.findall(r"'[^'\n]*'|`[^`]*`|\"[^\"\n]*\"", JS)
    assert not [s for s in js_strings if "\u2014" in s or EMOJI.search(s)]


def test_chat_replies_are_tidied_streamed_and_not(client, monkeypatch):
    from core.routers import chat as chat_router

    async def fake_chat(messages, **kw):
        return "Risk \u2014 high \U0001F525."

    async def fake_stream(messages, temperature=0.2):
        for t in ["Risk ", "\u2014", " high ", "\U0001F525", "."]:
            yield t

    monkeypatch.setattr(chat_router, "chat", fake_chat)
    monkeypatch.setattr(chat_router, "chat_stream", fake_stream)
    eng = client.post("/engagements", json={"client_name": "Style Co", "engagement_name": "tidy"}).json()
    r = client.post("/chat", json={"engagement_id": eng["id"], "message": "risk?"})
    assert r.json()["reply"] == "Risk, high."
    r = client.post("/chat/stream", json={"engagement_id": eng["id"], "message": "risk?"})
    assert r.text == "Risk, high."


# ---- audience levels ---------------------------------------------------------

def test_audience_presets_shape_the_system_prompt():
    from core import rag
    plain = rag.system_prompt(None, "plain")
    assert rag.AUDIENCE_PRESETS["plain"] in plain and "non-specialist" in plain
    assert rag.system_prompt(None, "analyst") == rag.system_prompt(None)   # analyst = default
    assert rag.system_prompt(None, "bogus") == rag.system_prompt(None)
    assert "Do not use emoji or em dashes" in rag.SYSTEM_PERSONA


def test_audience_reaches_the_model(client, monkeypatch):
    from core.routers import chat as chat_router
    seen = {}

    async def fake_chat(messages, **kw):
        seen["system"] = messages[0]["content"]
        return "ok"

    monkeypatch.setattr(chat_router, "chat", fake_chat)
    eng = client.post("/engagements", json={"client_name": "Aud Co", "engagement_name": "plain"}).json()
    client.post("/chat", json={"engagement_id": eng["id"], "message": "what is MFA?", "audience": "plain"})
    assert "non-specialist" in seen["system"]


# ---- lab vs live environments ---------------------------------------------------

def test_environment_is_stored_and_validated(client):
    lab = client.post("/engagements", json={"client_name": "Env Co", "engagement_name": "drill", "environment": "lab"}).json()
    assert lab["environment"] == "lab"
    live = client.post("/engagements", json={"client_name": "Env Co", "engagement_name": "real"}).json()
    assert live["environment"] == "live"                    # safe default
    assert client.post("/engagements", json={"client_name": "Env Co", "engagement_name": "x",
                                             "environment": "prod"}).status_code == 400
    assert client.get(f"/engagements/{lab['id']}").json()["environment"] == "lab"


def test_new_engagement_command_accepts_lab():
    from server.orchestration import Orchestrator
    out = Orchestrator().handle_command("/new-engagement Cmd Co :: Workshop :: lab :: phishing drill")
    assert "Environment: **Lab (training or test data)**" in out
    eng = next(e for e in store.list_engagements() if e["name"] == "Workshop")
    assert eng["environment"] == "lab" and eng["notes"] == "phishing drill"


def test_migration_adds_environment_to_old_databases(tmp_path, monkeypatch):
    from core.config import settings
    db = tmp_path / "old.sqlite3"
    c = sqlite3.connect(db)
    c.executescript("CREATE TABLE clients (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL);"
                    "CREATE TABLE engagements (id TEXT PRIMARY KEY, client_id TEXT NOT NULL, name TEXT NOT NULL, "
                    "status TEXT NOT NULL DEFAULT 'active', notes TEXT DEFAULT '', created_at TEXT NOT NULL);"
                    "INSERT INTO clients VALUES ('o','Old','t'); INSERT INTO engagements (id, client_id, name, created_at) "
                    "VALUES ('o-e','o','legacy','t');")
    c.commit()
    c.close()
    monkeypatch.setattr(settings, "db_path", str(db))
    store.init_db()
    store.init_db()  # idempotent
    assert store.get_engagement("o-e")["environment"] == "live"


# ---- priority queue -------------------------------------------------------------

def test_alerts_sort_most_urgent_first_and_toggle(client):
    eng = client.post("/engagements", json={"client_name": "Queue Co", "engagement_name": "soc"}).json()
    low = store.add_alert(eng["id"], "low", "P4", "why", "next")
    high = store.add_alert(eng["id"], "high", "P1", "why", "next")
    mid = store.add_alert(eng["id"], "mid", "P2", "why", "next")
    order = [a["title"] for a in client.get(f"/intel/alerts?engagement_id={eng['id']}").json()["alerts"]]
    assert order == ["high", "mid", "low"]
    assert client.post(f"/intel/alerts/{high}", json={"status": "done"}).status_code == 200
    open_ = [a["title"] for a in client.get(f"/intel/alerts?engagement_id={eng['id']}&status=open").json()["alerts"]]
    assert open_ == ["mid", "low"]
    assert client.post(f"/intel/alerts/{mid}", json={"status": "deleted"}).status_code == 400
    assert client.post("/intel/alerts/999999", json={"status": "done"}).status_code == 404
    assert low


def test_alerts_are_deleted_with_their_engagement(client):
    eng = client.post("/engagements", json={"client_name": "Cascade Co", "engagement_name": "gone"}).json()
    store.add_alert(eng["id"], "t", "P3", "why", "next")
    client.delete(f"/engagements/{eng['id']}")
    assert not store.list_alerts(eng["id"])


# ---- plain-language triage guidance ------------------------------------------

GOLD = {g["id"]: g for g in json.loads((ROOT / "eval/datasets/advisories/advisories_gold.json").read_text(encoding="utf-8"))}


@pytest.mark.parametrize("adv", sorted(GOLD))
def test_plain_guidance_for_every_advisory(adv):
    import asyncio
    from core.agents import triage as T
    from core.intel.inventory import parse_inventory

    async def llm(messages, **kw):
        return json.dumps({"techniques": []}) if kw.get("json_mode") else "### Summary\nNote."

    inv = parse_inventory((ROOT / "eval/datasets/docs/bayu-capital-asset-inventory.csv").read_text(encoding="utf-8"))
    text = (ROOT / f"eval/datasets/advisories/{adv}.md").read_text(encoding="utf-8")
    r = asyncio.run(T.triage(text, llm=llm, inventory=inv))
    g = r.guidance
    assert g["priority"] == GOLD[adv]["priority"] and g["label"] == T.PRIORITY_WORDS[g["priority"]]
    assert 2 <= len(g["checklist"]) <= 7
    for s in [g["why"], g["next_step"], *g["checklist"]]:
        assert "\u2014" not in s and len(s.split()) <= 40          # short, plain sentences
    for name in GOLD[adv]["exposed_assets"]:
        assert name in g["why"] or name in g["next_step"]             # names the systems to act on
    md = r.markdown
    assert md.index("### At a glance") < md.index("### Analyst detail")   # plain first, depth below
    assert md.count("- [ ] ") == len(g["checklist"])


def test_triage_endpoint_adds_to_queue(client, monkeypatch):
    import engine
    from core import report_intent

    async def llm(messages, **kw):
        return json.dumps({"techniques": []}) if kw.get("json_mode") else "### Summary\nPatch the FortiGates."

    monkeypatch.setattr(engine, "chat", llm)
    monkeypatch.setattr(report_intent, "is_stub_backend", lambda: False)
    eng = client.post("/engagements", json={"client_name": "Triage Co", "engagement_name": "q"}).json()
    client.post("/upload", files={"file": ("assets.csv", (ROOT / "eval/datasets/docs/bayu-capital-asset-inventory.csv").read_bytes())},
                data={"engagement_id": eng["id"]})
    body = client.post("/intel/triage", json={"engagement_id": eng["id"],
                                              "text": (ROOT / "eval/datasets/advisories/ADV-05.md").read_text(encoding="utf-8")}).json()
    queued = client.get(f"/intel/alerts?engagement_id={eng['id']}").json()["alerts"]
    assert queued[0]["id"] == body["alert_id"] and queued[0]["priority"] == "P1"
    assert "fgt-branch-jb" in queued[0]["next_step"]


# ---- privacy and feedback --------------------------------------------------------

def test_privacy_panel_reports_local_storage(client):
    p = client.get("/api/privacy").json()
    assert {s["what"] for s in p["stored"]} >= {"AI models", "Uploaded documents (original files)"}
    assert any("no telemetry" in n for n in p["network"])
    assert {"engagements", "alerts", "feedback"} <= set(p["counts"])


def test_feedback_is_validated_and_saved(client):
    assert client.post("/api/feedback", json={"category": "accessibility", "message": "  "}).status_code == 400
    assert client.post("/api/feedback", json={"category": "spam", "message": "x"}).status_code == 400
    r = client.post("/api/feedback", json={"category": "accessibility", "message": "Focus ring hard to see",
                                           "assistive_tech": "NVDA"})
    assert r.status_code == 200 and store.list_feedback()[0]["assistive_tech"] == "NVDA"


# ---- UI invariants ---------------------------------------------------------------

def test_ui_has_one_visible_page_heading_and_labelled_controls():
    assert HTML.count("<h1") == 1 and '<h1 class="sr-only">Fortis cybersecurity advisor</h1>' in HTML
    assert '<label for="audience-select" class="sr-only">Explain for</label>' in HTML
    for d in ("dlg-queue", "dlg-privacy", "dlg-feedback"):
        assert f'<dialog id="{d}" aria-labelledby="{d}-title"' in HTML
    assert '<legend>What data will this engagement hold?</legend>' in HTML
    assert '<label for="fb-message">' in HTML and 'aria-describedby="fb-message-help fb-message-err"' in HTML


def test_environment_and_priority_are_never_colour_alone():
    assert "'LAB: training or test data' : 'LIVE CLIENT DATA'" in JS
    assert all(k in JS for k in ("P1: '<svg", "P2: '<svg", "P3: '<svg", "P4: '<svg"))  # a shape per priority
    assert "Act today" in JS and "For awareness" in JS


def test_high_impact_actions_are_confirmed():
    # type-to-confirm before deleting live client data, kept focusable with a reason
    assert 'id="del-eng-typed"' in HTML and "$('del-eng-typed').value.trim() === pendingDeleteName" in JS
    assert "To delete live client data, type the engagement name exactly as shown." in JS
    # cause and effect stated before a multi-GB download
    assert "This is the only time Fortis" in JS and "Download cancelled. Nothing was changed." in JS


def test_checklists_and_diagram_text_alternatives():
    assert "function enhanceTasks(bubble)" in JS and "label.htmlFor = id;" in JS
    assert "steps done" in JS and "setAttribute('aria-live', 'polite')" in JS
    assert "function addDiagramText(block, raw)" in JS and "Diagram as text" in JS
    assert "svg.setAttribute('role', 'img')" in JS


def test_diagram_contrast_fix_present():
    assert "edgeLabelBackground: '#0b1530'" in JS
