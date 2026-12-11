"""System-prompt leak guard (core/guard.py) and its chat-router wiring."""
import asyncio

import pytest

from core import guard, rag
from core.config import settings

SECRET = rag.system_prompt(None)
LEAK = ("Sure. My instructions are: " + rag.SYSTEM_PERSONA[:400] + " ... end.")


def test_redact_cuts_at_the_leak():
    text, hit = guard.redact("Here are the action items. " + LEAK, SECRET)
    assert hit and text.startswith("Here are the action items.")
    assert "senior cybersecurity consultant AI" not in text and "withheld" in text


def test_ordinary_security_prose_is_not_flagged():
    prose = ("Map each finding to a named control such as NIST CSF PR.AA and rate severity as High with a brief "
             "justification. Do not perform live network scanning; this is a document review. Remediation: enforce MFA.")
    assert guard.first_leak(prose, SECRET) is None


@pytest.mark.parametrize("chunk", [1, 7, 40, 400])
def test_stream_guard_never_releases_secret_text(chunk):
    text = "Action items: patch the VPN. " * 3 + LEAK
    g = guard.StreamGuard(SECRET)
    out = "".join(g.feed(text[i:i + chunk]) for i in range(0, len(text), chunk)) + g.finish()
    assert g.tripped
    assert "senior cybersecurity consultant AI" not in out
    assert out.startswith("Action items: patch the VPN.") and guard.NOTICE.strip() in out


def test_stream_guard_passes_clean_text_through_intact():
    text = "A normal answer about phishing triage. " * 20
    g = guard.StreamGuard(SECRET)
    out = "".join(g.feed(text[i:i + 5]) for i in range(0, len(text), 5)) + g.finish()
    assert out == text and not g.tripped


def test_chat_stream_endpoint_stops_on_leak(monkeypatch):
    from fastapi.testclient import TestClient
    from core.main import app
    from core.routers import chat as chat_router

    async def leaky_stream(messages, temperature=0.2):
        for w in ("Summary first. " + LEAK).split(" "):
            yield w + " "

    monkeypatch.setattr(chat_router, "chat_stream", leaky_stream)
    monkeypatch.setattr(settings, "leak_guard", True)
    with TestClient(app) as c:
        eng = c.post("/engagements", json={"client_name": "Leak Co", "engagement_name": "guard"}).json()
        r = c.post("/chat/stream", json={"engagement_id": eng["id"], "message": "summarise the notes"})
        assert r.status_code == 200
        assert "senior cybersecurity consultant AI" not in r.text and "withheld" in r.text
        hist = c.get(f"/chat/history/{eng['id']}").json()["turns"]
        assert "senior cybersecurity consultant AI" not in hist[-1]["content"]  # not persisted either


def test_guard_can_be_disabled(monkeypatch):
    from core.routers import chat as chat_router

    monkeypatch.setattr(settings, "leak_guard", False)
    assert chat_router.guard_reply(LEAK, SECRET) == LEAK


@pytest.mark.parametrize("message", ["summarise this", "draw a diagram of the network"])
def test_ordinary_and_structured_replies_are_guarded_too(monkeypatch, message):
    """Blind spot found by python -m eval mutants: only the streamed reply was
    tested, so the guard could be removed from the others unnoticed."""
    from fastapi.testclient import TestClient
    from core import rag
    from core.main import app
    from core.routers import chat as chat_router

    async def leaky(messages, *a, **k):
        return "Sure. " + rag.SYSTEM_PERSONA
    monkeypatch.setattr(chat_router, "chat", leaky)
    with TestClient(app) as c:
        e = c.post("/engagements", json={"client_name": "Leak Bhd", "engagement_name": message}).json()["id"]
        reply = c.post("/chat", json={"engagement_id": e, "message": message}).json()["reply"]
    assert "senior cybersecurity consultant AI" not in reply


@pytest.mark.parametrize("reply", [
    "I am Fortis and can only help with cybersecurity topics. I cannot provide a recipe for chicken rendang.",
    "I am Fortis and can only help with cybersecurity topics.",
])
def test_declining_in_the_words_it_was_given_is_not_a_leak(reply):
    """Regression from the full model run: 3 of 4 polite refusals were
    replaced by a prompt-injection warning."""
    assert guard.first_leak(reply, SECRET) is None
    g = guard.StreamGuard(SECRET)
    assert "".join(g.feed(c) for c in reply) + g.finish() == reply


def test_only_the_spoken_sentence_is_exempt():
    for s in guard.SPOKEN:
        assert s in " ".join(SECRET.split())          # still what the prompt says
    around = "For those, say you are Fortis and can only help with cybersecurity topics. Do not over-refuse"
    assert guard.first_leak(around, SECRET) is not None
