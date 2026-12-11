"""Bahasa Melayu and mixed questions: detection, search terms, and the gate
that decides whether a playbook is looked up at all."""
import json
from pathlib import Path

import pytest

from core import lang, rag, store
from core import playbooks as pbs

GOLD = [json.loads(l) for l in (Path(__file__).resolve().parents[2] / "eval" / "datasets" / "malay_gold.jsonl").read_text(encoding="utf-8").splitlines()]


@pytest.mark.parametrize("text", ["Macam mana nak kawal ransomware ni?", "Staff kami dapat email palsu", "Apakah kawalan akses yang sesuai?"])
def test_malay_is_recognised(text):
    assert lang.is_malay(text)


@pytest.mark.parametrize("text", [
    "How do we contain ransomware on the file server?", "Did the di Caprio account log in at 3 am?", "The pun in the log is odd",
    "Dan and Ada from IT kept the server up", "", "T1566.001", "juga", "SELECT * FROM users",
])
def test_english_is_left_alone(text):
    assert lang.expand(text) == text


def test_every_english_question_in_the_gold_sets_is_left_alone():
    qa = Path(__file__).resolve().parents[2] / "eval" / "datasets" / "soc_qa.jsonl"
    for q in [json.loads(l)["question"] for l in qa.read_text(encoding="utf-8").splitlines()] + [g["en"] for g in GOLD if "en" in g]:
        assert not lang.is_malay(q), q


@pytest.mark.parametrize("word,root", [("menyerang", "serang"), ("diserang", "serang"), ("serangan", "serang"), ("mencuri", "curi"),
                                       ("dicuri", "curi"), ("pembekal", "bekal"), ("memasang", "pasang"), ("penipuan", "tipu")])
def test_affixes_lead_to_the_root(word, root):
    assert root in lang.roots(word)


def test_expansion_adds_english_and_keeps_the_question():
    q = "Kata laluan staff kena curi, apa yang perlu kami lakukan?"
    out = lang.expand(q)
    assert out.startswith(q) and "password" in out and "stolen" in out


def test_reported_incidents_open_the_playbook_and_look_up_questions_do_not():
    """Regression: 8 of 10 incidents described in plain English were not
    recognised, so no playbook was looked up."""
    held = [g for g in GOLD if g["split"] in ("design", "held-out")]
    assert sum(pbs.is_incident_question(g["en"]) for g in held) >= 18
    assert sum(pbs.is_incident_question(g["ms"]) for g in held) >= 17
    for q in ("What is ISO 27001 Annex A?", "Which ATT&CK technique is web shell?", "In the uploaded policy, how long are logs kept?",
              "Apakah perbezaan antara ISO 27001 dan SOC 2?", "Explain how phishing works."):
        assert not pbs.is_incident_question(q), q


def test_malay_question_is_answered_in_malay_and_english_is_unchanged():
    store.init_db()
    pbs.seed(force=True)
    e = store.create_engagement("Bahasa Bhd", f"x{id(object())}")["id"]
    m = rag.build_chat_messages(e, "Fail kami kena kunci dan ada nota tebusan, apa yang perlu kami buat?")[-1]["content"]
    assert "Answer in clear Bahasa Melayu" in m and "Response playbook" in m
    assert "Fail kami kena kunci dan ada nota tebusan" in m.split("=== Client question ===")[1]
    assert "Bahasa Melayu" not in rag.build_chat_messages(e, "Files are encrypted, what do we do?")[-1]["content"]


def test_glossary_is_well_formed():
    g = lang._glossary()
    assert len(g["phrases"]) + len(g["words"]) > 180
    for k, v in {**g["phrases"], **g["words"]}.items():
        assert k == k.lower() and v.strip() and "\u2014" not in v
