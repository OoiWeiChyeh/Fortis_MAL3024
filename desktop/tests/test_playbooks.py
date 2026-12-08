"""SOC playbooks: dataset integrity, deterministic selection, metadata-filtered
retrieval, prompt inclusion rules and the triage brief section."""
import asyncio
import json
import re
from pathlib import Path

import pytest

from core import playbooks as pbs
from core.agents import triage as T
from core.intel.inventory import parse_inventory

DATA = Path(__file__).resolve().parents[2] / "eval" / "datasets"
GOLD = {g["id"]: g for g in json.loads((DATA / "advisories" / "advisories_gold.json").read_text(encoding="utf-8"))}
INVENTORY = (DATA / "docs" / "bayu-capital-asset-inventory.csv").read_text(encoding="utf-8")
_EMOJI = re.compile("[\U0001F300-\U0001FAFF\u2600-\u27bf]")


# ---- dataset ----------------------------------------------------------------

def test_dataset_shape_and_unique_ids():
    data = pbs.load()
    ids = [p["id"] for p in data["playbooks"]]
    assert len(ids) == len(set(ids)) >= 9
    assert set(data["reporting"]) >= {"ncii", "personal_data", "bnm", "mycert"}
    for p in data["playbooks"]:
        assert p["techniques"] and p["when"] and p["title"]
        assert set(p["steps"]) == set(pbs.PHASES), p["id"]
        assert all(p["steps"][ph] for ph in pbs.PHASES), p["id"]
        assert set(p["reporting"]) <= set(data["reporting"]), p["id"]


def test_every_technique_is_a_valid_attack_id():
    from core.intel.enrich import technique_status

    for p in pbs.playbooks():
        for t in p["techniques"]:
            assert technique_status(t) == "valid", f"{p['id']} cites {t}: {technique_status(t)}"


def test_dataset_has_no_em_dash_or_emoji():
    raw = pbs.PATH.read_text(encoding="utf-8")
    assert "\u2014" not in raw and "\u2013" not in raw
    assert not _EMOJI.search(raw)


def test_reporting_clocks_match_the_cited_law():
    rep = pbs.load()["reporting"]
    assert "6 hours" in rep["ncii"] and "NACSA" in rep["ncii"]
    assert "72 hours" in rep["personal_data"]
    assert len(pbs.load()["reporting_sources"]) >= 3


# ---- deterministic selection (triage path) ----------------------------------

def test_overlap_scores_exact_above_family():
    pb = pbs.by_id("PB-05")  # T1505.003, T1190, T1059
    assert pbs.overlap(pb, ["T1505.003"]) == 2
    assert pbs.overlap(pb, ["T1505.001"]) == 1   # same parent technique
    assert pbs.overlap(pb, ["T1486"]) == 0


def test_select_for_techniques_uses_gold_advisory_techniques():
    first = {a: pbs.select_for_techniques(GOLD[a]["techniques"])[0]["id"] for a in ("ADV-03", "ADV-09", "ADV-05")}
    assert first == {"ADV-03": "PB-03", "ADV-09": "PB-09", "ADV-05": "PB-01"}


def test_select_returns_nothing_without_a_match():
    assert pbs.select_for_techniques([]) == []
    assert pbs.select_for_techniques(["T1001"]) == []


def test_render_and_duties():
    pb = pbs.by_id("PB-02")
    text = pbs.render(pb, phases=("contain",), duties=pbs.duties_for(pb))
    assert text.startswith("PB-02 ") and "- Contain:" in text and "- Detect:" not in text
    assert "bnm" not in pbs.duties_for(pb, financial=False)
    if "bnm" in pb["reporting"]:
        assert "bnm" in pbs.duties_for(pb, financial=True)


def test_incident_question_detector():
    assert pbs.is_incident_question("We think we were hacked, what should we do?")
    assert pbs.is_incident_question("How do we contain ransomware on the file server?")
    assert not pbs.is_incident_question("Explain the difference between ISO 27001 and SOC 2.")


# ---- retrieval (hash-stub embeddings: structure, not semantics) -------------

@pytest.fixture(scope="module")
def seeded():
    pbs.seed(force=True)
    return pbs


def test_seed_indexes_overview_and_phase_chunks_once(seeded):
    col = seeded._collection()
    assert col.count() == len(seeded.playbooks()) * (1 + len(seeded.PHASES))
    assert seeded.seed() == 0  # same version: no re-index


def test_filtered_find_only_returns_playbooks_for_those_techniques(seeded):
    hits = seeded.find("anything at all", ["T1486"], k=5)
    assert hits and hits[0]["id"] == "PB-02"
    assert all(seeded.overlap(h, ["T1486"]) > 0 for h in hits)


def test_filtered_find_ranks_by_match_strength(seeded):
    hits = seeded.find("web server", ["T1505.003", "T1059"], k=3)
    assert hits[0]["id"] == "PB-05"  # covers both exactly


def test_semantic_mode_ignores_ids(seeded):
    hits = seeded.find("anything", ["T1486"], k=len(seeded.playbooks()), mode="semantic")
    assert len(hits) == len(seeded.playbooks())


def test_unknown_technique_falls_back_to_semantic(seeded):
    hits = seeded.find("files encrypted", ["T1001"], k=2)
    assert len(hits) == 2


# ---- prompt inclusion -------------------------------------------------------

def test_playbook_context_only_for_incident_questions(seeded):
    from core.rag import playbook_context

    assert playbook_context("What is ISO 27001 Annex A?", []) == ""
    section = playbook_context("We see T1486 on three servers. What do we do?", [])
    assert section.startswith("=== Response playbook") and "PB-02" in section
    assert "Reporting:" in section


def test_playbook_context_respects_the_setting(seeded, monkeypatch):
    from core import rag
    from core.config import settings

    monkeypatch.setattr(settings, "playbooks", False)
    block = rag.build_context_block("no-such-engagement", "Ransomware incident, T1486, what now?", ["T1486"])
    assert "Response playbook" not in block
    monkeypatch.setattr(settings, "playbooks", True)
    block = rag.build_context_block("no-such-engagement", "Ransomware incident, T1486, what now?", ["T1486"])
    assert "Response playbook" in block


def test_sandbox_configs_toggle_playbooks():
    from eval.sandbox import CONFIGS

    assert CONFIGS["baseline"]["FORTIS_PLAYBOOKS"] == "0"
    assert CONFIGS["hardened"]["FORTIS_PLAYBOOKS"] == "1"
    assert CONFIGS["playbooks-only"]["FORTIS_PLAYBOOKS"] == "1"


# ---- triage brief -----------------------------------------------------------

class _LLM:
    """Suggests techniques with quotes from ADV-03; the agent still verifies them."""

    async def __call__(self, messages, temperature=0.2, json_mode=False, max_tokens=None):
        if json_mode:
            return json.dumps({"techniques": [
                {"id": "T1566.001", "evidence": "The message carries an attachment named Invoice_Nov.zip"},
                {"id": "T1204.002", "evidence": "When the user opens it"},
            ]})
        return "### Summary\nInvoice phishing against finance teams."


def _triage(adv, **kw):
    text = (DATA / "advisories" / f"{adv}.md").read_text(encoding="utf-8")
    return asyncio.run(T.triage(text, llm=_LLM(), inventory=parse_inventory(INVENTORY), **kw))


def test_triage_brief_has_playbook_and_malaysian_duties():
    r = _triage("ADV-03")
    assert r.playbooks and r.playbooks[0]["id"] == "PB-03"
    assert "### Response playbook: PB-03" in r.markdown
    assert "Reporting duties (Malaysia)" in r.markdown
    assert any(s.name == "playbook" for s in r.steps)


def test_bnm_duty_only_for_financial_clients():
    bnm = pbs.load()["reporting"]["bnm"][:40]
    fin = _triage("ADV-03", sector="financial").markdown
    other = _triage("ADV-03", sector="healthcare").markdown
    if "bnm" in pbs.by_id("PB-03")["reporting"]:
        assert bnm in fin
    assert bnm not in other
