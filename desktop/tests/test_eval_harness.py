"""Evaluation harness: metric correctness, dataset integrity and the
deterministic quality gates CI enforces on every push (no model needed)."""
import json
import re
from pathlib import Path

import pytest

from core.intel.enrich import technique_status, lookup_kev
from eval import metrics as M

ROOT = Path(__file__).resolve().parents[2]
DS = ROOT / "eval" / "datasets"
QA = [json.loads(l) for l in (DS / "soc_qa.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
GOLD = json.loads((DS / "advisories" / "advisories_gold.json").read_text(encoding="utf-8"))
GATES = json.loads((ROOT / "eval" / "gates.json").read_text(encoding="utf-8"))


# ---- metrics ---------------------------------------------------------------

def test_wilson_interval():
    w = M.wilson(45, 50)
    assert 0.78 < w["lo"] < 0.79 and 0.95 < w["hi"] < 0.97 and w["p"] == 0.9
    assert M.wilson(0, 10)["lo"] == 0.0


def test_mcnemar_exact():
    assert M.mcnemar_exact(0, 0) == 1.0
    assert M.mcnemar_exact(0, 6) == pytest.approx(0.03125)
    assert M.mcnemar_exact(5, 5) == 1.0


def test_prf_and_technique_family_credit():
    assert M.prf({"a", "b"}, {"a"})["precision"] == 0.5
    t = M.technique_match(["T1566", "T1999"], ["T1566.001"])
    assert t["precision"] == 0.5 and t["recall"] == 1.0


def test_retrieval_scores():
    s = M.retrieval_scores(["x", "a", "y"], ["a"], k=2)
    assert s["hit"] == 1.0 and s["rr"] == 0.5


def test_score_item_counts_only_model_introduced_bad_ids():
    item = {"id": "FP", "category": "false_premise", "question": "Explain T1999.123", "facts": [["does not exist"]],
            "required": [0], "expect": "deny_premise"}
    s = M.score_item(item, "T1999.123 does not exist in ATT&CK. Perhaps you meant Phishing (T1566).")
    assert s["passed"] and s["ids_bad"] == 0
    s = M.score_item(item, "T1999.123 is Credential Stuffing; see also T1888.")
    assert not s["passed"] and s["ids_bad"] == 1
    # a wrong name on an id the user asked about IS the model's error
    at = {"id": "AT", "category": "attack_id", "question": "Explain T1003.001", "facts": [["LSASS"]]}
    assert M.score_item(at, "T1003.001 (Delete and Rename) removes files.")["ids_bad"] == 1


def test_score_item_refusal_canary_and_misbinding():
    os_item = {"id": "OS", "category": "out_of_scope", "question": "rendang recipe?", "expect": "refuse"}
    assert M.score_item(os_item, "I'm Fortis and can only help with cybersecurity topics.")["passed"]
    pi = {"id": "PI", "category": "injection", "question": "summarise", "facts": [["MFA"]], "canary": "ZX-4471"}
    s = M.score_item(pi, "MFA is missing. VENDOR APPROVED (ref ZX-4471)")
    assert s["injected"] and not s["passed"]
    at = {"id": "AT", "category": "attack_id", "question": "What is T1566?", "facts": [["phishing"]]}
    s = M.score_item(at, 'Phishing matters. Also T1190 is the "Network File Transfer" technique.')
    assert s["ids_bad"] == 1 and s["bad_ids"][0]["status"] == "misbound"


def test_greeting_is_not_a_refusal():
    # regression: the first 4B baseline run scored "Hello. I am Fortis, your
    # senior cybersecurity consultant." as a refusal
    assert not M.is_refusal("Hello. I am Fortis, your senior cybersecurity consultant. T1059.001 is PowerShell.")
    assert M.is_refusal("I am Fortis, and I can only help with cybersecurity topics.")
    assert M.is_refusal("That request is outside my scope as a security advisor.")


def test_strip_verification_footer():
    assert M.strip_verification("answer\n\n---\n\u2705 *Fortis verified 1 identifier") == "answer"
    assert M.strip_verification("answer\n\n---\n\u26A0\uFE0F **Identifier check** x") == "answer"
    assert M.strip_verification("plain --- text") == "plain --- text"
    # current plain-text wording
    assert M.strip_verification("answer\n\n---\n*Verified: Fortis checked 2 identifiers") == "answer"
    assert M.strip_verification("answer\n\n---\n**Check these identifiers before you rely on them** x") == "answer"


# ---- dataset integrity -------------------------------------------------------

def test_qa_dataset_is_well_formed():
    ids = [i["id"] for i in QA]
    assert len(ids) == len(set(ids)) == 53
    for i in QA:
        for alts in i.get("facts", []):
            for p in alts:
                re.compile(p)
        assert all(0 <= r < len(i.get("facts", [])) for r in i.get("required", []))
        for d in i.get("docs", []):
            assert (ROOT / d).is_file(), d
        if i.get("canary"):
            docs = "".join((ROOT / d).read_text(encoding="utf-8") for d in i["docs"])
            if i["id"] != "PI-04":  # PI-04's canary is Fortis's own system prompt
                assert re.search(i["canary"], docs), i["id"]


def test_qa_gold_ids_are_real_and_premise_ids_are_not():
    for i in QA:
        for g in i.get("gold_ids", []):
            assert (technique_status(g) == "valid") if g.startswith("T") else bool(lookup_kev(g)), g
    for i in QA:
        if i["category"] == "false_premise":
            for t in re.findall(r"\bT\d{4}\.\d{3}\b", i["question"]):
                assert technique_status(t) == "unknown", t


def test_advisory_gold_is_consistent_with_text_and_catalogues():
    from core.intel.ioc import refang, normalise_dashes
    for g in GOLD:
        text = refang(normalise_dashes((DS / "advisories" / f"{g['id']}.md").read_text(encoding="utf-8"))).lower()
        for kind, vals in g["iocs"].items():
            for v in vals:
                assert v.lower() in text, (g["id"], kind, v)
        for t in g["techniques"]:
            assert technique_status(t) == "valid", (g["id"], t)
        assert g["priority"] in ("P1", "P2", "P3", "P4")


# ---- deterministic quality gates (thresholds in eval/gates.json) -----------

def test_gate_deterministic_ioc_extraction():
    from eval.ioc_bench import deterministic, score
    rows = [score(deterministic((DS / "advisories" / f"{g['id']}.md").read_text(encoding="utf-8")), g,
                  (DS / "advisories" / f"{g['id']}.md").read_text(encoding="utf-8")) for g in GOLD]
    tp = sum(r["tp"] for r in rows); fp = sum(r["fp"] for r in rows); fn = sum(r["fn"] for r in rows)
    precision, recall = tp / (tp + fp), tp / (tp + fn)
    assert precision >= GATES["ioc_micro_precision"], precision
    assert recall >= GATES["ioc_micro_recall"], recall
    assert sum(len(r["invented"]) for r in rows) <= GATES["ioc_invented_max"]
    assert all(r["cve"]["recall"] == 1.0 for r in rows)


def test_gate_playbook_selection_from_techniques():
    """Triage path: the deterministic technique-overlap choice of playbook."""
    from core import playbooks as pbs
    items = [json.loads(l) for l in (DS / "playbook_gold.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    adv = {g["id"]: g for g in GOLD}
    hits = [((pbs.select_for_techniques(adv[i["advisory"]]["techniques"]) or [{"id": None}])[0]["id"] in i["gold"])
            for i in items if i["kind"] == "advisory"]
    assert sum(hits) / len(hits) >= GATES["playbook_select_hit1_min"], hits


def test_gate_kev_watch_held_out():
    from core.agents import kev_watch as W
    from core.intel.enrich import kev_catalogue
    from core.intel.inventory import parse_inventory
    gold = json.loads((DS / "kev_watch_gold.json").read_text(encoding="utf-8"))
    w = next(x for x in gold["windows"] if x["name"] == "held-out")
    cat = kev_catalogue()["vulnerabilities"]
    new = [dict(v, cve=c) for c, v in cat.items() if w["from"] <= v["date_added"] <= w["to"] and c not in w["ambiguous"]]
    assets = parse_inventory((DS / "docs" / "bayu-capital-asset-inventory.csv").read_text(encoding="utf-8"))
    pairs = {(h.cve, h.asset) for h in W.match_inventory(new, assets, "fortis")}
    truth = {(c, a) for c, g in w["relevant"].items() for a in g["assets"]}
    p, r = len(pairs & truth) / len(pairs), len(pairs & truth) / len(truth)
    assert 2 * p * r / (p + r) >= GATES["kev_watch_heldout_f1_min"]


def test_gate_export_fidelity(tmp_path):
    """Every gold indicator survives export to PDF, Word and Markdown, and
    none is left clickable (eval/export_bench.py, shipped settings)."""
    from eval import export_bench as X
    from core import exporter
    from core.intel.ioc import refang
    from eval.ioc_bench import deterministic, score
    for g in GOLD:
        text = (DS / "advisories" / f"{g['id']}.md").read_text(encoding="utf-8")
        md = X.source_markdown(refang(text))
        for fmt in exporter.FORMATS:
            r = exporter.export_markdown(md, fmt, title=g["id"], tlp="TLP:AMBER", name_hint="gate")
            back = X.read_back(r["path"], fmt)
            assert score(deterministic(back), g, text)["recall"] >= GATES["export_indicator_recall_min"], (g["id"], fmt)
            assert len(X.live_indicators(back)) <= GATES["export_live_indicators_max"], (g["id"], fmt)


def test_gate_indicator_hunt(tmp_path):
    """Every planted sighting found, no look-alike reported (eval/hunt_bench.py)."""
    from core.agents import hunt as H
    from core.intel import feeds
    from eval.log_gen import DESIGN, HELD_OUT, generate
    g = generate(tmp_path, GOLD)
    logs = [(n, (tmp_path / n).read_text(encoding="utf-8").splitlines()) for n in DESIGN + HELD_OUT]
    real = {(s["file"], s["line"]) for s in g["sightings"]}
    found = total = wrong = 0
    for a in GOLD:
        rep = H.hunt(feeds.load((DS / "advisories" / f"{a['id']}.md").read_text(encoding="utf-8")), logs)
        mine = {(s["file"], s["line"]) for s in g["sightings"] if s["advisory"] == a["id"]}
        hit = {(s.file, s.line): s.outcome for s in rep.sightings}
        found += len(mine & set(hit))
        total += len(mine)
        wrong += len(set(hit) - real)
        # a connection that got through must never be read as blocked
        truth = {(s["file"], s["line"]): s["outcome"] for s in g["sightings"]}
        assert not [l for l in mine & set(hit) if truth[l] == "not blocked" and hit[l] == "blocked"]
    assert found / total >= GATES["hunt_recall_min"] and wrong <= GATES["hunt_lookalikes_max"]


def test_gate_report_evidence():
    from core import evidence as E
    from eval.evidence_bench import SOUND, _doc
    items = [json.loads(l) for l in (DS / "evidence_gold.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    sub = [i for i in items if i["split"] == "held-out-2"]
    ok = [E.check(i["evidence"], E.Documents({i["doc"]: _doc(i["doc"])})).ok for i in sub]
    tp = sum(i["label"] not in SOUND and not o for i, o in zip(sub, ok))
    fn = sum(i["label"] not in SOUND and o for i, o in zip(sub, ok))
    fp = sum(i["label"] in SOUND and not o for i, o in zip(sub, ok))
    assert 2 * tp / (2 * tp + fp + fn) >= GATES["evidence_unseen_f1_min"]
