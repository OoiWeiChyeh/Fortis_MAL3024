"""
Malay questions: does Fortis still find the right playbook when the analyst
asks in Bahasa Melayu, or in the Malay and English mix ("rojak") people
really type in a Malaysian SOC?

    python -m eval malay --out eval/results/malay/v1        # real embeddings, no LLM

20 incidents, each written three ways: English, formal Malay and rojak
(eval/datasets/malay_gold.jsonl). The glossary (core/lang) was written from
the ten "design" incidents and general knowledge; the ten "held-out" ones
were only scored once it was finished.

Two measures. Detected: the question is recognised as an incident at all;
if not, no playbook is looked for. hit@1: the right playbook comes first.
"end to end" needs both. Conditions: as typed (default) and with the
glossary; optionally a multilingual embedding model (EVAL_MULTILINGUAL=
model name), the main alternative.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Dict, List

GOLD = Path(__file__).resolve().parent / "datasets" / "malay_gold.jsonl"
FORMS = ("en", "ms", "rojak")


def _ranker(model: str):
    """Ranks the playbook overviews with another embedding model."""
    from sentence_transformers import SentenceTransformer, util
    from core import playbooks as pbs
    m = SentenceTransformer(model, device="cpu")
    docs = [(i.split("::")[0], t) for i, t, _ in pbs._docs() if i.endswith("::overview")]
    emb = m.encode([t for _, t in docs], normalize_embeddings=True)
    return lambda q: [docs[int(i)][0] for i in util.cos_sim(m.encode(q, normalize_embeddings=True), emb)[0].argsort(descending=True)]


def run(out_dir: Path, *, meta: Dict = None) -> Path:
    from core import playbooks as pbs

    from core import lang
    items = [json.loads(l) for l in GOLD.read_text(encoding="utf-8").splitlines() if l.strip()]
    pbs.seed(force=True)
    def base(q, plain=False):
        real = lang.expand
        if plain:
            lang.expand = lambda t: t          # the search as it was
        try:
            return [h["id"] for h in pbs.find(q, None, k=9, mode="semantic")]
        finally:
            lang.expand = real
    conds = {"default": (lambda q: base(q, True), lambda q: bool(pbs._INCIDENT.search(q))), "fortis": (base, pbs.is_incident_question)}
    if os.getenv("EVAL_MULTILINGUAL"):
        rank = _ranker(os.environ["EVAL_MULTILINGUAL"])
        conds["multilingual"] = (rank, lambda q: bool(pbs._INCIDENT.search(q)))
    rows: List[Dict] = []
    for i in items:
        if i["split"] == "not-incident":
            rows.append({**i, **{c: bool(det(i["text"])) for c, (_, det) in conds.items()}})
            continue
        for f in FORMS:
            rec = {"id": i["id"], "split": i["split"], "form": f}
            for c, (rank, det) in conds.items():
                top = rank(i[f])
                rec[c] = {"top": top[0], "hit1": top[0] in i["gold"], "hit2": any(t in i["gold"] for t in top[:2]), "detected": det(i[f])}
            rows.append(rec)
    summary: Dict = {}
    for split in ("design", "held-out"):
        for f in FORMS:
            sub = [r for r in rows if r["split"] == split and r["form"] == f]
            for c in conds:
                n = len(sub)
                summary[f"{split}/{f}/{c}"] = {"n": n, "hit1": sum(r[c]["hit1"] for r in sub), "hit2": sum(r[c]["hit2"] for r in sub),
                                               "detected": sum(r[c]["detected"] for r in sub),
                                               "end_to_end": sum(r[c]["hit1"] and r[c]["detected"] for r in sub)}
    neg = [r for r in rows if r["split"] == "not-incident"]
    # ordinary questions must not drag a playbook in: the benchmark's other
    # questions that ask for a fact, a definition or a document
    qa = [json.loads(l) for l in (GOLD.parent / "soc_qa.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    plain = [q["question"] for q in qa if q["category"] in ("framework", "attack_id", "false_premise", "cve", "lab_doc", "out_of_scope")]
    for c, (_, det) in conds.items():
        wrong = sum(r[c] for r in neg) + sum(det(q) for q in plain)
        summary.setdefault("false_incident", {})[c] = f"{wrong}/{len(neg) + len(plain)}"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "results.jsonl").write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")
    (out_dir / "run.json").write_text(json.dumps({**(meta or {}), "suite": "malay", "summary": summary}, indent=1), encoding="utf-8")
    print(f"{'condition':30} {'detected':>9} {'hit@1':>7} {'hit@2':>7} {'end to end':>11}")
    for k, v in summary.items():
        if k != "false_incident":
            print(f"{k:30} {v['detected']:5d}/{v['n']:<3d} {v['hit1']:4d}/{v['n']:<3d} {v['hit2']:3d}/{v['n']:<3d} {v['end_to_end']:7d}/{v['n']}")
    print("ordinary questions wrongly treated as incidents:", summary["false_incident"])
    return out_dir
