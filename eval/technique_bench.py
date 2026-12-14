"""
Behaviour sentence to ATT&CK technique: can Fortis name the technique a
sentence describes, without trusting the model's id?

    python -m eval technique --out eval/results/technique/v1     # real embeddings, no LLM

66 sentences (eval/datasets/technique_gold.jsonl): 36 taken from the gold
advisories (design, used for tuning) and 30 written separately, never naming
the technique (held-out). Each lists the acceptable technique ids.

Conditions: dense search, BM25, hybrid (shipped), and the old lexical check
the triage agent used, given the right id: the share of right ids it would
have kept. The last is what the full model run lost technique by technique.
Metrics: hit@1 (the first answer is acceptable), hit@3, and "family" (the
first answer is the right technique or its parent or sibling).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Dict

GOLD = Path(__file__).resolve().parent / "datasets" / "technique_gold.jsonl"


def run(out_dir: Path, *, meta: Dict = None) -> Path:
    from core.agents.triage import evidence_supports
    from . import attack_search as L

    items = [json.loads(l) for l in GOLD.read_text(encoding="utf-8").splitlines() if l.strip()]
    rows = []
    for it in items:
        rec = {"id": it["id"], "split": it["split"], "gold": it["gold"], "text": it["text"]}
        for mode in ("dense", "bm25", "hybrid"):
            hits = [h["id"] for h in L.search(it["text"], 3, mode)]
            rec[mode] = {"top": hits, "hit1": bool(hits) and hits[0] in it["gold"], "hit3": any(h in it["gold"] for h in hits),
                         "family": bool(hits) and any(L.same_family(hits[0], g) for g in it["gold"])}
        rec["old_check_keeps_right_id"] = evidence_supports(it["text"], it["gold"][0])
        rows.append(rec)
    summary: Dict = {}
    for split in ("design", "held-out"):
        sub = [r for r in rows if r["split"] == split]
        for mode in ("dense", "bm25", "hybrid"):
            summary[f"{split}/{mode}"] = {m: f"{sum(r[mode][m] for r in sub)}/{len(sub)}" for m in ("hit1", "hit3", "family")}
        summary[f"{split}/old-check"] = f"{sum(r['old_check_keeps_right_id'] for r in sub)}/{len(sub)}"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "results.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    (out_dir / "run.json").write_text(json.dumps({**(meta or {}), "suite": "technique", "summary": summary}, indent=1), encoding="utf-8")
    for k, v in summary.items():
        print(f"{k:22} {v}")
    show = (meta or {}).get("show", "design")
    for r in rows:
        if not r["hybrid"]["hit1"] and show in (r["split"], "all"):
            print(f"  {r['id']} gold {','.join(r['gold'])} got {','.join(r['hybrid']['top'])}: {r['text'][:70]}")
    return out_dir
