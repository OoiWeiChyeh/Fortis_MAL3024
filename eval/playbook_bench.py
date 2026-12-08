"""
Playbook retrieval benchmark: does filtering by ATT&CK technique metadata
pick the right SOC playbook more often than semantic search alone?

    python -m eval playbook            # real bge-small embeddings, no LLM

28 gold items (eval/datasets/playbook_gold.jsonl):
- 12 advisories (eval/datasets/advisories), the triage path. Three
  conditions: semantic only (advisory text); filtered with the ids written
  in the advisory text; filtered with the advisory's gold techniques (the
  ids a perfect technique-inference step would give: an upper bound).
- 16 free-text incident descriptions an analyst would type, 3 of which
  name ATT&CK ids. Without ids the filtered mode falls back to semantic, so
  this set checks that filtering costs nothing where it cannot help.

Metrics: hit@1 (top playbook is a gold one), hit@2, MRR.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict, List

ROOT = Path(__file__).resolve().parent
GOLD = ROOT / "datasets" / "playbook_gold.jsonl"


def _score(ranked: List[str], gold: List[str]) -> Dict[str, float]:
    rr = next((1.0 / i for i, p in enumerate(ranked, 1) if p in gold), 0.0)
    return {"hit1": float(bool(ranked[:1]) and ranked[0] in gold), "hit2": float(any(p in gold for p in ranked[:2])), "rr": rr}


def run(out_dir: Path, *, meta: Dict = None) -> Path:
    from core import playbooks as pbs

    adv_gold = {g["id"]: g for g in json.loads((ROOT / "datasets/advisories/advisories_gold.json").read_text(encoding="utf-8"))}
    items = [json.loads(l) for l in GOLD.read_text(encoding="utf-8").splitlines() if l.strip()]
    t0 = time.perf_counter()
    n = pbs.seed(force=True)
    print(f"indexed {n} playbook chunks in {time.perf_counter() - t0:.1f}s")
    rows = []
    for it in items:
        if it["kind"] == "advisory":
            text = (ROOT / "datasets" / "advisories" / f"{it['advisory']}.md").read_text(encoding="utf-8")
            query = text[:1500]
            conds = {
                "semantic": pbs.find(query, None, k=len(pbs.playbooks()), mode="semantic"),
                "filtered_text_ids": pbs.find(query, pbs.technique_ids([text]), k=len(pbs.playbooks())),
                "filtered_gold_techniques": pbs.find(query, adv_gold[it["advisory"]]["techniques"], k=len(pbs.playbooks())),
            }
        else:
            query = it["query"]
            conds = {
                "semantic": pbs.find(query, None, k=len(pbs.playbooks()), mode="semantic"),
                "filtered_text_ids": pbs.find(query, pbs.technique_ids([query]), k=len(pbs.playbooks())),
            }
        rec = {"id": it["id"], "kind": it["kind"], "gold": it["gold"]}
        for c, hits in conds.items():
            ranked = [h["id"] for h in hits]
            rec[c] = {"top": ranked[:3], **_score(ranked, it["gold"])}
        rows.append(rec)
        print(f"{it['id']} {it['kind']:9s} gold={','.join(it['gold']):12s} "
              + "  ".join(f"{c}={rec[c]['top'][0] if rec[c]['top'] else '-'}{'*' if rec[c]['hit1'] else ' '}" for c in conds))
    summary = {}
    for kind in ("advisory", "question"):
        sub = [r for r in rows if r["kind"] == kind]
        for c in ("semantic", "filtered_text_ids", "filtered_gold_techniques"):
            vals = [r[c] for r in sub if c in r]
            if vals:
                summary[f"{kind}/{c}"] = {m: round(sum(v[m] for v in vals) / len(vals), 3) for m in ("hit1", "hit2", "rr")} | {"n": len(vals)}
    for k, v in summary.items():
        print(f"{k:38s} hit@1={v['hit1']:.2f} hit@2={v['hit2']:.2f} MRR={v['rr']:.2f} (n={v['n']})")
    out = out_dir / "results.jsonl"
    out.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    (out_dir / "run.json").write_text(json.dumps({**(meta or {}), "suite": "playbook", "summary": summary}, indent=1), encoding="utf-8")
    return out
