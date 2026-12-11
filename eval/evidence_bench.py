"""
Evidence check benchmark: does Fortis notice when the evidence in a report
finding is not in the client's document?

    python -m eval evidence --out eval/results/evidence/v1      # seconds, no model

103 hand-written evidence statements (eval/datasets/evidence_gold.jsonl) in
five classes: quote and paraphrase are sound; altered (one number or name
changed), fabricated and contradiction are not. Split by document:

- design (32): firewall configuration and policy, used to tune version 1;
- held-out (36): scored once with version 1, which then showed two faults,
  so it became tuning data for version 2;
- held-out-2 (35): written on five more documents before version 2 existed,
  scored once. Its version 2 result is the unbiased one.

Compared with: accepting everything (default Fortis), requiring an exact
quote, and a fuzzy line match (difflib ratio 0.6). Positive class:
"needs checking". Recall is the share of unsound evidence caught; false
alarms are sound findings sent back to the consultant.
"""
from __future__ import annotations

import difflib
import json
from pathlib import Path
from typing import Dict

ROOT = Path(__file__).resolve().parent
LABS = [ROOT.parent / "training" / "sample-lab-docs", ROOT / "datasets" / "docs", ROOT / "datasets" / "advisories"]
SOUND = ("quote", "paraphrase")


def _doc(name: str) -> str:
    return next(p / name for p in LABS if (p / name).exists()).read_text(encoding="utf-8")


def run(out_dir: Path, *, meta: Dict = None) -> Path:
    from core import evidence as E

    items = [json.loads(l) for l in (ROOT / "datasets" / "evidence_gold.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    docs = {n: E.Documents({n: _doc(n)}) for n in {i["doc"] for i in items}}

    def fuzzy(ev, d):
        lines = [E._norm(l) for ls in d.lines.values() for l in ls if l.strip()]
        return max(difflib.SequenceMatcher(None, E._norm(ev), l).ratio() for l in lines) >= 0.6

    def accept(i):
        d = docs[i["doc"]]
        return {"accept-all": True, "exact-quote": all(d.exact(f, None) for f in E.fragments(i["evidence"])),
                "fuzzy-line": fuzzy(i["evidence"], d), "fortis": E.check(i["evidence"], d).ok}

    rows = [{**i, "accepted": accept(i), "status": E.check(i["evidence"], docs[i["doc"]]).status} for i in items]
    summary: Dict = {"items": len(rows)}
    for split in ("design", "held-out", "held-out-2"):
        sub = [r for r in rows if r["split"] == split]
        for m in ("accept-all", "exact-quote", "fuzzy-line", "fortis"):
            tp = sum(r["label"] not in SOUND and not r["accepted"][m] for r in sub)
            fn = sum(r["label"] not in SOUND and r["accepted"][m] for r in sub)
            fp = sum(r["label"] in SOUND and not r["accepted"][m] for r in sub)
            p, rec = tp / (tp + fp) if tp + fp else 0.0, tp / (tp + fn)
            sound = sum(r["label"] in SOUND for r in sub)
            s = {"precision": round(p, 3), "recall": round(rec, 3), "f1": round(2 * p * rec / (p + rec), 3) if p + rec else 0.0,
                 "false_alarms": fp, "sound": sound, "missed": fn}
            for lab in ("altered", "fabricated", "contradiction"):
                g = [r for r in sub if r["label"] == lab]
                s[f"caught_{lab}"] = f"{sum(not r['accepted'][m] for r in g)}/{len(g)}"
            summary[f"{split}/{m}"] = s
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "results.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    (out_dir / "run.json").write_text(json.dumps({**(meta or {}), "suite": "evidence", "summary": summary}, indent=1), encoding="utf-8")
    print(f"{'condition':24} {'P':>6} {'R':>6} {'F1':>6} {'false alarms':>13} {'altered':>8} {'fabric.':>8} {'contra.':>8}")
    for k, s in summary.items():
        if isinstance(s, dict):
            print(f"{k:24} {s['precision']:6.2f} {s['recall']:6.2f} {s['f1']:6.2f} {s['false_alarms']:8d}/{s['sound']:<4d} "
                  f"{s['caught_altered']:>8} {s['caught_fabricated']:>8} {s['caught_contradiction']:>8}")
    for r in rows:
        wrong = (r["label"] in SOUND) != r["accepted"]["fortis"]
        if wrong and (meta or {}).get("show", "design") in (r["split"], "all"):
            print(f"  {r['id']} {r['split']} {r['label']} -> {r['status']}: {r['evidence'][:90]}")
    return out_dir
