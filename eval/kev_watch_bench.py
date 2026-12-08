"""
KEV watch replay: would the watcher have raised the right alerts, and only
those, over the eleven weeks before the vendored catalogue was built?

    python -m eval kevwatch          # deterministic, no model, a few seconds

The vendored CISA KEV catalogue (2026.11.20) is split at 1 September 2026.
Entries added on or after the cutoff are replayed against the Bayu Capital
asset inventory twice:

- one batch (the watcher was off for eleven weeks, then switched on);
- day by day (the watcher runs daily, so each day's additions arrive alone).

Three matchers are compared on the labelled (CVE, asset) pairs in
eval/datasets/kev_watch_gold.json:

- vendor: alert when the vendor matches (a naive feed rule);
- exact:  the triage agent's exact product-string match;
- fortis: the watcher's product-token rules (core/agents/kev_watch.py).

Metrics: pair precision, recall and F1, false-positive pairs, and alerts an
analyst would receive (after per-asset grouping in one run) with the
number of those alerts that were wrong.
"""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Dict

ROOT = Path(__file__).resolve().parent
GOLD = ROOT / "datasets" / "kev_watch_gold.json"


def run(out_dir: Path, *, meta: Dict = None) -> Path:
    from core.agents.kev_watch import MATCHER_VERSION, MATCHERS, match_inventory
    from core.intel.enrich import kev_catalogue
    from core.intel.inventory import parse_inventory

    gold = json.loads(GOLD.read_text(encoding="utf-8"))
    assets = parse_inventory((ROOT / "datasets" / gold["inventory"]).read_text(encoding="utf-8"))
    cat = kev_catalogue()
    summary, rows, windows = {}, [], {}
    for w in gold["windows"]:
        new = sorted((dict(v, cve=c) for c, v in cat["vulnerabilities"].items() if w["from"] <= v["date_added"] <= w["to"]
                      and c not in w.get("ambiguous", {})), key=lambda e: (e["date_added"], e["cve"]))
        truth = {(c, a) for c, g in w["relevant"].items() for a in g["assets"]}
        days = defaultdict(list)
        for e in new:
            days[e["date_added"]].append(e)
        print(f"== {w['name']} window {w['from']}..{w['to']}: {len(new)} entries "
              f"({len(w.get('ambiguous', {}))} ambiguous excluded), {len(truth)} relevant pairs")
        for m in MATCHERS:
            pairs = {(h.cve, h.asset) for h in match_inventory(new, assets, m)}
            tp, fp, fn = pairs & truth, pairs - truth, truth - pairs
            p = len(tp) / len(pairs) if pairs else 1.0
            r = len(tp) / len(truth) if truth else 1.0
            # alerts: one per asset per daily run; wrong if none of its pairs is relevant
            daily_alerts = daily_wrong = 0
            for d, entries in days.items():
                by_asset = defaultdict(set)
                for h in match_inventory(entries, assets, m):
                    by_asset[h.asset].add(h.cve)
                daily_alerts += len(by_asset)
                daily_wrong += sum(1 for a, cves in by_asset.items() if not any((c, a) in truth for c in cves))
            summary[f"{w['name']}/{m}"] = {
                "pairs": len(pairs), "tp": len(tp), "fp": len(fp), "fn": len(fn),
                "precision": round(p, 3), "recall": round(r, 3), "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
                "alerts_batch": len({a for _, a in pairs}), "alerts_daily": daily_alerts,
                "wrong_alerts_daily": daily_wrong, "ungrouped_alerts": len(pairs),
                "fp_pairs": sorted(f"{c} {a}" for c, a in fp), "fn_pairs": sorted(f"{c} {a}" for c, a in fn),
            }
            for c, a in sorted(pairs | truth):
                rows.append({"window": w["name"], "matcher": m, "cve": c, "asset": a,
                             "predicted": (c, a) in pairs, "relevant": (c, a) in truth})
            f1 = summary[w["name"] + "/" + m]["f1"]
            print(f"{m:7s} P={p:.2f} R={r:.2f} F1={f1:.2f} pairs={len(pairs)} fp={len(fp)} "
                  f"fn={len(fn)} alerts(daily)={daily_alerts} wrong(daily)={daily_wrong}")
            for tag, group in (("FP", fp), ("FN", fn)) if m == "fortis" else ():  # all pairs: run.json
                for c, a in sorted(group):
                    v = cat["vulnerabilities"][c]
                    print(f"         {tag} {c} {v['vendor']} | {v['product']} -> {a}")
        windows[w["name"]] = {"from": w["from"], "to": w["to"], "new_entries": len(new), "days_with_additions": len(days),
                              "relevant_pairs": len(truth), "ambiguous_excluded": len(w.get("ambiguous", {}))}
    out = out_dir / "results.jsonl"
    out.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    (out_dir / "run.json").write_text(json.dumps({**(meta or {}), "suite": "kevwatch", "matcher_version": MATCHER_VERSION, "windows": windows, "summary": summary},
                                                 indent=1), encoding="utf-8")
    return out
