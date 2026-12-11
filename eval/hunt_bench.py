"""
Indicator hunt benchmark: can Fortis tell whether an advisory's indicators
are already in the client's logs?

    python -m eval hunt --out eval/results/hunt/v2

Ten synthetic logs, 12,000 lines (eval/log_gen.py), hunted once per gold
advisory. Compared at the level of one log line:

- rag-one:   default Fortis. All indicators in one question, hybrid
             retrieval, the six excerpts the model would see. A sighting
             counts as found if its line is in one of them. No model is
             involved, so this is the ceiling: what the model is not shown,
             it cannot report.
- rag-each:  the same, asking about each indicator separately: the most
             patient analyst imaginable.
- grep:      a case-insensitive substring search for every indicator.
- hunt:      core/agents/hunt.py.

Reported: recall (sightings found), precision (lines reported that are real
sightings; retrieval is not scored on this, since excerpts are context and
not claims), trap lines wrongly reported, and for hunt, whether the outcome
(blocked or not) was read correctly. The verdict row counts advisories where
"seen" or "not seen" was right.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict, List, Set, Tuple

from .ioc_bench import ADV, gold as gold_advisories
from .log_gen import DESIGN, HELD_OUT, generate

Line = Tuple[str, int]


def _grep(indicators, logs) -> Set[Line]:
    vals = [i.value.lower() for i in indicators]
    return {(n, k) for n, lines in logs for k, l in enumerate(lines, 1) if any(v in l.lower() for v in vals)}


def _rag(queries: List[str], lines_of: Dict[Tuple[str, str], Set[Line]], eng: str, k: int = 6) -> Set[Line]:
    from core import vectorstore
    found: Set[Line] = set()
    for q in queries:
        for h in vectorstore.query_user_documents_hybrid(eng, q, k):
            found |= lines_of.get((h["metadata"]["filename"], h["text"]), set())
    return found


def run(out_dir: Path, *, meta: Dict = None, rag: bool = True) -> Path:
    from core.agents import hunt as H
    from core.intel import feeds

    adv = gold_advisories()
    log_dir = out_dir / "data" / "logs"
    g = generate(log_dir, adv)
    names = DESIGN + HELD_OUT
    logs = [(n, (log_dir / n).read_text(encoding="utf-8").splitlines()) for n in names]

    lines_of: Dict[Tuple[str, str], Set[Line]] = {}
    if rag:
        from core import vectorstore
        from core.ingestion import chunk_text_enriched
        t0 = time.perf_counter()
        for n, lines in logs:
            chunks = chunk_text_enriched("\n".join(lines), n)
            vectorstore.add_user_document_chunks("hunt-bench", n, chunks)
            where = {l: i for i, l in enumerate(lines, 1)}
            for c in chunks:
                part = c.split("\n")
                seen = {(n, where[l]) for l in part if l in where}
                # generous to retrieval: a line cut at the edge of a chunk
                # counts as shown if 20 or more of its characters are there
                seen |= {(n, i) for l, i in where.items()
                         if (len(part[-1]) >= 20 and l.startswith(part[-1])) or (len(part[0]) >= 20 and l.endswith(part[0]))}
                lines_of[(n, c)] = seen
        print(f"indexed {len(lines_of)} chunks in {time.perf_counter() - t0:.0f}s", flush=True)

    rows = []
    speed_lines = speed_s = 0.0
    for a in adv:
        text = (ADV / f"{a['id']}.md").read_text(encoding="utf-8")
        ind = feeds.load(text)
        truth = {(s["file"], s["line"]): s for s in g["sightings"] if s["advisory"] == a["id"]}
        # a line planted for another advisory can carry a shared indicator
        any_truth = {(s["file"], s["line"]) for s in g["sightings"]}
        traps = {(t["file"], t["line"]) for t in g["traps"]}
        t0 = time.perf_counter()
        rep = H.hunt(ind, logs)
        speed_s += time.perf_counter() - t0
        speed_lines += sum(len(l) for _, l in logs)
        hit = {(s.file, s.line): s for s in rep.sightings}
        found = {"hunt": set(hit), "grep": _grep(ind.indicators, logs)}
        if rag and ind.indicators:
            found["rag-one"] = _rag([f"Do any of these indicators appear in our logs? {', '.join(i.value for i in ind.indicators)}"], lines_of, "hunt-bench")
            found["rag-each"] = _rag([f"Is {i.value} in our logs?" for i in ind.indicators], lines_of, "hunt-bench")
        rec = {"id": a["id"], "indicators": len(ind.indicators), "skipped": ind.skipped, "sightings": len(truth), "priority": rep.priority}
        for c, f in found.items():
            rec[c] = {"tp": len(f & set(truth)), "fn": sorted(set(truth) - f), "fp": sorted(f - any_truth), "traps": sorted(f & traps)}
            for grp, files in (("design", DESIGN), ("held-out", HELD_OUT)):
                t = {l for l in truth if l[0] in files}
                rec[c][grp] = [len(f & t), len(t)]
        ok = [(l, truth[l]["outcome"], hit[l].outcome) for l in truth if l in hit]
        rec["outcome_wrong"] = [[*l, gold_o, got] for l, gold_o, got in ok if gold_o != got]
        rec["outcome_n"] = len(ok)
        rows.append(rec)

    summary: Dict = {"lines": g["lines"], "sightings": len(g["sightings"]), "traps": len(g["traps"]), "advisories": len(adv),
                     "lines_per_second": round(speed_lines / speed_s)}
    for c in ("rag-one", "rag-each", "grep", "hunt"):
        sub = [r for r in rows if c in r]
        if not sub:
            continue
        tp, fn, fp = (sum(r[c]["tp"] for r in sub), sum(len(r[c]["fn"]) for r in sub), sum(len(r[c]["fp"]) for r in sub))
        s = {"recall": round(tp / (tp + fn), 3), "found": tp, "missed": fn}
        for grp in ("design", "held-out"):
            n, d = sum(r[c][grp][0] for r in sub), sum(r[c][grp][1] for r in sub)
            s[f"recall_{grp}"] = round(n / d, 3) if d else None
        if c in ("grep", "hunt"):
            s.update(precision=round(tp / (tp + fp), 3) if tp + fp else None, false_lines=fp, trap_lines=sum(len(r[c]["traps"]) for r in sub))
            s["verdict_right"] = sum(bool(r["sightings"]) == bool(r[c]["tp"] + len(r[c]["fp"])) for r in rows if c in r)
        else:
            s["verdict_possible"] = sum((r[c]["tp"] > 0) for r in sub if r["sightings"])
            s["verdict_of"] = sum(bool(r["sightings"]) for r in sub)
        summary[c] = s
    n, w = sum(r["outcome_n"] for r in rows), sum(len(r["outcome_wrong"]) for r in rows)
    for grp, files in (("design", DESIGN), ("held-out", HELD_OUT)):
        wrong = sum(1 for r in rows for x in r["outcome_wrong"] if x[0] in files)
        tot = sum(r["hunt"][grp][0] for r in rows)
        summary["hunt"][f"outcome_accuracy_{grp}"] = round(1 - wrong / tot, 3) if tot else None
    summary["hunt"]["outcome_accuracy"] = round(1 - w / n, 3) if n else None
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "results.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    (out_dir / "run.json").write_text(json.dumps({**(meta or {}), "suite": "hunt", "summary": summary}, indent=1), encoding="utf-8")
    print(f"{summary['lines']} log lines, {summary['sightings']} planted sightings, {summary['traps']} traps, {len(adv)} advisories")
    print(f"{'condition':10} {'recall':>7} {'design':>7} {'held-out':>9} {'precision':>10} {'traps':>6}")
    for c in ("rag-one", "rag-each", "grep", "hunt"):
        if c in summary:
            s = summary[c]
            print(f"{c:10} {s['recall']:7.3f} {s['recall_design']:7.3f} {s['recall_held-out']:9.3f} {str(s.get('precision', '-')):>10} {str(s.get('trap_lines', '-')):>6}")
    print(f"hunt outcome (blocked or not) read correctly: {summary['hunt']['outcome_accuracy_design']} design, "
          f"{summary['hunt']['outcome_accuracy_held-out']} held-out formats; {summary['lines_per_second']:,} lines per second")
    for r in rows:
        for l in r["hunt"]["fn"]:
            print(f"  missed {r['id']} {l[0]} line {l[1]}")
        for l in r["hunt"]["fp"]:
            print(f"  false  {r['id']} {l[0]} line {l[1]}")
    return out_dir
