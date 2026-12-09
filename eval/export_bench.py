"""
Export fidelity: does an exported file still carry every indicator, and is
any of them still a live, clickable link?

For each of the 12 gold advisories, the advisory text plus the case-file
indicator appendix (core/exporter.py) is exported to Markdown, Word and PDF.
Each file is then read back the way a recipient's tooling would read it
(plain text from the .md, paragraphs and table cells from the .docx, the
text layer of the PDF), refanged, and run through the same deterministic
extractor. Three numbers per format:

- recall: gold indicators recovered from the file (1.0 = nothing lost);
- broken: gold indicators that came back altered, for example a SHA-256
  wrapped across two lines of a PDF table cell and read back as two
  fragments. A broken hash silently fails to match in a SIEM;
- live: network indicators (URL, domain, IPv4, email) left in clickable
  form. The baseline is what an analyst had before the Export button: the
  Copy button, pasted into a document as is.

The advisories' authors defanged their indicators, as real advisories do,
but a model reply or a pasted log usually carries them live, so the source
is refanged first: the worst case for the live count.

    python -m eval export --out eval/results/export/v2-content-columns
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict, List

from .ioc_bench import ADV, TYPES, _norm, deterministic, gold, score

NET = ("url", "domain", "ipv4", "email")
VARIANTS = {
    # name: (exporter.PDF_COLUMNS, formats)
    "v1-equal-columns": ("equal", ("md", "docx", "pdf")),
    "v2-content-columns": ("content", ("md", "docx", "pdf")),
}


def source_markdown(text: str) -> str:
    from core import exporter
    by_type, _, _ = exporter.indicators(text)
    return text.rstrip() + "\n\n" + "\n".join(exporter.indicator_appendix(by_type))


def read_back(path: str, fmt: str) -> str:
    if fmt == "md":
        return Path(path).read_text(encoding="utf-8")
    if fmt == "docx":
        import docx
        d = docx.Document(path)
        parts = [p.text for p in d.paragraphs]
        for t in d.tables:
            for row in t.rows:
                parts.append("\t".join(c.text for c in row.cells))
        return "\n".join(parts)
    import pymupdf
    with pymupdf.open(path) as doc:
        return "\n".join(p.get_text() for p in doc)


def live_indicators(text: str) -> List[str]:
    from core.intel.ioc import extract_iocs
    return sorted({f"{i.type}:{i.value}" for i in extract_iocs(text) if i.type in NET and not i.defanged})


def _broken(pred: Dict, g: Dict, back: str) -> List[str]:
    """Gold indicators the extractor no longer finds although the start of
    the value is still in the file: altered (split, truncated), not dropped."""
    from core.intel.ioc import refang
    flat = refang(back).lower()
    P = {_norm(k, v) for k in TYPES for v in pred.get(k, [])}
    return [f"{k}:{gv}" for k in TYPES for gv in map(lambda v: _norm(k, v), g["iocs"].get(k, []))
            if gv not in P and gv[:12].lower() in flat]


def run(out_dir: Path, *, meta: Dict = None, variants=None) -> Path:
    from core import exporter
    from core.intel.ioc import refang

    rows = []
    started = time.time()
    for g in gold():
        text = (ADV / f"{g['id']}.md").read_text(encoding="utf-8")
        # advisory authors defang their indicators; a model reply or a pasted
        # log usually does not. Export the worst case: everything live.
        live_text = refang(text)
        md = source_markdown(live_text)
        ceiling = score(deterministic(text), g, text)
        rec = {"id": g["id"], "gold": sum(len(v) for v in g["iocs"].values()),
               "source": {"recall": ceiling["recall"]},
               # before: the Copy button, pasted into a document as is
               "copy-paste": {"recall": score(deterministic(md), g, text)["recall"], "broken": [],
                              "live": live_indicators(live_text)}}
        for v in (variants or VARIANTS):
            cols, formats = VARIANTS[v]
            exporter.PDF_COLUMNS = cols
            for fmt in formats:
                r = exporter.export_markdown(md, fmt, title=f"{g['id']} {g['title']}", tlp="TLP:AMBER",
                                             name_hint=f"bench-{g['id']}")
                back = read_back(r["path"], fmt)
                pred = deterministic(back)
                s = score(pred, g, text)
                rec[f"{v}/{fmt}"] = {"recall": s["recall"], "missed": s["missed"], "broken": _broken(pred, g, back),
                                     "live": live_indicators(back), "bytes": r["bytes"]}
        exporter.PDF_COLUMNS = "content"
        rows.append(rec)

    keys = ["copy-paste"] + [f"{v}/{f}" for v in (variants or VARIANTS) for f in VARIANTS[v][1]]
    summary = {"items": len(rows), "gold_indicators": sum(r["gold"] for r in rows),
               "source_recall": round(sum(r["source"]["recall"] for r in rows) / len(rows), 4)}
    for k in keys:
        summary[k] = {
            "recall": round(sum(r[k]["recall"] for r in rows) / len(rows), 4),
            "broken": sum(len(r[k]["broken"]) for r in rows),
            "live": sum(len(r[k]["live"]) for r in rows),
        }
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "results.jsonl").open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
    (out_dir / "run.json").write_text(json.dumps({**(meta or {}), "suite": "export", "summary": summary,
                                                  "seconds": round(time.time() - started, 1)}, indent=1),
                                      encoding="utf-8")
    print(f"export fidelity on {len(rows)} advisories, {summary['gold_indicators']} gold indicators")
    print(f"{'condition':32} {'recall':>7} {'broken':>7} {'live':>5}")
    for k in keys:
        s = summary[k]
        print(f"{k:32} {s['recall']:7.3f} {s['broken']:7d} {s['live']:5d}")
    for r in rows:
        for k in keys:
            if r[k]["broken"]:
                print(f"  {r['id']} {k}: broken {', '.join(r[k]['broken'])}")
    return out_dir
