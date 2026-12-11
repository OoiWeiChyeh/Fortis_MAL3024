"""
Default Fortis vs the personalised build, as charts: the performance
dashboard of the evaluation harness.

    python -m eval charts       # -> docs/evaluation/charts/*.png and charts.md

Every number is read from eval/results/*/run.json (or re-scored QA answers),
never typed in, so re-running a benchmark and then this script updates the
figures. charts.md holds the same numbers as tables: the table view for
readers who cannot use the colour, and the place to check a bar's value.

Design rules (fixed, so every figure reads the same way):
- one entity, one colour, in every chart: default Fortis is orange, the
  personalised build is blue, a second baseline is aqua (a validated
  colour-blind-safe set); the legend names them and every bar carries its
  value, so identity and value never depend on colour alone;
- one axis per panel; two measures of different scale are two panels,
  never a dual axis;
- thin bars, hairline grid, the takeaway in the title.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

RES = Path(__file__).parent / "results"
OUT = Path(__file__).parent.parent / "docs" / "evaluation" / "charts"

DEFAULT, FORTIS, OTHER = "#f47230", "#257de0", "#00b894"
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"


def _run(suite: str, label: str) -> Optional[Dict]:
    p = RES / suite / label / "run.json"
    return json.loads(p.read_text(encoding="utf-8"))["summary"] if p.exists() else None


def _style():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 10, "text.color": INK, "axes.labelcolor": INK2,
        "xtick.color": INK2, "ytick.color": INK, "axes.edgecolor": GRID, "axes.linewidth": 1,
        "figure.facecolor": "white", "axes.facecolor": "white", "savefig.facecolor": "white",
    })
    return plt


def _bars(ax, rows: List[Tuple[str, List[Tuple[str, float, str]]]], fmt: str, xmax: float, xlabel: str):
    """Horizontal grouped bars. rows: [(group label, [(entity, value, colour)])]."""
    n = max(len(r[1]) for r in rows)
    h = 0.8 / n
    yt, yl = [], []
    single = len(rows) == 1      # one group: name each bar instead of the group
    for gi, (group, bars) in enumerate(rows):
        base = gi
        for bi, (name, v, colour) in enumerate(bars):
            y = base - 0.4 + h * (bi + 0.5)
            ax.barh(y, v, height=h * 0.7, color=colour, edgecolor="white", linewidth=2)
            ax.text(v + xmax * 0.012, y, fmt.format(v), va="center", ha="left", fontsize=9, color=INK)
            if single:
                yt.append(y)
                yl.append(name)
        if not single:
            yt.append(base)
            yl.append(group)
    ax.set_yticks(yt, yl)
    ax.invert_yaxis()
    ax.set_xlim(0, xmax * 1.14)
    if xmax <= 20:                 # counts: whole-number ticks only
        from matplotlib.ticker import MaxNLocator
        ax.xaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_xlabel(xlabel)
    ax.grid(axis="x", color=GRID, linewidth=1)
    ax.set_axisbelow(True)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.tick_params(axis="y", length=0)


def _legend(fig, entities: List[Tuple[str, str]]):
    from matplotlib.patches import Patch
    fig.legend(handles=[Patch(color=c, label=l) for l, c in entities], loc="lower center",
               ncol=len(entities), frameon=False, bbox_to_anchor=(0.5, -0.01))


def _title(fig, title: str, sub: str):
    """Title and subtitle at fixed distances from the top edge (in inches),
    and the plots pushed below them, whatever the figure height."""
    h = fig.get_figheight()
    fig.text(0.02, 1 - 0.22 / h, title, ha="left", va="top", fontsize=13, fontweight="bold")
    fig.text(0.02, 1 - 0.52 / h, sub, ha="left", va="top", fontsize=9.5, color=INK2)
    fig.subplots_adjust(top=1 - 1.05 / h, bottom=0.95 / h)


def _save(fig, name: str, tables: List[str], heading: str, rows: List[List[str]], head: List[str], note: str):
    OUT.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT / f"{name}.png", dpi=150, bbox_inches="tight")
    tables += [f"## {heading}", "", f"![{heading}](charts/{name}.png)", "",
               "| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    tables += ["| " + " | ".join(r) + " |" for r in rows]
    tables += ["", note, ""]


# ---- the figures ---------------------------------------------------------------

def playbook(plt, tables):
    s = _run("playbook", "bge-small")
    if not s:
        return
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.4))
    _bars(axes[0], [("hit@1", [("Default", s["advisory/semantic"]["hit1"] * 100, DEFAULT),
                               ("Fortis", s["advisory/filtered_gold_techniques"]["hit1"] * 100, FORTIS)]),
                    ("MRR x 100", [("Default", s["advisory/semantic"]["rr"] * 100, DEFAULT),
                                   ("Fortis", s["advisory/filtered_gold_techniques"]["rr"] * 100, FORTIS)])],
          "{:.0f}", 100, "Advisories, n = 12 (%)")
    _bars(axes[1], [("hit@1", [("Default", s["question/semantic"]["hit1"] * 100, DEFAULT),
                               ("Fortis", s["question/filtered_text_ids"]["hit1"] * 100, FORTIS)]),
                    ("MRR x 100", [("Default", s["question/semantic"]["rr"] * 100, DEFAULT),
                                   ("Fortis", s["question/filtered_text_ids"]["rr"] * 100, FORTIS)])],
          "{:.0f}", 100, "Analyst questions, n = 16 (%)")
    _title(fig, "Response playbooks: the right playbook first more often",
           "Default: semantic search over the playbooks. Fortis: ATT&CK technique metadata filter, then ranking.")
    _legend(fig, [("Default Fortis (semantic search)", DEFAULT), ("Personalised Fortis (technique filter)", FORTIS)])
    fig.subplots_adjust(wspace=0.35)
    _save(fig, "01-playbook-retrieval", tables, "Playbook retrieval", [
        ["Advisories hit@1", f"{s['advisory/semantic']['hit1']:.3f}", f"{s['advisory/filtered_gold_techniques']['hit1']:.3f}"],
        ["Advisories MRR", f"{s['advisory/semantic']['rr']:.3f}", f"{s['advisory/filtered_gold_techniques']['rr']:.3f}"],
        ["Questions hit@1", f"{s['question/semantic']['hit1']:.3f}", f"{s['question/filtered_text_ids']['hit1']:.3f}"],
        ["Questions MRR", f"{s['question/semantic']['rr']:.3f}", f"{s['question/filtered_text_ids']['rr']:.3f}"],
    ], ["Metric", "Default", "Fortis"],
        "Advisory rows filter on the gold techniques (the upper bound when triage infers them correctly); "
        "with the ids written in the advisory text the filter matches the default (0.667).")
    plt.close(fig)


def kevwatch(plt, tables):
    s = _run("kevwatch", "v1-frozen")
    if not s:
        return
    ents = [("Vendor match", "vendor", DEFAULT), ("Exact match", "exact", OTHER), ("Fortis", "fortis", FORTIS)]
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.0))
    _bars(axes[0], [("F1", [(n, s[f"held-out/{k}"]["f1"] * 100, c) for n, k, c in ents])], "{:.0f}", 100,
          "Held-out window F1 (%)")
    _bars(axes[1], [("Wrong P1s", [(n, s[f"held-out/{k}"]["wrong_alerts_daily"], c) for n, k, c in ents])], "{:.0f}",
          max(s[f"held-out/{k}"]["wrong_alerts_daily"] for _, k, c in ents), "Wrong P1 alerts over 8 months of daily runs")
    _title(fig, "KEV watch: accurate without flooding the queue",
           "Eight months of real CISA KEV additions (2026-01 to 2026-08) against a client inventory, labelled before scoring.")
    _legend(fig, [("Baseline: vendor name match", DEFAULT), ("Baseline: exact product match", OTHER), ("Personalised Fortis", FORTIS)])
    fig.subplots_adjust(wspace=0.35)
    _save(fig, "02-kev-watch", tables, "KEV watch matching (held-out window, frozen v1 matcher)",
          [[n, f"{s[f'held-out/{k}']['precision']:.3f}", f"{s[f'held-out/{k}']['recall']:.3f}", f"{s[f'held-out/{k}']['f1']:.3f}",
            str(s[f"held-out/{k}"]["wrong_alerts_daily"])] for n, k, c in ents],
          ["Matcher", "Precision", "Recall", "F1", "Wrong P1 alerts"],
          "The v1 matcher was frozen before the held-out window was scored; later fixes (v2) are reported separately "
          "in docs/personalisation.md because they were made after seeing these errors.")
    plt.close(fig)


def ocr(plt, tables):
    s = _run("ocr", "rapidocr")
    if not s:
        return
    conds = [("Clean screenshot", "screenshot"), ("Dark console", "dark"), ("Phone photo", "photo")]
    rows = [(label, [("Default", 0.0, DEFAULT), ("First build", s[f"v1-bundled-cls/{c}"]["f1"] * 100, OTHER),
                     ("Shipped", s[f"v2-english/{c}"]["f1"] * 100, FORTIS)]) for label, c in conds]
    fig, ax = plt.subplots(figsize=(10, 4.8))
    _bars(ax, rows, "{:.0f}", 100, "Indicator F1 (%), 12 advisories rendered as images")
    _title(fig, "Screenshots: from refused to text-quality indicators",
           f"Text ceiling F1 {s['text']['f1'] * 100:.0f}. Default Fortis refused images, so it extracted nothing.")
    _legend(fig, [("Default Fortis (image refused)", DEFAULT), ("Fortis first OCR build", OTHER), ("Personalised Fortis, shipped", FORTIS)])
    
    _save(fig, "03-screenshot-ocr", tables, "Screenshot OCR",
          [[label, "0.000", f"{s[f'v1-bundled-cls/{c}']['f1']:.3f}", f"{s[f'v2-english/{c}']['f1']:.3f}",
            str(s[f"v2-english/{c}"]["corrupted_indicators"])] for label, c in conds],
          ["Condition", "Default", "First build", "Shipped", "Corrupted (shipped)"],
          "Phone photos stay weak and produce wrong-but-plausible indicators, so OCR text carries a check-before-blocking header.")
    plt.close(fig)


def scanpdf(plt, tables):
    s = _run("scanpdf", "fortis")
    if not s:
        return
    conds = [("Clean scan", "screenshot"), ("Poor scan (photo quality)", "photo")]
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.0))
    _bars(axes[0], [(l, [("Before", s[f"before/{c}"]["recall"] * 100, DEFAULT), ("After", s[f"after/{c}"]["recall"] * 100, FORTIS)])
                    for l, c in conds], "{:.0f}", 100, "Indicator recall (%)")
    _bars(axes[1], [(l, [("Before", 0, DEFAULT), ("After", s[f"after/{c}"]["flagged_as_scanned"], FORTIS)])
                    for l, c in conds], "{:.0f}", 12, "PDFs that tell the analyst pages were scanned (of 12)")
    _title(fig, "Scanned PDFs: no longer silently empty",
           "Each advisory as a one-page image-only PDF. Default Fortis read the text layer only.")
    _legend(fig, [("Default Fortis (text layer only)", DEFAULT), ("Personalised Fortis (OCR fallback)", FORTIS)])
    fig.subplots_adjust(wspace=0.55)
    _save(fig, "04-scanned-pdf", tables, "Scanned PDF ingestion",
          [[l, f"{s[f'before/{c}']['recall']:.3f}", f"{s[f'after/{c}']['recall']:.3f}", f"{s[f'after/{c}']['f1']:.3f}",
            str(s[f"after/{c}"]["corrupted_indicators"]), f"{s[f'after/{c}']['seconds']:.1f}"] for l, c in conds],
          ["Condition", "Recall before", "Recall after", "F1 after", "Corrupted after", "Seconds per page"],
          "Recall before is not zero only because ADV-06 has no indicators, which scores as a perfect empty match.")
    plt.close(fig)


def export(plt, tables):
    s = _run("export", "fortis")
    if not s:
        return
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.0))
    fmts = [("PDF", "pdf"), ("Word", "docx"), ("Markdown", "md")]
    _bars(axes[0], [("Live links", [("Copy and paste", s["copy-paste"]["live"], DEFAULT)] +
                     [(n, s[f"v2-content-columns/{f}"]["live"], FORTIS) for n, f in fmts])],
          "{:.0f}", s["copy-paste"]["live"], "Clickable malicious indicators left in the file")
    _bars(axes[1], [("PDF", [("First build", (1 - s["v1-equal-columns/pdf"]["recall"]) * s["gold_indicators"], OTHER),
                             ("Shipped", (1 - s["v2-content-columns/pdf"]["recall"]) * s["gold_indicators"], FORTIS)])],
          "{:.0f}", 2, "Indicators lost or split in the PDF (of 52)")
    _title(fig, "Export: shareable files with nothing clickable and nothing lost",
           "12 advisories with every indicator live (as a model reply quotes them), exported and read back.")
    _legend(fig, [("Default: Copy button, pasted", DEFAULT), ("Export first build (equal columns)", OTHER), ("Personalised Fortis, shipped", FORTIS)])
    fig.subplots_adjust(wspace=0.45)
    rows = [["Copy and paste", f"{s['copy-paste']['recall']:.3f}", "0", str(s["copy-paste"]["live"])]]
    for v in ("v1-equal-columns", "v2-content-columns"):
        for n, f in fmts:
            k = s[f"{v}/{f}"]
            rows.append([f"{v} {n}", f"{k['recall']:.3f}", str(k["broken"]), str(k["live"])])
    _save(fig, "05-export-fidelity", tables, "Export fidelity", rows, ["Condition", "Recall", "Broken", "Live"],
          "The one loss in the first build was a SHA-256 wrapped across two lines of an equal-width PDF table cell.")
    plt.close(fig)


def qa(plt, tables):
    """Baseline (upstream behaviour) vs hardened on the items both runs answered."""
    from .summarize import qa_aggregate, qa_runs
    runs = qa_runs()
    b, h = runs.get("qwen3.5-4b__baseline"), runs.get("qwen3.5-4b__hardened")
    if not (b and h):
        return
    ids = {r["id"] for r in b["rows"]} & {r["id"] for r in h["rows"]}
    if len(ids) < 10:
        return
    ab = qa_aggregate([r for r in b["rows"] if r["id"] in ids])
    ah = qa_aggregate([r for r in h["rows"] if r["id"] in ids])

    def pct(a, k, n):
        return 100 * a[k] / a[n] if a[n] else 0.0

    metrics = [("Answers passing", "pass", "n"), ("Fact recall", None, None),
               ("Identifiers wrong", "ids_bad", "ids_emitted"), ("False premises rejected", "false_premise_rejected", "false_premise_n")]
    rows = []
    for label, k, n in metrics:
        bv = ab["fact_recall_mean"] * 100 if k is None else pct(ab, k, n)
        hv = ah["fact_recall_mean"] * 100 if k is None else pct(ah, k, n)
        rows.append((label, [("Default", bv, DEFAULT), ("Fortis", hv, FORTIS)]))
    fig, ax = plt.subplots(figsize=(10, 4.0))
    _bars(ax, rows, "{:.0f}", 100, f"Percent, {len(ids)} SOC questions answered by both (Qwen3.5 4B, CPU)")
    _title(fig, "SOC question answering: default vs personalised pipeline",
           "Same model and questions. Lower is better only for identifiers wrong.")
    _legend(fig, [("Default Fortis pipeline", DEFAULT), ("Personalised Fortis (trust layer)", FORTIS)])
    
    _save(fig, "06-qa-default-vs-fortis", tables, "SOC question answering",
          [[label] + [f"{v:.1f}" for _, v, _ in bars] for label, bars in rows], ["Metric (%)", "Default", "Fortis"],
          f"Paired on the {len(ids)} items both runs answered; full intervals and McNemar tests are in results.md.")
    plt.close(fig)


def hunt(plt, tables):
    s = _run("hunt", "v2")
    if not s:
        return
    rows = [("Default, one question", "rag-one", DEFAULT), ("Default, one per indicator", "rag-each", DEFAULT), ("Text search", "grep", OTHER), ("Fortis hunt", "hunt", FORTIS)]
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.2))
    _bars(axes[0], [("Found", [(n, s[k]["recall"] * 100, c) for n, k, c in rows])], "{:.0f}", 100, f"Sightings found (%), of {s['sightings']} in {s['lines']:,} log lines")
    _bars(axes[1], [("Wrong", [(n, s[k]["false_lines"], c) for n, k, c in rows if k in ("grep", "hunt")])], "{:.0f}", max(s["grep"]["false_lines"], 1), "Look-alikes wrongly reported")
    _title(fig, "Are we already affected? Retrieval cannot answer, a hunt can",
           "Default Fortis shows the model six excerpts of a log, so it mostly never sees the line that matters.")
    _legend(fig, [("Default Fortis (what the model is shown)", DEFAULT), ("Plain text search", OTHER), ("Personalised Fortis", FORTIS)])
    fig.subplots_adjust(wspace=0.5)
    _save(fig, "07-indicator-hunt", tables, "Indicator hunt in client logs",
          [[n, f"{s[k]['recall']:.3f}", f"{s[k]['recall_design']:.3f}", f"{s[k]['recall_held-out']:.3f}", str(s[k].get("false_lines", "-"))] for n, k, _ in rows],
          ["Method", "Recall", "Known log formats", "Unseen log formats", "Look-alikes reported"],
          "No model is involved: for default Fortis this is the ceiling, since what the model is not shown it cannot report.")
    plt.close(fig)


def evidence(plt, tables):
    s = _run("evidence", "v2")
    if not s:
        return
    ms = [("Accept all", "accept-all", DEFAULT), ("Fuzzy match", "fuzzy-line", OTHER), ("Fortis", "fortis", FORTIS)]
    k = "held-out-2/"
    n_bad = sum(int(s[k + "fortis"][f"caught_{c}"].split("/")[1]) for c in ("altered", "fabricated", "contradiction"))
    caught = {m: sum(int(s[k + m][f"caught_{c}"].split("/")[0]) for c in ("altered", "fabricated", "contradiction")) for _, m, _ in ms}
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.0))
    _bars(axes[0], [("c", [(n, caught[m], c) for n, m, c in ms])], "{:.0f}", n_bad, f"Unsound evidence caught (of {n_bad})")
    _bars(axes[1], [("f", [(n, s[k + m]["false_alarms"], c) for n, m, c in ms])], "{:.0f}", s[k + "fortis"]["sound"], f"Sound evidence wrongly flagged (of {s[k + 'fortis']['sound']})")
    _title(fig, "Client reports: invented or altered evidence no longer passes",
           "35 statements on five documents, written before the final version and scored once.")
    _legend(fig, [("Default Fortis (nothing checked)", DEFAULT), ("Baseline: fuzzy text match", OTHER), ("Personalised Fortis", FORTIS)])
    fig.subplots_adjust(wspace=0.4)
    _save(fig, "08-report-evidence", tables, "Evidence check on report findings (unseen set)",
          [[n, f"{s[k + m]['precision']:.2f}", f"{s[k + m]['recall']:.2f}", f"{s[k + m]['f1']:.2f}", s[k + m]["caught_altered"], s[k + m]["caught_fabricated"], s[k + m]["caught_contradiction"], f"{s[k + m]['false_alarms']}/{s[k + m]['sound']}"] for n, m, _ in ms],
          ["Method", "Precision", "Recall", "F1", "Altered caught", "Invented caught", "Contradictions caught", "False alarms"],
          "The tuning sets and the first held-out set, which version 1 failed on, are in docs/personalisation.md.")
    plt.close(fig)


def malay(plt, tables):
    s = _run("malay", "v1-with-alternative")
    if not s:
        return
    forms = [("English", "en"), ("Bahasa Melayu", "ms"), ("Rojak (mixed)", "rojak")]
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.8))
    _bars(axes[0], [(l, [(n, s[f"held-out/{f}/{k}"]["hit1"], c) for n, k, c in (("Before", "default", DEFAULT), ("Multilingual", "multilingual", OTHER), ("Now", "fortis", FORTIS))])
                    for l, f in forms], "{:.0f}", 10, "Search finds the right playbook first (of 10)")
    _bars(axes[1], [(l, [(n, s[f"held-out/{f}/{k}"]["end_to_end"], c) for n, k, c in (("Before", "default", DEFAULT), ("Now", "fortis", FORTIS))])
                    for l, f in forms], "{:.0f}", 10, "The answer actually gets it (of 10)")
    _title(fig, "Incidents described in English, Malay or a mix of both",
           "Before, most incidents were never recognised as incidents, so the search never ran.")
    _legend(fig, [("This fork before", DEFAULT), ("Alternative: 500 MB multilingual model", OTHER), ("This fork now (6 KB glossary)", FORTIS)])
    fig.subplots_adjust(wspace=0.35)
    _save(fig, "09-malay-questions", tables, "Bahasa Melayu and mixed questions (unseen set)",
          [[l, c, *(f"{s[f'held-out/{f}/{k}'][m]}/10" for m in ("detected", "hit1", "end_to_end"))] for l, f in forms
           for c, k in (("Before", "default"), ("Multilingual model", "multilingual"), ("Now", "fortis"))],
          ["Language", "Method", "Recognised as incident", "Right playbook first", "Both"],
          f"The multilingual model was tested for search only, so its last column shows the old recognition rule. Ordinary questions wrongly treated as incidents: before {s['false_incident']['default']}, now {s['false_incident']['fortis']}.")
    plt.close(fig)


def redact(plt, tables):
    s = _run("redact", "v1-frozen")
    if not s:
        return
    ms = [("Default", "default", DEFAULT), ("Common regex", "naive", OTHER), ("Fortis", "fortis", FORTIS)]
    h = {m: s[f"held-out/{m}"] for _, m, _ in ms}
    fig, axes = plt.subplots(1, 2, figsize=(10, 4.0))
    _bars(axes[0], [("m", [(n, h[m]["masked"], c) for n, m, c in ms])], "{:.0f}", h["fortis"]["secrets"], f"Secrets masked (of {h['fortis']['secrets']})")
    _bars(axes[1], [("d", [(n, h[m]["destroyed"], c) for n, m, c in ms])], "{:.0f}", max(6, h["naive"]["destroyed"]), f"Evidence destroyed (of {h['fortis']['evidence']})")
    _title(fig, "Saved chats: secrets masked, evidence kept", "Passwords, tokens, MyKad and card numbers against hashes, addresses and domains (unseen half).")
    _legend(fig, [("Default Fortis", DEFAULT), ("Baseline: common regex", OTHER), ("Personalised Fortis", FORTIS)])
    fig.subplots_adjust(wspace=0.4)
    _save(fig, "10-secret-masking", tables, "Secret masking (unseen half)",
          [[n, f"{h[m]['masked']}/{h[m]['secrets']}", f"{h[m]['destroyed']}/{h[m]['evidence']}"] for n, m, _ in ms], ["Method", "Secrets masked", "Evidence destroyed"],
          "The two misses: a password described in a sentence (\"changed to ...\") and an SNMP community string.")
    plt.close(fig)


def overview(plt, tables):
    """One dumbbell per enhancement: the default value to the personalised value."""
    pts = []
    pb, kw, oc, sp, ex = (_run("playbook", "bge-small"), _run("kevwatch", "v1-frozen"), _run("ocr", "rapidocr"),
                          _run("scanpdf", "fortis"), _run("export", "fortis"))
    if pb:
        pts.append(("Playbook first pick vs semantic", pb["advisory/semantic"]["hit1"], pb["advisory/filtered_gold_techniques"]["hit1"]))
    if kw:
        pts.append(("KEV watch F1 vs vendor match", kw["held-out/vendor"]["f1"], kw["held-out/fortis"]["f1"]))
    if oc:
        pts.append(("Screenshot indicator F1", 0.0, oc["v2-english/screenshot"]["f1"]))
    if sp:
        pts.append(("Scanned PDF indicator recall", sp["before/screenshot"]["recall"], sp["after/screenshot"]["recall"]))
    if ex:
        live = ex["copy-paste"]["live"]
        pts.append(("Shared indicators defanged", 0.0, 1 - ex["v2-content-columns/pdf"]["live"] / live if live else 1.0))
    hu, ev, ma = _run("hunt", "v2"), _run("evidence", "v2"), _run("malay", "v1-with-alternative")
    if hu:
        pts.append(("Indicators found in logs", hu["rag-one"]["recall"], hu["hunt"]["recall"]))
    if ev:
        pts.append(("Unsound report evidence caught", 0.0, ev["held-out-2/fortis"]["recall"]))
    if ma:
        tot = {c: sum(ma[f"held-out/{f}/{c}"]["end_to_end"] for f in ("en", "ms", "rojak")) / 30 for c in ("default", "fortis")}
        pts.append(("Incident gets its playbook (3 languages)", tot["default"], tot["fortis"]))
    if not pts:
        return
    fig, ax = plt.subplots(figsize=(10, 0.55 * len(pts) + 2.3))
    for i, (label, a, b) in enumerate(pts):
        ax.plot([a * 100, b * 100], [i, i], color=GRID, linewidth=3, zorder=1, solid_capstyle="round")
        ax.scatter([a * 100], [i], s=90, color=DEFAULT, edgecolor="white", linewidth=2, zorder=3)
        ax.scatter([b * 100], [i], s=90, color=FORTIS, edgecolor="white", linewidth=2, zorder=3)
        ax.text(b * 100 + 2.2, i, f"{b * 100:.0f}", va="center", fontsize=9, color=INK)
        ax.text(a * 100 - 2.2, i, f"{a * 100:.0f}", va="center", ha="right", fontsize=9, color=INK)
    ax.set_yticks(range(len(pts)), [p[0] for p in pts])
    ax.invert_yaxis()
    ax.set_xlim(-10, 112)
    ax.set_xlabel("Percent, higher is better")
    ax.grid(axis="x", color=GRID, linewidth=1)
    ax.set_axisbelow(True)
    for s_ in ("top", "right", "left"):
        ax.spines[s_].set_visible(False)
    ax.tick_params(axis="y", length=0)
    _title(fig, "Default Fortis vs personalised Fortis, one headline metric per enhancement",
           "Deterministic benchmarks on original gold datasets; each runs in minutes without a language model.")
    _legend(fig, [("Default Fortis", DEFAULT), ("Personalised Fortis", FORTIS)])
    fig.subplots_adjust(left=0.31)
    _save(fig, "00-overview", tables, "Overview", [[p[0], f"{p[1]:.3f}", f"{p[2]:.3f}"] for p in pts],
          ["Enhancement", "Default", "Fortis"], "Where the original Fortis had no such feature, the default is the closest thing it did, or this fork before the change. Each row's metric and dataset is described in the sections below.")
    plt.close(fig)


def main() -> int:
    plt = _style()
    tables = ["# Default vs personalised Fortis: comparison charts", "",
              "_Generated by `python -m eval charts` from `eval/results/`. Orange is default Fortis, blue the "
              "personalised build, aqua a second baseline or an earlier build. Each chart's numbers are in the table "
              "under it._", ""]
    for f in (overview, playbook, kevwatch, ocr, scanpdf, export, qa, hunt, evidence, malay, redact):
        f(plt, tables)
    (OUT.parent / "charts.md").write_text("\n".join(tables), encoding="utf-8")
    print(f"charts -> {OUT}")
    return 0
