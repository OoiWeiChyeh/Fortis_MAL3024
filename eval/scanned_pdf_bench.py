"""
Scanned PDFs: indicators recovered when an advisory arrives as a PDF whose
pages are images (printed, scanned or faxed), before and after the OCR
fallback in core/ingestion.py.

Each of the 12 gold advisories is rendered as in eval/ocr_bench.py
(screenshot condition, and the photo condition for a poor scan) and wrapped
in a one-page PDF with no text layer, the way a scanner writes it. Then:

- before: the default Fortis path, PyMuPDF's text layer only;
- after:  core.ingestion.extract_text, which OCRs scanned pages.

Scored with the same deterministic extractor and gold labels as
eval/ioc_bench.py: precision, recall, F1, corrupted indicators (wrong but
plausible) and seconds per page.

    python -m eval scanpdf --out eval/results/scanpdf/fortis
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Dict

from .ioc_bench import ADV, deterministic, gold, score
from .ocr_bench import _corrupted, render

CONDITIONS = ("screenshot", "photo")


def make_pdf(image: Path, path: Path) -> Path:
    import pymupdf
    from PIL import Image

    with Image.open(image) as im:
        w, h = im.size
    doc = pymupdf.open()
    # a scanner writes the page at the image's size: 1 px = 1/150 inch here
    page = doc.new_page(width=w * 72 / 150, height=h * 72 / 150)
    page.insert_image(page.rect, filename=str(image))
    doc.save(str(path))
    doc.close()
    return path


def text_layer_only(path: str) -> str:
    """The extractor as it was before this change (default Fortis): the text
    layer of each page, and silence when there is none."""
    import pymupdf
    with pymupdf.open(path) as doc:
        return "".join(f"\n--- Page {n} ---\n{p.get_text()}" for n, p in enumerate(doc, start=1))


def run(out_dir: Path, *, meta: Dict = None) -> Path:
    from core import ingestion, ocr

    if not ocr.available():
        raise SystemExit("rapidocr_onnxruntime is not installed (pip install rapidocr_onnxruntime)")
    # the sandbox has its own, empty models folder: use the shipped English
    # recogniser from the real one (checked against its pinned hash)
    from .sandbox import real_data_dir
    en = real_data_dir() / "models" / "ocr" / Path(ocr.EN_REC_FILE).name
    if not en.exists() or ocr._sha256(en) != ocr.EN_REC_SHA256:
        raise SystemExit("English OCR model missing: run 'python -m core.ocr --fetch' (or setup) first")
    ocr.en_model_path = lambda: en
    ocr._engine.cache_clear()
    work = out_dir / "data" / "pdf"
    work.mkdir(parents=True, exist_ok=True)
    rows = []
    for g in gold():
        text = (ADV / f"{g['id']}.md").read_text(encoding="utf-8")
        rec = {"id": g["id"]}
        for c in CONDITIONS:
            pdf = make_pdf(render(text, c, work / f"{g['id']}-{c}.png"), work / f"{g['id']}-{c}.pdf")
            for name, extract in (("before", text_layer_only), ("after", ingestion._extract_pdf)):
                t0 = time.perf_counter()
                body = extract(str(pdf))
                secs = time.perf_counter() - t0
                pred = deterministic(body)
                s = score(pred, g, text)
                rec[f"{name}/{c}"] = {"precision": s["precision"], "recall": s["recall"], "f1": s["f1"],
                                      "corrupted": _corrupted(pred, g), "missed": s["missed"],
                                      "seconds": round(secs, 2), "chars": len(body),
                                      "flagged": "scanned images" in body}
        rows.append(rec)
        print(g["id"] + "  " + "  ".join(f"{k}: F1 {v['f1']:.2f}" for k, v in rec.items() if k != "id"), flush=True)
    summary = {}
    for k in [k for k in rows[0] if k != "id"]:
        summary[k] = {m: round(sum(r[k][m] for r in rows) / len(rows), 3) for m in ("precision", "recall", "f1", "seconds")}
        summary[k]["corrupted_indicators"] = sum(len(r[k]["corrupted"]) for r in rows)
        summary[k]["flagged_as_scanned"] = sum(r[k]["flagged"] for r in rows)
    print(f"{'condition':22} {'P':>6} {'R':>6} {'F1':>6} {'corrupt':>8} {'flagged':>8} {'s/page':>7}")
    for k, v in summary.items():
        print(f"{k:22} {v['precision']:6.3f} {v['recall']:6.3f} {v['f1']:6.3f} {v['corrupted_indicators']:8d} "
              f"{v['flagged_as_scanned']:8d} {v['seconds']:7.2f}")
    (out_dir / "results.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    (out_dir / "run.json").write_text(json.dumps({**(meta or {}), "suite": "scanpdf", "summary": summary}, indent=1),
                                      encoding="utf-8")
    return out_dir
