"""
Screenshot ingestion: how much indicator accuracy is lost when an advisory
arrives as a picture instead of text?

    python -m eval ocr               # local OCR, no LLM, a few minutes on CPU

Each of the 12 gold advisories is rendered to an image in three conditions:

- screenshot: dark text on white, proportional font (a vendor portal capture);
- dark:       light text on a dark theme, monospaced (an EDR or SIEM console);
- photo:      the screenshot photographed: scaled to 60 percent, rotated 1.5
              degrees, blurred and saved as JPEG quality 55 (a phone picture
              of a screen, as forwarded in chat groups).

The image goes through the same path as an upload (core.ingestion ->
core.ocr), then through the same deterministic IOC extractor scored by
eval/ioc_bench.py against the same gold labels. The text version is the
ceiling. Reported per condition: IOC precision, recall and F1, CVE recall,
character error rate (CER) of the OCR text, and seconds per image. Most
important: an indicator that comes out of OCR wrong (one misread digit in
an IP address) is worse than a missed one, so wrong-but-plausible
indicators are counted separately as "corrupted".
"""
from __future__ import annotations

import json
import textwrap
import time
from pathlib import Path
from typing import Dict

from .ioc_bench import ADV, TYPES, _norm, deterministic, gold, score

CONDITIONS = ("screenshot", "dark", "photo")


def _font(mono: bool, size: int):
    from PIL import ImageFont
    for name in (("consola.ttf", "DejaVuSansMono.ttf", "Menlo.ttc") if mono else ("arial.ttf", "DejaVuSans.ttf", "Helvetica.ttc")):
        for base in ("C:/Windows/Fonts/", "/usr/share/fonts/truetype/dejavu/", "/System/Library/Fonts/", ""):
            try:
                return ImageFont.truetype(base + name, size)
            except OSError:
                continue
    return ImageFont.load_default()


def render(text: str, condition: str, path: Path) -> Path:
    from PIL import Image, ImageDraw, ImageFilter

    lines = []
    for para in text.splitlines():
        lines += textwrap.wrap(para, 110, break_long_words=False, break_on_hyphens=False) or [""]
    mono = condition == "dark"
    font = _font(mono, 18)
    fg, bg = ("#d4d4d4", "#1e1e1e") if condition == "dark" else ("#111111", "#ffffff")
    lh = 26
    width = 40 + max(int(ImageDraw.Draw(Image.new("RGB", (1, 1))).textlength(l, font=font)) for l in lines if l or True)
    img = Image.new("RGB", (max(width, 400), 40 + lh * len(lines)), bg)
    d = ImageDraw.Draw(img)
    for i, l in enumerate(lines):
        d.text((20, 20 + i * lh), l, fill=fg, font=font)
    if condition == "photo":
        img = img.resize((int(img.width * 0.6), int(img.height * 0.6)), Image.LANCZOS)
        img = img.rotate(1.5, expand=True, fillcolor="#f2f2f2", resample=Image.BICUBIC)
        img = img.filter(ImageFilter.GaussianBlur(0.6))
        path = path.with_suffix(".jpg")
        img.save(path, quality=55)
    else:
        img.save(path)
    return path


def cer(ref: str, hyp: str) -> float:
    """Character error rate (Levenshtein distance / reference length), on
    whitespace-collapsed text so line wrapping does not count as errors."""
    a, b = " ".join(ref.split()), " ".join(hyp.split())
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1] / max(len(a), 1)


def _corrupted(pred: Dict, g: Dict) -> list:
    """Predicted indicators that are wrong but one or two characters away
    from a gold one: the dangerous OCR failure."""
    out = []
    G = {(k, _norm(k, v)) for k in TYPES for v in g["iocs"].get(k, [])}
    for k in TYPES:
        for v in pred.get(k, []):
            v = _norm(k, v)
            if (k, v) in G:
                continue
            for gk, gv in G:
                if gk == k and abs(len(gv) - len(v)) <= 2 and cer(gv, v) * max(len(gv), 1) <= 2:
                    out.append(f"{k}:{v} (gold {gv})")
                    break
    return out


import re  # noqa: E402

# Rejected experiment (kept for the record, not in core/ocr.py): repair
# defanged notation misread at low resolution: "[.J", "l.]", "(.]", "[.xyz".
# Only shapes that do not occur in ordinary text are repaired.
_DEFANG_REPAIRS = (
    (re.compile(r"\[\.[J1l|)]"), "[.]"),                   # closing bracket misread
    (re.compile(r"(?<=[\w-])[l1I|(]\.\](?=\w)"), "[.]"),   # opening bracket misread
    (re.compile(r"\[\.(?=[a-z]{2,}\b)(?!\])"), "[.]"),     # closing bracket lost
)


def repair_defang(text: str) -> str:
    for rx, rep in _DEFANG_REPAIRS:
        text = rx.sub(rep, text)
    return text


VARIANTS = {
    # name: (recogniser, angle classifier)
    "v1-bundled-cls": ("bundled", True),    # as first written
    "v2a-bundled": ("bundled", False),      # fix 1: classifier off
    "v2-english": ("english", False),       # fix 2: English recogniser (what Fortis uses)
    "v3-english-repair": ("english", False, True),  # rejected: more recall, more corrupted indicators
}


def _engines():
    """One engine per recogniser. The English model is read from the real
    Fortis models folder (the sandbox has its own, empty one) and checked
    against the pinned hash."""
    from rapidocr_onnxruntime import RapidOCR
    from core import ocr
    from .sandbox import real_data_dir

    en = real_data_dir() / "models" / "ocr" / Path(ocr.EN_REC_FILE).name
    if not en.exists() or ocr._sha256(en) != ocr.EN_REC_SHA256:
        raise SystemExit("English OCR model missing: run 'python -m core.ocr --fetch' (or setup) first")
    return {"bundled": RapidOCR(), "english": RapidOCR(rec_model_path=str(en))}


def _read(engine, path: Path, cls: bool, repair: bool = False) -> str:
    from core.ocr import _lines, _load
    result, _ = engine(_load(str(path)), use_cls=cls)
    if repair:
        return "\n".join(repair_defang(t) for t, _ in _lines(result))
    return "\n".join(t for t, _ in _lines(result))


def run(out_dir: Path, *, meta: Dict = None) -> Path:
    from core import ocr

    if not ocr.available():
        raise SystemExit("rapidocr_onnxruntime is not installed (pip install rapidocr_onnxruntime)")
    engines = _engines()
    img_dir = out_dir / "data" / "images"
    img_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    for g in gold():
        text = (ADV / f"{g['id']}.md").read_text(encoding="utf-8")
        ceiling = score(deterministic(text), g, text)
        rec = {"id": g["id"], "text": {"f1": ceiling["f1"], "recall": ceiling["recall"], "precision": ceiling["precision"]}}
        for c in CONDITIONS:
            path = render(text, c, img_dir / f"{g['id']}-{c}.png")
            for v, (eng, cls, *rep) in VARIANTS.items():
                t0 = time.perf_counter()
                body = _read(engines[eng], path, cls, bool(rep and rep[0]))
                secs = time.perf_counter() - t0
                pred = deterministic(body)
                s = score(pred, g, text)
                rec[f"{v}/{c}"] = {"precision": s["precision"], "recall": s["recall"], "f1": s["f1"],
                                   "cve_recall": s["cve"]["recall"], "missed": s["missed"],
                                   "false_positives": s["false_positives"], "corrupted": _corrupted(pred, g),
                                   "cer": round(cer(text, body), 4), "seconds": round(secs, 2)}
        rows.append(rec)
        print(g["id"] + " " + " | ".join(f"{c}: " + " ".join(f"{rec[f'{v}/{c}']['f1']:.2f}" for v in VARIANTS)
                                          for c in CONDITIONS), flush=True)
    summary = {"text": {m: round(sum(r["text"][m] for r in rows) / len(rows), 3) for m in ("precision", "recall", "f1")}}
    for v in VARIANTS:
        for c in CONDITIONS:
            k = f"{v}/{c}"
            summary[k] = {m: round(sum(r[k][m] for r in rows) / len(rows), 3)
                          for m in ("precision", "recall", "f1", "cve_recall", "cer", "seconds")}
            summary[k]["corrupted_indicators"] = sum(len(r[k]["corrupted"]) for r in rows)
            summary[k]["false_positive_indicators"] = sum(len(r[k]["false_positives"]) for r in rows)
            summary[k]["missed_indicators"] = sum(len(r[k]["missed"]) for r in rows)
    for k, v in summary.items():
        print(f"{k:28s} {v}")
    out = out_dir / "results.jsonl"
    out.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    (out_dir / "run.json").write_text(json.dumps({**(meta or {}), "suite": "ocr", "engine": "rapidocr_onnxruntime",
                                                  "variants": {k: list(v) for k, v in VARIANTS.items()},
                                                  "summary": summary}, indent=1), encoding="utf-8")
    return out
