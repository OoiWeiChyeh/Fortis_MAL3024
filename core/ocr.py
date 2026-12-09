"""
Local OCR for screenshots and photographed documents.

Analysts receive a lot of threat intelligence as pictures: a screenshot of a
vendor portal, a photo of a slide, an image attached to a WhatsApp or
Telegram alert, an EDR console capture. Without OCR those files were
refused at upload ("binary file type"), so the indicators in them had to be
retyped by hand, which is slow and introduces errors.

Engine: RapidOCR (Apache-2.0): PaddleOCR's detection and recognition models
exported to ONNX and run on CPU by onnxruntime. Chosen over Tesseract
because it installs with pip (no system binary for setup.ps1 to manage),
bundles its models and reads long hashes and defanged indicators
accurately (eval/ocr_bench.py). The engine is optional: without it, images
are refused with an explanation, as before.

Two fixes found by the benchmark (eval/ocr_bench.py, docs/personalisation.md):
- the 180-degree angle classifier turned some upright screenshot lines
  upside down before recognition, which returned them empty; it is off;
- the bundled Chinese+English recogniser drops narrow spaces in
  proportional fonts ("from telemetry-mx[.]icu" became the wrong domain
  "fromtelemetry-mx.icu"). The English PP-OCRv3 recogniser does not. Setup
  fetches it once into the models folder (8.6 MB, SHA-256 pinned below so a
  tampered download is rejected); it is never downloaded at upload time.
  Without it the bundled recogniser is used and the header says so.

Safety: images are untrusted input. Pillow's decompression-bomb guard
stays on, the pixel count is capped, and very large images are scaled down
before recognition. OCR output is labelled as such, because a misread
character in an IP address or hash is a real risk; the header tells both
the analyst and the model to check indicators against the original.
"""
from __future__ import annotations

import hashlib
import os
from functools import lru_cache
from pathlib import Path
from typing import List, Optional, Tuple

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".bmp", ".webp", ".tif", ".tiff", ".gif"}
MAX_PIXELS = 40_000_000      # about 8000 x 5000; bigger is refused
MAX_SIDE = 4000              # longer sides are scaled down to this
LOW_CONFIDENCE = 0.80
HEADER = ("[Text read from an image by local OCR (RapidOCR). Characters can be misread: "
          "check indicators such as IP addresses and hashes against the original image.]")
EN_REC_REPO = "SWHL/RapidOCR"
EN_REC_FILE = "PP-OCRv3/en_PP-OCRv3_rec_infer.onnx"
EN_REC_SHA256 = "ef7abd8bd3629ae57ea2c28b425c1bd258a871b93fd2fe7c433946ade9b5d9ea"


def available() -> bool:
    try:
        import rapidocr_onnxruntime  # noqa: F401
        return True
    except ImportError:
        return False


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def en_model_path() -> Path:
    from .config import settings
    return Path(settings.models_dir) / "ocr" / os.path.basename(EN_REC_FILE)


def rec_model() -> Optional[str]:
    """The English recogniser if present and intact, else None (bundled)."""
    p = en_model_path()
    if p.exists() and _sha256(p) == EN_REC_SHA256:
        return str(p)
    return None


def fetch() -> Path:
    """Downloads the English recogniser into the models folder (setup only)."""
    import shutil
    from huggingface_hub import hf_hub_download

    src = Path(hf_hub_download(EN_REC_REPO, EN_REC_FILE))
    if _sha256(src) != EN_REC_SHA256:
        raise ValueError("OCR model download does not match the pinned SHA-256; not installed.")
    dst = en_model_path()
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    _engine.cache_clear()
    return dst


@lru_cache(maxsize=1)
def _engine():
    from rapidocr_onnxruntime import RapidOCR
    rec = rec_model()
    return RapidOCR(rec_model_path=rec) if rec else RapidOCR()


def _load(path: str):
    import numpy as np
    from PIL import Image

    with Image.open(path) as im:
        w, h = im.size
        if w * h > MAX_PIXELS:
            raise ValueError(f"Image is too large to read ({w} x {h} pixels). Crop it to the part with text.")
        im.seek(0)  # first frame of an animated GIF or multi-page TIFF
        im = im.convert("RGB")
        if max(w, h) > MAX_SIDE:
            im.thumbnail((MAX_SIDE, MAX_SIDE))
        return np.asarray(im)[:, :, ::-1].copy()  # RGB -> BGR, as OpenCV expects


def _lines(result) -> List[Tuple[str, float]]:
    """RapidOCR returns text segments; rebuild reading-order lines from the
    box geometry (same row when vertical centres are within half a box
    height), so that "C2:" and "203.0.113[.]200" stay on one line."""
    segs = []
    for box, text, conf in result or []:
        ys = [p[1] for p in box]
        xs = [p[0] for p in box]
        segs.append({"y": sum(ys) / len(ys), "h": max(ys) - min(ys), "x": min(xs), "text": text, "conf": float(conf)})
    segs.sort(key=lambda s: (s["y"], s["x"]))
    rows: List[List[dict]] = []
    for s in segs:
        if rows and abs(rows[-1][0]["y"] - s["y"]) <= max(rows[-1][0]["h"], s["h"]) / 2:
            rows[-1].append(s)
        else:
            rows.append([s])
    out = []
    for row in rows:
        row.sort(key=lambda s: s["x"])
        out.append((" ".join(s["text"] for s in row), min(s["conf"] for s in row)))
    return out


def read_array(bgr) -> Tuple[List[str], int]:
    """(lines in reading order, lines read with low confidence) for a BGR
    image array."""
    result, _ = _engine()(bgr, use_cls=False)  # the classifier flipped upright lines
    lines = _lines(result)
    return [t for t, _ in lines], sum(1 for _, c in lines if c < LOW_CONFIDENCE)


# ---- scanned PDFs -------------------------------------------------------------
# A scanned PDF (a signed incident letter, a faxed police report, a vendor
# advisory "printed to PDF" as an image) has pages with no text layer, so
# PyMuPDF returns nothing and Fortis indexed an empty document without a word
# of warning. Such pages now go through the same OCR as a screenshot.

MAX_PDF_PAGES = 40           # pages OCR'd per document; more are reported, not read
SCANNED_MIN_CHARS = 40       # a page with less text than this and an image is a scan
PDF_RENDER_DPI = 200


def pdf_page_image(doc, page):
    """BGR array of a scanned page. When the page is one image and not
    rotated, the embedded scan is used at its own resolution: rendering the
    page instead resamples it, and the benchmark found resampling costs
    accuracy. Otherwise the page is rendered at PDF_RENDER_DPI."""
    import numpy as np
    import pymupdf

    imgs = page.get_images(full=True)
    pix = None
    if len(imgs) == 1 and not page.rotation:
        try:
            pix = pymupdf.Pixmap(doc, imgs[0][0])
            if pix.width * pix.height > MAX_PIXELS:
                raise ValueError(f"Scanned page {page.number + 1} is too large to read.")
            if not pix.colorspace or pix.colorspace.n != 3:
                pix = pymupdf.Pixmap(pymupdf.csRGB, pix)
        except ValueError:
            raise
        except Exception:
            pix = None   # an image format PyMuPDF cannot decode alone (JBIG2, masks)
    if pix is None:
        pix = page.get_pixmap(dpi=PDF_RENDER_DPI, colorspace=pymupdf.csRGB, alpha=False)
    if pix.alpha:
        pix = pymupdf.Pixmap(pix, 0)
    arr = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, pix.n)[:, :, :3]
    if max(pix.width, pix.height) > MAX_SIDE:
        from PIL import Image
        im = Image.fromarray(arr)
        im.thumbnail((MAX_SIDE, MAX_SIDE))
        arr = np.asarray(im)
    return arr[:, :, ::-1].copy()


def is_scanned(page) -> bool:
    return len(page.get_text().strip()) < SCANNED_MIN_CHARS and bool(page.get_images(full=False))


def ocr_image(path: str) -> str:
    if not available():
        raise ValueError("This is an image. Reading text from images needs the optional OCR engine: "
                         "run 'pip install rapidocr_onnxruntime' in the Fortis environment, or paste the text instead.")
    result, _ = _engine()(_load(path), use_cls=False)  # the classifier flipped upright lines
    lines = _lines(result)
    if not lines:
        return ""
    low = sum(1 for _, c in lines if c < LOW_CONFIDENCE)
    head = HEADER + (f" [{low} of {len(lines)} lines were read with low confidence.]" if low else "")
    if not rec_model():
        head += " [The English OCR model is not installed, so spaces may be missing; run setup again to add it.]"
    return head + "\n" + "\n".join(t for t, _ in lines)


if __name__ == "__main__":
    import sys

    if "--fetch" in sys.argv:
        print(f"OCR model installed: {fetch()}")
    elif "--check" in sys.argv:
        sys.exit(0 if available() and rec_model() else 1)
    elif len(sys.argv) > 1:
        print(ocr_image(sys.argv[1]))
    else:
        print("python -m core.ocr <image> | --fetch | --check")
