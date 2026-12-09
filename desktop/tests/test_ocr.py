"""Screenshot ingestion (core/ocr.py): line rebuilding, safety limits, the
pinned model check and the upload path."""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core import ocr

needs_ocr = pytest.mark.skipif(not ocr.available(), reason="rapidocr_onnxruntime not installed")
SHA = "22d4b42456ee671664f7a11c5508986dd882721bc31b0085dd220401012ce0b0"


def _png(path: Path, lines):
    from PIL import Image, ImageDraw, ImageFont
    try:
        font = ImageFont.truetype("arial.ttf", 22)
    except OSError:
        font = ImageFont.load_default()
    img = Image.new("RGB", (1000, 40 + 34 * len(lines)), "white")
    d = ImageDraw.Draw(img)
    for i, l in enumerate(lines):
        d.text((20, 20 + i * 34), l, fill="black", font=font)
    img.save(path)
    return path


def test_lines_are_rebuilt_in_reading_order():
    seg = lambda x, y, t: ([[x, y], [x + 50, y], [x + 50, y + 20], [x, y + 20]], t, 0.99)
    out = ocr._lines([seg(300, 102, "203.0.113[.]200"), seg(10, 100, "C2:"), seg(10, 140, "next line")])
    assert [t for t, _ in out] == ["C2: 203.0.113[.]200", "next line"]


def test_oversized_image_is_refused(tmp_path):
    from PIL import Image
    p = tmp_path / "huge.png"
    Image.new("1", (8000, 5100)).save(p)
    with pytest.raises(ValueError, match="too large"):
        ocr._load(str(p))


def test_tampered_model_is_ignored(tmp_path, monkeypatch):
    from core.config import settings
    monkeypatch.setattr(settings, "models_dir", str(tmp_path))
    p = ocr.en_model_path()
    p.parent.mkdir(parents=True)
    p.write_bytes(b"not the model")
    assert ocr.rec_model() is None


def test_image_types_are_routed_to_ocr():
    assert {".png", ".jpg", ".jpeg"} <= ocr.IMAGE_EXTENSIONS


@pytest.fixture
def english_model(monkeypatch):
    """Points the sandbox at the real Fortis models folder, where setup puts
    the English recogniser; skips when it has not been fetched."""
    from core.config import settings
    from eval.sandbox import real_data_dir

    monkeypatch.setattr(settings, "models_dir", str(real_data_dir() / "models"))
    if not ocr.rec_model():
        pytest.skip("English OCR model not fetched (python -m core.ocr --fetch)")
    ocr._engine.cache_clear()
    yield
    ocr._engine.cache_clear()


@needs_ocr
def test_screenshot_text_and_indicators(tmp_path, english_model):
    from core.ingestion import extract_text
    from core.intel.ioc import extract_iocs

    p = _png(tmp_path / "alert.png", ["C2: telemetry-mx[.]icu (203.0.113[.]200)", f"SHA256 {SHA}"])
    text = extract_text(str(p))
    assert text.startswith("[Text read from an image") and "not installed" not in text
    found = {(i.type, i.value) for i in extract_iocs(text)}
    assert ("sha256", SHA) in found and ("ipv4", "203.0.113.200") in found
    assert ("domain", "telemetry-mx.icu") in found


@needs_ocr
def test_bundled_fallback_warns_about_spaces(tmp_path, monkeypatch):
    from core.config import settings
    monkeypatch.setattr(settings, "models_dir", str(tmp_path / "empty"))
    ocr._engine.cache_clear()
    try:
        text = ocr.ocr_image(str(_png(tmp_path / "a.png", ["Blocked 198.51.100[.]23"])))
    finally:
        ocr._engine.cache_clear()
    assert "English OCR model is not installed" in text


@needs_ocr
def test_upload_accepts_screenshot(tmp_path):
    from core.main import app
    p = _png(tmp_path / "console.png", ["Blocked connection to 198.51.100[.]23 from host fin-ws-014"])
    with TestClient(app) as c:
        eng = c.post("/engagements", json={"client_name": "OCR Test", "engagement_name": "ocr"}).json()
        r = c.post("/upload", files={"file": ("console.png", p.read_bytes(), "image/png")}, data={"engagement_id": eng["id"]})
    assert r.status_code == 200, r.text
    assert r.json()["ocr"] is True and r.json()["chunks_indexed"] >= 1


# ---- scanned PDFs ---------------------------------------------------------------

def _scanned_pdf(tmp_path: Path, text_page: bool = False) -> Path:
    import pymupdf
    img = _png(tmp_path / "scan.png", ["C2: telemetry-mx[.]icu (203.0.113[.]200)", f"SHA256 {SHA}"])
    doc = pymupdf.open()
    if text_page:
        doc.new_page().insert_text((72, 72), "Page one has a real text layer that mentions 198.51.100.7.")
    page = doc.new_page(width=600, height=200)
    page.insert_image(page.rect, filename=str(img))
    out = tmp_path / "scan.pdf"
    doc.save(str(out))
    return out


def test_page_ranges():
    from core.ingestion import _pages
    assert _pages([1, 2, 3, 7, 9, 10]) == "1-3, 7, 9-10" and _pages([4]) == "4"


@needs_ocr
def test_scanned_pdf_pages_are_read(tmp_path, english_model):
    from core.ingestion import extract_text
    from core.intel.ioc import extract_iocs

    text = extract_text(str(_scanned_pdf(tmp_path, text_page=True)))
    assert text.startswith("[Pages 2 of this PDF are scanned images")
    found = {(i.type, i.value) for i in extract_iocs(text)}
    assert ("sha256", SHA) in found and ("ipv4", "203.0.113.200") in found
    assert ("ipv4", "198.51.100.7") in found                       # the text page is untouched


def test_scanned_pdf_without_ocr_says_so(tmp_path, monkeypatch):
    from core.ingestion import extract_text
    monkeypatch.setattr(ocr, "available", lambda: False)
    text = extract_text(str(_scanned_pdf(tmp_path)))
    assert "were not read" in text and "not installed" in text
