"""
WCAG 2.x contrast check for the colour pairs axe-core cannot measure.

axe-core reports colour contrast as "needs review" wherever text sits on a
gradient or translucent background, as most of the Fortis UI does. This
script computes those pairs directly: translucent backgrounds are composited
over the darkest and the lightest surface they appear on, and the worse
ratio is reported. Normal text needs 4.5:1 (WCAG 1.4.3 AA); non-text
indicators such as focus rings and priority shapes need 3:1 (WCAG 1.4.11).

    python eval/contrast_check.py
"""
from __future__ import annotations

import sys

SURFACES = {"page": "#050b1c", "panel": "#0b1631", "card": "#12224a", "dialog-bottom": "#08122a"}


def _rgb(h: str):
    h = h.lstrip("#")
    return tuple(int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))


def _lin(c: float) -> float:
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def luminance(rgb) -> float:
    r, g, b = (_lin(c) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def ratio(fg, bg) -> float:
    a, b = sorted((luminance(fg), luminance(bg)), reverse=True)
    return (a + 0.05) / (b + 0.05)


def over(rgba, base):
    """Composite an (r, g, b, alpha) colour over an opaque base."""
    r, g, b, a = rgba
    return tuple(a * c + (1 - a) * bc for c, bc in zip((r, g, b), base))


def rgba(h: str, alpha: float):
    return (*_rgb(h), alpha)


# (element, text or indicator colour, background as (hex, alpha) layers, minimum ratio, surfaces it sits on)
PAIRS = [
    ("LIVE badge text on amber stripes (densest stripe)", "#fde68a", [("#f59e0b", .22)], 4.5, ["panel", "card"]),
    ("LAB badge text", "#bfdbfe", [("#2563eb", .12)], 4.5, ["panel", "card"]),
    ("P1 tag text", "#fecaca", [], 4.5, ["card", "dialog-bottom"]),
    ("P2 tag text", "#fde68a", [], 4.5, ["card", "dialog-bottom"]),
    ("P3 tag text", "#bfdbfe", [], 4.5, ["card", "dialog-bottom"]),
    ("P4 tag text", "#d1d5db", [], 4.5, ["card", "dialog-bottom"]),
    ("P1 shape (non-text, 1.4.11)", "#f87171", [], 3.0, ["card", "dialog-bottom"]),
    ("P2 shape (non-text, 1.4.11)", "#fbbf24", [], 3.0, ["card", "dialog-bottom"]),
    ("Queue count, urgent", "#fecaca", [], 4.5, ["panel", "card"]),
    ("Muted text (hints, meta)", "#a3b3d4", [], 4.5, ["page", "card", "dialog-bottom"]),
    ("Accent link text (Diagram as text)", "#7fb0ff", [], 4.5, ["card", "dialog-bottom"]),
    ("Diagram edge label (after fix)", "#e8eefb", [("#0b1530", 1.0)], 4.5, ["card"]),
    ("Focus ring (non-text, 1.4.11)", "#9cc3ff", [], 3.0, ["page", "card", "dialog-bottom"]),
    ("Checklist done text (muted)", "#a3b3d4", [], 4.5, ["card"]),
]


def main() -> int:
    failures = 0
    print(f"{'element':52s} {'worst ratio':>11s}  needs  result")
    for name, fg, layers, need, surfaces in PAIRS:
        worst = 99.0
        for s in surfaces:
            bg = _rgb(SURFACES[s])
            for h, a in layers:
                bg = over(rgba(h, a), bg)
            worst = min(worst, ratio(_rgb(fg), bg))
        ok = worst >= need
        failures += not ok
        print(f"{name:52s} {worst:10.1f}:1  {need:.1f}:1  {'pass' if ok else 'FAIL'}")
    print(f"\n{len(PAIRS) - failures}/{len(PAIRS)} pairs meet WCAG 2.2 AA")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
