# Accessibility audit (axe-core 4.10.2, WCAG 2.2 A/AA + best practice)

Generated from `axe-before.json` / `axe-after.json` by `eval/ui_audit.py`. "Did not exist" = a dialog added in this work.

| UI state | Violations before | Rules failed before | Violations after | Rules passed after |
|---|---|---|---|---|
| main (1440px) | 0 | - | 0 | 46 |
| model (1440px) | 0 | - | 0 | 22 |
| new-engagement (1440px) | 0 | - | 0 | 21 |
| privacy (1440px) | did not exist | - | 0 | 24 |
| feedback (1440px) | did not exist | - | 0 | 25 |
| queue (1440px) | did not exist | - | 0 | 22 |
| menu (390px) | 0 | - | 0 | 47 |
| main (390px) | 1 | page-has-heading-one | 0 | 42 |

During development the after-audit found one new violation (diagram edge-label contrast, WCAG 1.4.3), which was fixed before the final run above.

## Keyboard-only walkthrough

| UI state | Focus stops | Without an accessible name | Without a visible focus indicator | Escape closes |
|---|---|---|---|---|
| main | 24 | 0 | 0 | n/a |
| model | 17 | 0 | 0 | yes |
| new-engagement | 7 | 0 | 0 | yes |
| privacy | 2 | 0 | 0 | yes |
| feedback | 6 | 0 | 0 | yes |
| queue | 4 | 0 | 0 | yes |

## Contrast of colour pairs axe-core marks "needs review" (`eval/contrast_check.py`)

```
element                                              worst ratio  needs  result
LIVE badge text on amber stripes (densest stripe)           8.5:1  4.5:1  pass
LAB badge text                                              9.7:1  4.5:1  pass
P1 tag text                                                10.7:1  4.5:1  pass
P2 tag text                                                12.5:1  4.5:1  pass
P3 tag text                                                10.9:1  4.5:1  pass
P4 tag text                                                10.5:1  4.5:1  pass
P1 shape (non-text, 1.4.11)                                 5.6:1  3.0:1  pass
P2 shape (non-text, 1.4.11)                                 9.3:1  3.0:1  pass
Queue count, urgent                                        10.7:1  4.5:1  pass
Muted text (hints, meta)                                    7.4:1  4.5:1  pass
Accent link text (Diagram as text)                          7.1:1  4.5:1  pass
Diagram edge label (after fix)                             15.5:1  4.5:1  pass
Focus ring (non-text, 1.4.11)                               8.6:1  3.0:1  pass
Checklist done text (muted)                                 7.4:1  4.5:1  pass

14/14 pairs meet WCAG 2.2 AA
```
