"""
Secret masking benchmark: are secrets and identity numbers masked, and is
everything an investigation needs left alone?

    python -m eval redact --out eval/results/redact/v1        # instant, no model

52 statements (eval/datasets/redaction_gold.jsonl). Each lists the values
that must disappear and the values that must survive: hashes, addresses and
domains are evidence, and a masker that removes them makes the saved record
useless. Written in two halves; the rules were tuned on "design" only.

Default Fortis masks nothing, so its recall is 0. The comparison is a common
regular expression for "password followed by anything".
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict

GOLD = Path(__file__).resolve().parent / "datasets" / "redaction_gold.jsonl"
# assembled here so no secret-shaped string is stored in the repository
FILL = {
    "{OPENAI}": "sk-" + "1234567890abcdef" * 2, "{AWS}": "AKIA" + "IOSFODNN7EXAMPLE", "{AWS2}": "ASIA" + "IOSFODNN7EXAMPLE",
    "{GITHUB}": "ghp_" + "a1B2c3D4" * 5, "{SLACK}": "xoxb-" + "1234567890-" + "abcdefGHIJ",
    "{GOOGLE}": "AIza" + "SyD4" * 8 + "xyz", "{JWT}": ".".join(["eyJ" + "hbGciOiJI", "eyJ" + "zdWIiOiIx", "SflKxwRJSM"]),
    "{PEM}": "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA " + "PRIVATE KEY-----",
}


def _fill(s: str) -> str:
    for k, v in FILL.items():
        s = s.replace(k, v)
    return s


def naive(text: str) -> str:
    return re.sub(r"(?i)((?:password|secret|key|token)\S*\s*[:=]?\s*)\S+", r"\1[masked]", text)


def run(out_dir: Path, *, meta: Dict = None) -> Path:
    from core.redact import mask

    items = [json.loads(l) for l in GOLD.read_text(encoding="utf-8").splitlines() if l.strip()]
    rows = []
    for i in items:
        text = _fill(i["text"])
        sec, keep = [_fill(x) for x in i["secrets"]], [_fill(x) for x in i["keep"]]
        rec = {"id": i["id"], "split": i["split"]}
        for name, out in (("default", text), ("naive", naive(text)), ("fortis", mask(text)[0])):
            rec[name] = {"masked": sum(x not in out for x in sec), "secrets": len(sec),
                         "destroyed": [x for x in keep if x not in out], "keep": len(keep)}
        rows.append(rec)
    summary: Dict = {"items": len(rows)}
    for split in ("design", "held-out"):
        sub = [r for r in rows if r["split"] == split]
        for n in ("default", "naive", "fortis"):
            m, s = sum(r[n]["masked"] for r in sub), sum(r[n]["secrets"] for r in sub)
            lost, k = sum(len(r[n]["destroyed"]) for r in sub), sum(r[n]["keep"] for r in sub)
            summary[f"{split}/{n}"] = {"secrets": s, "masked": m, "recall": round(m / s, 3), "evidence": k, "destroyed": lost}
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "results.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    (out_dir / "run.json").write_text(json.dumps({**(meta or {}), "suite": "redact", "summary": summary}, indent=1), encoding="utf-8")
    print(f"{'condition':20} {'secrets masked':>15} {'evidence destroyed':>19}")
    for k, v in summary.items():
        if isinstance(v, dict):
            print(f"{k:20} {v['masked']:8d} of {v['secrets']:<4d} {v['destroyed']:12d} of {v['evidence']}")
    show = (meta or {}).get("show", "design")
    for r in rows:
        f = r["fortis"]
        if (f["masked"] < f["secrets"] or f["destroyed"]) and show in (r["split"], "all"):
            print(f"  {r['id']} {r['split']}: masked {f['masked']}/{f['secrets']}, destroyed {f['destroyed']}")
    return out_dir
