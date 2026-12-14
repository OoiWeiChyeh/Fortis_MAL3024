"""
Experiment, not shipped: from a sentence describing behaviour to the ATT&CK
technique it is, by searching the catalogue. eval/technique_bench.py measured
it; it was rejected because it finds the right technique first for about a
third of sentences, worse than the model it was meant to correct.

The full model evaluation showed where the triage agent was weak: the 4B
model usually quoted the right sentence from an advisory but attached the
wrong technique id ("deleting volume shadow copies" filed under PowerShell),
so the evidence check threw the technique away and the playbook chosen from
the techniques was right for only 6 of 12 advisories.

The fix keeps what the model is good at and replaces what it is not: its
quote is trusted, its id is checked against a search of the ATT&CK catalogue
with that quote. The search is hybrid, a dense embedding (bge-small, already
loaded for documents) fused with BM25 over technique names and descriptions,
because ATT&CK wording is a mix of plain behaviour ("deleting shadow
copies") and exact terms ("rundll32", "LSASS").

Only valid techniques of the vendored catalogue are indexed, so a revoked or
invented id can never come out. The index is built once per catalogue
version and cached in the data folder.
"""
from __future__ import annotations

import json
import os
import re
import threading
from functools import lru_cache
from typing import Dict, List, Optional, Tuple

from core.intel.enrich import attack_catalogue

_LOCK = threading.Lock()
_CITE = re.compile(r"\(Citation:[^)]*\)|\[([^\]]+)\]\([^)]*\)")
RRF_K = 60


def _doc(tid: str, t: Dict, cat: Dict) -> str:
    parent = cat.get(tid.split(".")[0], {}).get("name", "") if "." in tid else ""
    desc = _CITE.sub(lambda m: m.group(1) or "", t.get("description", ""))
    desc = " ".join(desc.split())[:700]
    return f"{parent + ': ' if parent else ''}{t['name']}. {desc}"


@lru_cache(maxsize=1)
def _corpus() -> Tuple[List[str], List[str]]:
    cat = attack_catalogue()["techniques"]
    ids = sorted(k for k, t in cat.items() if not t["revoked"] and not t["deprecated"])
    return ids, [_doc(k, cat[k], cat) for k in ids]


def _cache_path() -> str:
    from core.config import DATA_DIR, settings
    v = attack_catalogue().get("attack_version", "x")
    model = re.sub(r"[^A-Za-z0-9]+", "-", settings.embedding_model)
    return os.path.join(DATA_DIR, "intel", f"attack-index-{v}-{model}.json")


_INDEX: Dict = {}


def _dense():
    """Unit vectors for every technique, from the cache when it matches."""
    import numpy as np
    from core.embeddings import _BACKEND, embed_texts

    with _LOCK:
        key = (_BACKEND, _cache_path())
        if _INDEX.get("key") == key:
            return _INDEX["matrix"]
        ids, docs = _corpus()
        path = key[1]
        vecs = None
        if _BACKEND != "hash-stub" and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    d = json.load(fh)
                if d.get("ids") == ids:
                    vecs = d["vectors"]
            except (OSError, ValueError):
                vecs = None
        if vecs is None:
            vecs = embed_texts(docs)
            if _BACKEND != "hash-stub":
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump({"ids": ids, "vectors": [[round(x, 5) for x in v] for v in vecs]}, fh)
        m = np.asarray(vecs, dtype="float32")
        m /= np.linalg.norm(m, axis=1, keepdims=True) + 1e-9
        _INDEX.update(key=key, matrix=m)
        return m


@lru_cache(maxsize=1)
def _bm25():
    from rank_bm25 import BM25Okapi
    from core.bm25 import tokenize
    return BM25Okapi([tokenize(d) for d in _corpus()[1]])


def search(text: str, k: int = 5, mode: str = "hybrid") -> List[Dict]:
    """[{"id", "name", "score"}] best first. mode: dense | bm25 | hybrid."""
    import numpy as np
    from core.bm25 import tokenize
    from core.embeddings import embed_query

    ids, _ = _corpus()
    cat = attack_catalogue()["techniques"]
    ranks: Dict[int, float] = {}
    sims = None
    if mode in ("dense", "hybrid"):
        q = np.asarray(embed_query(text), dtype="float32")
        sims = _dense() @ (q / (np.linalg.norm(q) + 1e-9))
        for r, i in enumerate(np.argsort(-sims)[:50]):
            ranks[int(i)] = ranks.get(int(i), 0) + 1 / (RRF_K + r + 1)
    if mode in ("bm25", "hybrid"):
        scores = _bm25().get_scores(tokenize(text))
        for r, i in enumerate(np.argsort(-scores)[:50]):
            if scores[i] > 0:
                ranks[int(i)] = ranks.get(int(i), 0) + 1 / (RRF_K + r + 1)
    best = sorted(ranks, key=lambda i: -ranks[i])[:k]
    return [{"id": ids[i], "name": cat[ids[i]]["name"], "score": round(ranks[i], 5),
             "similarity": round(float(sims[i]), 3) if sims is not None else None} for i in best]


def same_family(a: str, b: str) -> bool:
    return a.split(".")[0] == b.split(".")[0]


def link(quote: str, proposed: Optional[str] = None, k: int = 5) -> Dict:
    """Checks a proposed technique against the quote.

    Returns {"id", "how", "candidates"}: how is "confirmed" (the proposal is
    among the techniques the quote is about), "corrected" (it was not, and
    the best match is used instead), or "none" (the quote matches nothing
    clearly enough)."""
    hits = search(quote, k)
    cands = [h["id"] for h in hits]
    if proposed and any(c == proposed or (same_family(c, proposed) and "." not in proposed) for c in cands):
        return {"id": proposed, "how": "confirmed", "candidates": cands}
    if hits and (hits[0]["similarity"] is None or hits[0]["similarity"] >= MIN_SIMILARITY):
        return {"id": hits[0]["id"], "how": "corrected" if proposed else "found", "candidates": cands}
    return {"id": None, "how": "none", "candidates": cands}


MIN_SIMILARITY = 0.55
