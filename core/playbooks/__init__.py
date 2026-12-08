"""
SOC response playbooks (original dataset, soc_playbooks.json) and
metadata-filtered retrieval over them.

Why playbooks: the framework corpus says WHAT control applies; an analyst
mid-incident needs WHAT TO DO NEXT, in order, including the Malaysian
reporting clocks (NACSA 6 hours, PDP Commissioner 72 hours) that start at
discovery. The model's memory cannot be trusted for either.

Why metadata filtering instead of only semantic search: an advisory's text
is dominated by product names and version numbers ("FortiOS 7.2.6 SSL-VPN
out-of-bounds write"), which are semantically far from a playbook titled
"Exploited internet-facing device". Its ATT&CK techniques (T1190, T1133)
are not. Each playbook chunk therefore carries one boolean metadata key per
technique (and per parent technique), so when technique ids are known
(triage, CTI questions, advisories that name them) retrieval is restricted
to the playbooks for those techniques and only then ranked by similarity.
With no ids it falls back to semantic search. eval/playbook_bench.py
measures the difference.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Dict, Iterable, List, Optional

PATH = Path(__file__).parent / "soc_playbooks.json"
COLLECTION = "soc_playbooks"
PHASES = ("detect", "contain", "eradicate", "recover", "report")
_TECH = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
# questions that are about handling an incident (when to bring a playbook in)
_INCIDENT = re.compile(
    r"incident|respond|response|contain|eradicat|recover|ransom|phish|breach|compromis|hacked|web ?shell|"
    r"exploit|attack|intrusion|infect|malware|stolen|leak|exfiltrat|spray|stuffing|fraud|invoice|"
    r"what (should|do) we do|next step|how do we (handle|stop)",
    re.I,
)


@lru_cache(maxsize=1)
def load() -> Dict:
    return json.loads(PATH.read_text(encoding="utf-8"))


def playbooks() -> List[Dict]:
    return load()["playbooks"]


def by_id(pid: str) -> Optional[Dict]:
    return next((p for p in playbooks() if p["id"] == pid), None)


def _families(ids: Iterable[str]) -> set:
    out = set()
    for t in ids:
        out.add(t)
        out.add(t.split(".")[0])
    return out


def _meta(pb: Dict, phase: str) -> Dict:
    m = {"playbook_id": pb["id"], "title": pb["title"], "phase": phase, "version": load()["version"]}
    for t in _families(pb["techniques"]):
        m["t_" + t.replace(".", "_")] = True
    return m


def _docs():
    """One overview chunk per playbook (what retrieval ranks) plus one chunk
    per phase (what the prompt shows)."""
    for pb in playbooks():
        yield (f"{pb['id']}::overview", f"{pb['title']}. {pb['when']} Techniques: {', '.join(pb['techniques'])}.",
               _meta(pb, "overview"))
        for ph in PHASES:
            yield (f"{pb['id']}::{ph}", f"{pb['title']} ({ph}): " + " ".join(pb["steps"].get(ph, [])), _meta(pb, ph))


def _collection():
    from ..vectorstore import _client
    return _client.get_or_create_collection(COLLECTION)


def seed(force: bool = False) -> int:
    """Indexes the playbooks; re-indexes when the dataset version changes."""
    from ..embeddings import embed_texts

    col = _collection()
    have = col.get(where={"phase": "overview"})
    if have["ids"] and not force and all(m.get("version") == load()["version"] for m in have["metadatas"]):
        return 0
    old = col.get()
    if old["ids"]:
        col.delete(ids=old["ids"])
    ids, texts, metas = zip(*_docs())
    col.add(ids=list(ids), documents=list(texts), metadatas=list(metas), embeddings=embed_texts(list(texts)))
    return len(ids)


def technique_ids(texts: Iterable[str]) -> List[str]:
    found = []
    for t in texts:
        for m in _TECH.finditer(t or ""):
            if m.group(0) not in found:
                found.append(m.group(0))
    return found


def overlap(pb: Dict, ids: Iterable[str]) -> float:
    """Exact technique matches count 2, same parent technique 1."""
    ids = list(ids)
    own = set(pb["techniques"])
    fam = {t.split(".")[0] for t in own}
    return sum(2 if t in own else 1 if t.split(".")[0] in fam else 0 for t in ids)


def select_for_techniques(ids: Iterable[str], k: int = 2) -> List[Dict]:
    """Deterministic choice for the triage agent: no embeddings, no model."""
    ids = list(ids)
    scored = sorted(((overlap(pb, ids), pb) for pb in playbooks()), key=lambda x: -x[0])
    return [dict(pb, score=s) for s, pb in scored[:k] if s > 0]


def find(query: str, ids: Optional[List[str]] = None, k: int = 2, mode: str = "filtered") -> List[Dict]:
    """Ranked playbooks for a question. mode "filtered" uses the technique
    metadata when ids are known; "semantic" ignores them (the ablation)."""
    from ..embeddings import embed_query

    col = _collection()
    ids = list(ids or [])
    where: Dict = {"phase": "overview"}
    if mode == "filtered" and ids:
        keys = sorted({"t_" + t.replace(".", "_") for t in _families(ids)})
        cond = [{k_: True} for k_ in keys]
        where = {"$and": [{"phase": "overview"}, cond[0] if len(cond) == 1 else {"$or": cond}]}
    n = col.count()
    if not n:
        return []
    res = col.query(query_embeddings=[embed_query(query)], n_results=min(len(playbooks()), n), where=where)
    hits = []
    for meta, dist in zip(res["metadatas"][0], res["distances"][0]):
        pb = by_id(meta["playbook_id"])
        hits.append(dict(pb, distance=dist, match=overlap(pb, ids) if mode == "filtered" else 0))
    if mode == "filtered" and ids:
        hits.sort(key=lambda h: (-h["match"], h["distance"]))
        if not hits:  # no playbook covers these techniques: fall back
            return find(query, None, k, "semantic")
    return hits[:k]


def is_incident_question(text: str) -> bool:
    return bool(_INCIDENT.search(text or ""))


def render(pb: Dict, phases=PHASES, duties: Iterable[str] = ()) -> str:
    """Compact plain-text rendering for a prompt or a brief."""
    lines = [f"{pb['id']} {pb['title']}"]
    for ph in phases:
        for s in pb["steps"].get(ph, []):
            lines.append(f"- {ph.capitalize()}: {s}")
    rep = load()["reporting"]
    for d in duties:
        if d in rep:
            lines.append(f"- Reporting: {rep[d]}")
    return "\n".join(lines)


def duties_for(pb: Dict, financial: bool = True) -> List[str]:
    """Reporting duties to show: BNM only for a financial-sector client."""
    return [d for d in pb.get("reporting", []) if financial or d != "bnm"]
