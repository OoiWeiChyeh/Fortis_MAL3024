"""
Evidence check for model-written security reports.

A finding in a client report stands on the passage it quotes. The model is
asked to quote the document, but nothing checked that it did: a finding with
an invented quote, or a real quote with the number changed, reached the
client looking exactly like a sound one. This module looks every quote up in
the engagement's documents and labels it:

    found        the words are in the document
    paraphrased  the same facts in other words
    differs      the passage is there but a number, name or setting in it is
                 not what the finding says (the most dangerous case: it
                 survives a quick read)
    not found    nothing in the documents supports it

Only labels are added. A finding is never dropped or rewritten: a paraphrase
the check cannot follow would otherwise silently vanish from a report, and
deciding is the consultant's job.

Known limit: this compares words. A simple rule catches a statement whose
negation differs from the passage ("MFA is not required" against "MFA is
required"), but not every contradiction (eval/evidence_bench.py measures
that class separately).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

SUPPORT = 0.55         # share of the quote's weight that must be in one passage
WINDOW = 3             # lines considered together as one passage

_STOP = frozenset("""a an and any are as at be been but by can could do does for from has have in into is it its may might must no
not of on or over per shall should so than that the their them then there these this those to too under up use used uses using via
was were when where which while who will with within without would also all only such each other""".split())
_WORD = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9@$!+#-]|[.:/](?=[A-Za-z0-9]))*")
_QUOTED = re.compile(r"\"([^\"\n]{6,})\"|`([^`\n]{4,})`|\u201c([^\u201d\n]{6,})\u201d")
_CAMEL = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_LEAD = re.compile(r"^\s*(?:\[[^\]]{1,120}\]\s*|(?:line|lines|section|page)\s+[\d.-]+\s*[:,]\s*)+", re.I)


_NEGATIVE = re.compile(r"\b(?:not?|never|none|without|cannot|prohibit\w*|forbid\w*|disabled|den(?:y|ies|ied)|disallow\w*)\b|n't\b", re.I)


@dataclass
class Check:
    status: str                    # found | paraphrased | differs | not found
    file: Optional[str] = None
    line: Optional[int] = None
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.status in ("found", "paraphrased")

    def sentence(self) -> str:
        where = f"{self.file}, line {self.line}" if self.file else ""
        return {"found": f"Found in {where}.",
                "paraphrased": f"Matches {where} (paraphrased).",
                "differs": f"Check before sending: the nearest passage ({where}) differs. {self.detail}".strip(),
                "not found": "Check before sending: not found in the uploaded documents."}[self.status]


def _norm(s: str) -> str:
    s = s.replace("\u201c", '"').replace("\u201d", '"').replace("\u2019", "'").replace("\u2018", "'")
    s = re.sub(r"[*`]+", "", s)
    return " ".join(s.split()).lower()


def _stem(w: str) -> str:
    for suf in ("ing", "ied", "ies", "ed", "es", "s", "ly"):
        if len(w) > len(suf) + 3 and w.endswith(suf):
            return w[:-len(suf)]
    return w


def _tokens(s: str) -> List[str]:
    out = []
    for m in _WORD.finditer(s.replace("_", " ").replace("*", " ")):
        raw = m.group(0).strip(".:/-")
        w = raw.lower()
        if w and w not in _STOP:
            out.append(w)
        # FullAdminAccess also counts as "full admin access"
        parts = _CAMEL.findall(raw)
        if len(parts) > 1 and not any(c.isdigit() for c in raw):
            out += [p.lower() for p in parts if len(p) > 1 and p.lower() not in _STOP]
    return out


_NUMBER_WORDS = {w: str(i) for i, w in enumerate("zero one two three four five six seven eight nine ten eleven twelve".split())}


def _hard(w: str) -> bool:
    """A fact that cannot be paraphrased: anything with a digit in it, or an
    identifier such as s3:GetObject or admin@host."""
    return any(c.isdigit() for c in w) or (":" in w and not w.endswith(":")) or "@" in w


def _key(w: str) -> str:
    return _NUMBER_WORDS.get(w, w if _hard(w) else _stem(w))


def fragments(evidence: str) -> List[str]:
    """What to look up: the quoted parts if there are any, else the text."""
    ev = _LEAD.sub("", evidence or "").strip()
    quoted = [next(g for g in m.groups() if g) for m in _QUOTED.finditer(ev)]
    # a JSON or code excerpt is full of quotation marks; it is one quote
    if quoted and not re.search(r'"\s*[:,]|=\s*"', ev):
        return quoted
    return [p.strip() for p in re.split(r"\s*(?:\n|\.\.\.|\u2026)\s*", ev) if p.strip()] or ([ev] if ev else [])


class Documents:
    def __init__(self, docs: Dict[str, str]):
        self.lines: Dict[str, List[str]] = {n: t.splitlines() for n, t in docs.items()}
        self.flat: Dict[str, Tuple[str, List[int]]] = {}
        self.keys: Dict[str, List[set]] = {}
        for n, ls in self.lines.items():
            text, starts = "", []
            for l in ls:
                starts.append(len(text))
                p = _norm(l)
                text += p + " " if p else ""
            self.flat[n] = (text, starts)
            self.keys[n] = [{_key(w) for w in _tokens(l)} for l in ls]

    def order(self, first: Optional[str]) -> List[str]:
        names = list(self.lines)
        return sorted(names, key=lambda n: n != first)

    def exact(self, frag: str, first: Optional[str]) -> Optional[Tuple[str, int]]:
        f = _norm(frag).strip(" .;,")
        if len(f) < 6:
            return None
        for n in self.order(first):
            text, starts = self.flat[n]
            at = text.find(f)
            # whole words only: "version 2" must not match "version 25"
            while at != -1:
                before, after = text[at - 1:at], text[at + len(f):at + len(f) + 1]
                if not (before.isalnum() and f[0].isalnum()) and not (after.isalnum() and f[-1].isalnum()):
                    line = max(i for i, s in enumerate(starts) if s <= at) + 1
                    return n, line
                at = text.find(f, at + 1)
        return None

    def passage(self, name: str, line: int, want: set) -> str:
        """The lines of a matched passage that share words with the quote."""
        ls = self.lines[name][line - 1:line - 1 + WINDOW]
        ks = self.keys[name][line - 1:line - 1 + WINDOW]
        return " ".join(l for l, k in zip(ls, ks) if len(k & want) >= 2) or " ".join(ls[:1])

    def best(self, frag: str, first: Optional[str]) -> Tuple[float, Optional[str], int, set]:
        """(share of the quote found in the best passage, file, line, keys of that passage)"""
        want = {_key(w): (3.0 if _hard(w) else 1.0) for w in _tokens(frag)}
        total = sum(want.values())
        top = (0.0, None, 0, set())
        if not total:
            return top
        for n in self.order(first):
            ks = self.keys[n]
            # shortest passage first, so the line reported is the closest one;
            # a blank line ends a passage, or one rule's words would be
            # completed by the next rule's number
            for span in range(1, WINDOW + 1):
                for i in range(len(ks) - span + 1):
                    if not all(ks[i:i + span]):
                        continue
                    window = set().union(*ks[i:i + span])
                    score = sum(wt for k, wt in want.items() if k in window) / total
                    if score > top[0] + 1e-9:
                        top = (score, n, i + 1, window)
        return top


def check(evidence: str, docs: Documents, source_file: Optional[str] = None) -> Check:
    frags = fragments(evidence)
    if not frags or not docs.lines:
        return Check("not found")
    worst: Optional[Check] = None
    rank = {"found": 0, "paraphrased": 1, "differs": 2, "not found": 3}
    for f in frags:
        c = _check_one(f, docs, source_file)
        if worst is None or rank[c.status] > rank[worst.status]:
            worst = c
    return worst


def _check_one(frag: str, docs: Documents, source_file: Optional[str]) -> Check:
    hit = docs.exact(frag, source_file)
    if hit:
        return Check("found", *hit)
    hard = [w for w in _tokens(frag) if _hard(w) or w in _NUMBER_WORDS]
    soft = " ".join(w for w in _tokens(frag) if w not in hard)
    score, name, line, window = docs.best(frag, source_file)
    missing = [w for w in hard if _key(w) not in window]
    # a matching number is not support on its own: "30 days" is in many rules
    words = {_key(w) for w in _tokens(soft)}
    worded = not words or len(words & window) / len(words) >= 0.4
    if not missing and score >= SUPPORT and worded:
        near = docs.passage(name, line, {_key(w) for w in _tokens(frag)})
        if bool(_NEGATIVE.search(frag)) != bool(_NEGATIVE.search(near)):
            return Check("differs", name, line, "One of them is a negative statement (not, never, prohibited) and the other is not.")
        return Check("paraphrased", name, line)
    # the wording is there but a number or identifier is not: look again on
    # the wording alone, so a changed value cannot hide the passage
    s_score, s_name, s_line, s_window = docs.best(soft, source_file) if hard and soft else (score, name, line, window)
    if hard and missing and s_score >= SUPPORT:
        gone = [w for w in hard if _key(w) not in s_window]
        if not gone:
            return Check("paraphrased", s_name, s_line)
        return Check("differs", s_name, s_line, f"The finding says {', '.join(gone[:3])}; that is not in the passage.")
    return Check("not found")


# ---- reports ------------------------------------------------------------------------

_CONTROL = {"NIST_CSF": re.compile(r"^(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}"), "OWASP_TOP10": re.compile(r"^A(?:0[1-9]|10)\b"),
            "CIS_CONTROLS": re.compile(r"^(?:CIS[- ]?)?(?:Control )?(?:[1-9]|1[0-8])(?:\.\d+)?$", re.I)}


def control_exists(framework: str, control_id: str) -> bool:
    """Whether the mapped control is in the framework Fortis ships."""
    import json
    from pathlib import Path

    pat = _CONTROL.get(framework)
    if not pat or not control_id:
        return False
    m = pat.match(control_id.strip())
    if not m:
        return False
    if framework == "NIST_CSF":
        ids = {e["id"] for e in json.loads((Path(__file__).parent / "frameworks" / "nist_csf.json").read_text(encoding="utf-8"))}
        return m.group(0) in ids
    return True


def check_report(report, docs: Dict[str, str]) -> Dict:
    """Adds an evidence label to every finding, in place, and removes control
    mappings that do not exist. The labels are always set here, so a label
    written by the model is never trusted."""
    d = Documents(docs)
    summary = {"findings": len(report.findings), "confirmed": 0, "to_check": [], "controls_removed": []}
    for f in report.findings:
        c = check(f.evidence, d, f.source_file if f.source_file in d.lines else None)
        f.evidence_check = c.sentence()
        if c.ok:
            summary["confirmed"] += 1
            if f.source_file != c.file:
                f.source_file = c.file          # the model named the wrong document
        else:
            summary["to_check"].append(f.title)
        if f.control_id and not control_exists(f.framework or "", f.control_id):
            summary["controls_removed"].append(f"{f.framework or 'no framework'} {f.control_id}")
            f.framework = f.control_id = None
    return summary


def engagement_documents(engagement_id: str) -> Dict[str, str]:
    """Text of every uploaded document, from the index (no second OCR run)."""
    from . import vectorstore
    out = {}
    for name in vectorstore.list_engagement_files(engagement_id):
        from .uploads import raw_upload
        path = raw_upload(engagement_id, name)
        text = None
        if path and name.lower().rsplit(".", 1)[-1] in ("txt", "md", "json", "log", "csv", "conf", "cfg", "ini", "yaml", "yml", "py", "js", "tf", "xml", "sh"):
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()           # real line numbers
            except OSError:
                text = None
        out[name] = text if text is not None else "\n".join(vectorstore.get_document_chunks(engagement_id, name))
    return out
