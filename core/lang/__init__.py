"""
Bahasa Melayu and mixed ("rojak") questions.

Fortis searches with an English-only embedding model (bge-small), chosen for
its size. A question typed in Malay therefore retrieved close to nothing
useful, silently: the analyst got an answer, just not the one in the
playbook (eval/malay_bench.py measures it).

The fix is small on purpose: when a question looks Malay, the English
equivalents of its security terms are added beside it, for the search only.
The model still sees the question as typed. A multilingual embedding model
was the alternative; see docs/personalisation.md for the comparison.

Malay builds words with prefixes and suffixes (serang, menyerang, diserang,
serangan), so words are looked up by root.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional

_COMMON = frozenset("""yang dan dengan untuk dari daripada pada oleh kepada ini itu ni tu ada adalah ialah tidak tak bukan sudah telah dah akan sedang tengah
boleh perlu nak hendak mahu kena apa apakah bagaimana macam mana kenapa mengapa bila siapa berapa kami kita saya dia mereka kat di ke se dalam luar atas
semua semalam tadi malam pagi hari jam pukul lepas selepas sebelum kemudian lalu terus lagi juga pun sahaja saja je satu dua banyak beberapa seorang sebuah
punya tolong sila jelaskan terangkan konon siap pastu sorang sekarang kini kerana sebab jika kalau antara cara""".split())
# words that are also English; they do not count as evidence of Malay
_AMBIGUOUS = frozenset("di ke se jam lagi pun dan".split())
_PREFIX = ("memper", "diper", "menge", "penge", "meng", "peng", "meny", "peny", "men", "pen", "mem", "pem", "ber", "ter", "per", "me", "pe", "di", "ke", "se")
_SUFFIX = ("kannya", "annya", "inya", "nya", "kan", "an", "i", "lah", "kah")
# a prefix swallows the first letter of some roots: menyerang = meny + serang
_RESTORE = {"meny": "s", "peny": "s", "men": "t", "pen": "t", "mem": "p", "pem": "p", "meng": "k", "peng": "k"}


@lru_cache(maxsize=1)
def _glossary() -> Dict[str, Dict[str, str]]:
    g = json.loads((Path(__file__).parent / "ms_glossary.json").read_text(encoding="utf-8"))
    return {"phrases": g["phrases"], "words": g["words"]}


def roots(word: str) -> List[str]:
    """Possible roots of a Malay word, itself first."""
    out = [word]
    for suf in ("",) + _SUFFIX:
        stem = word[:-len(suf)] if suf and word.endswith(suf) and len(word) - len(suf) >= 3 else word if not suf else None
        if not stem:
            continue
        out.append(stem)
        for p in _PREFIX:
            if stem.startswith(p) and len(stem) - len(p) >= 3:
                out.append(stem[len(p):])
                if p in _RESTORE:
                    out.append(_RESTORE[p] + stem[len(p):])
    return list(dict.fromkeys(out))


def _gloss(word: str) -> Optional[str]:
    words = _glossary()["words"]
    return next((words[r] for r in roots(word) if r in words), None)


def is_malay(text: str) -> bool:
    """Two different Malay words are enough, so a mostly English question
    with a few Malay ones still counts; one is not, so English never does
    by accident."""
    words = set(re.findall(r"[a-z-]+", (text or "").lower()))
    common = words & _COMMON - _AMBIGUOUS
    if len(common) >= 2:
        return True
    return bool(common) and any(_gloss(w) for w in words - _COMMON)


def expand(text: str) -> str:
    """The text with English search terms added, if it is Malay."""
    if not is_malay(text):
        return text
    low = " " + " ".join(re.sub(r"[^\w\s./-]", " ", text.lower()).split()) + " "
    add: List[str] = []
    for phrase, en in _glossary()["phrases"].items():
        if f" {phrase} " in low:
            add.append(en)
            low = low.replace(f" {phrase} ", "  ")       # "kata laluan" must not also match "kata"
    for w in re.findall(r"[a-z-]+", low):
        en = _gloss(w) if w not in _COMMON or w in ("kami", "kita", "saya") else None
        if en:
            add.append(en)
    words = list(dict.fromkeys(" ".join(add).split()))
    return f"{text}\n{' '.join(words)}" if words else text


ANSWER_IN_MALAY = ("The question is in Bahasa Melayu or mixes it with English. Answer in clear Bahasa Melayu. Keep product names, commands, "
                   "ATT&CK names, CVE and control ids, and file names in English, exactly as they are.")
