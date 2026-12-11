"""
Masks secrets and Malaysian identity numbers before text is kept or shared.

An analyst pastes a firewall configuration or an incident ticket into the
chat; the password and the customer's IC number in it then sit in the saved
conversation, and in every case file exported from it, long after they were
needed. That is a PDPA problem and a credential leak waiting to happen. With
"Mask secrets" on (the default), the model still sees the original, because
it runs on this computer and must be able to say "that password is weak",
but what is saved and exported is masked.

Masked: private keys, cloud and API tokens, passwords and shared secrets
written next to their name, credentials inside URLs, MyKad numbers (checked
for a real date and birthplace code) and payment card numbers (checked with
the Luhn digit). Not masked, on purpose: hashes, IP addresses, domains and
email addresses. Those are indicators, and masking them would destroy the
evidence. eval/redact_bench.py measures both directions.
"""
from __future__ import annotations

import re
from datetime import date
from typing import List, Tuple

_KEY_BLOCK = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S)
_TOKENS = re.compile(
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"                        # AWS access key id
    r"|\bgh[pousr]_[A-Za-z0-9]{30,}\b|\bgithub_pat_\w{30,}\b"
    r"|\bsk-[A-Za-z0-9_-]{20,}"
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}"
    r"|\bAIza[0-9A-Za-z_-]{35}\b"
    r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"          # JWT
)
# no leading "any word characters" here: with it, a crafted message of 20,000
# characters took a minute to scan (desktop/tests/test_settings.py)
_LABEL = (r"(?:(?:password|passwd|passphrase|passcode|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|"
          r"private[_-]?key|pre[_-]?shared[_-]?key|psk)|(?<![A-Za-z])(?:db_?pass|token|bearer)|kata\s?laluan)")
_PAIR = re.compile(r"(?P<label>" + _LABEL + r")(?P<sep>[\"']?\s*(?:[:=]{1,2}|=>|\bis\b|\bwas\b|\bialah\b)\s*)"
                   r"(?:(?P<q>[\"'])(?P<qv>[^\"'\n]{3,200})(?P=q)|(?P<v>[^\s\"',;<>|]{4,200}))", re.I)
_CISCO = re.compile(r"(?P<pre>\b(?:password|secret)\s+[0578]\s+|\bcrypto isakmp key\s+)(?P<v>\S{3,})", re.I)
_URL_CRED = re.compile(r"(?P<pre>(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{0,15}://[^\s:/@]{1,64}:)(?P<v>[^\s@/]{2,128})(?=@)", re.I)
_IC = re.compile(r"(?<![\w-])(\d{2})(\d{2})(\d{2})-?(\d{2})-?(\d{4})(?![\w-])")
_CARD = re.compile(r"(?<![\w.-])(?:\d[ -]?){12,18}\d(?![\w-])")
# not a value, although it follows "password:"
_PLAIN = re.compile(r"^(?:[A-Za-z][a-z]*[.:]?|must|should|\*+|x+|<.*>|\[.*\]|\$\{?\w+\}?|%\w+%|none|null|true|false|n/a)$", re.I)
# birthplace codes: Malaysian states 01 to 16 and 21 to 59, and abroad 60 to 93, 98, 99, 82
_PLACES = set(range(1, 17)) | set(range(21, 60)) | set(range(60, 94)) | {98, 99}


def _luhn(digits: str) -> bool:
    total = 0
    for i, c in enumerate(reversed(digits)):
        n = int(c)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def _is_ic(m: re.Match) -> bool:
    yy, mm, dd, pb = (int(m.group(i)) for i in range(1, 5))
    if pb not in _PLACES:
        return False
    if "-" not in m.group(0) and not (yy <= date.today().year % 100 or yy >= 30):
        return False
    for century in (2000, 1900):
        try:
            if date(century + yy, mm, dd) <= date.today():
                return True
        except ValueError:
            continue
    return False


def _is_value(v: str, quoted: bool) -> bool:
    v = v.rstrip(".,;)")
    if len(v) < 4 or _PLAIN.match(v):
        # quoted words are values even without a digit ("letmein")
        return quoted and len(v) >= 6 and " " not in v and not _PLAIN.match(v)
    return quoted and " " not in v or any(c.isdigit() for c in v) or any(c in "!@#$%^&*" for c in v)


def mask(text: str) -> Tuple[str, List[str]]:
    """(masked text, kinds of secret found)"""
    if not text:
        return text, []
    kinds: List[str] = []

    def put(kind: str) -> str:
        kinds.append(kind)
        return f"[masked {kind}]"

    text = _KEY_BLOCK.sub(lambda m: put("private key"), text)
    text = _TOKENS.sub(lambda m: put("token"), text)
    text = _URL_CRED.sub(lambda m: m.group("pre") + put("password"), text)
    text = _CISCO.sub(lambda m: m.group("pre") + (m.group("v") if m.group("v").startswith("[masked") else put("password")), text)

    def pair(m: re.Match) -> str:
        quoted = m.group("qv") is not None
        v = m.group("qv") if quoted else m.group("v")
        if v.startswith("[masked") or not _is_value(v, quoted):
            return m.group(0)
        q = m.group("q") or ""
        tail = "" if quoted else v[len(v.rstrip(".,;)")):]
        return m.group("label") + m.group("sep") + q + put("password" if "key" not in m.group("label").lower() and "token" not in m.group("label").lower() else "token") + q + tail

    text = _PAIR.sub(pair, text)
    text = _IC.sub(lambda m: put("IC number") if _is_ic(m) else m.group(0), text)

    def card(m: re.Match) -> str:
        d = re.sub(r"\D", "", m.group(0))
        if 13 <= len(d) <= 19 and d[0] in "3456" and len(set(d)) > 1 and _luhn(d):
            return put("card number")
        return m.group(0)

    return _CARD.sub(card, text), kinds
