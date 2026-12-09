"""
House style for everything Fortis shows a user: plain text, no emoji, no
em dashes.

Why it is enforced in code and not only asked for in the prompt: the local
models use em dashes and emoji freely, and a decorative pictograph can
replace a word a screen reader would have read ("[warning sign] Identifier
check" is announced as a symbol name, or not at all). Plain punctuation reads
the same on every screen reader, terminal and exported report.

tidy() is deterministic and cheap. It only rewrites:
- em dash, horizontal bar and figure dash, to ", " or " - " (a spaced dash
  between words becomes a comma pause; a dash between digits a hyphen);
- pictographic emoji and their variation selectors / joiners, removed;
- check marks and warning signs used as icons, replaced by words.
Code spans and fenced code blocks are left untouched.
"""
from __future__ import annotations

import os
import re

ENABLED = os.getenv("FORTIS_PLAIN_TEXT", "1") != "0"

_EMOJI = re.compile(
    "["
    "\U0001F000-\U0001FAFF"   # pictographs, symbols, emoticons, transport, supplemental
    "\U00002600-\U000026FF"   # miscellaneous symbols (warning sign, etc.)
    "\U00002700-\U000027BF"   # dingbats (check marks, crosses)
    "\U0001F1E6-\U0001F1FF"   # regional indicators (flags)
    "\u2B50\u2B55\u231A\u231B\u23E9-\u23FA"
    "]\uFE0F?|[\uFE0F\u200D\u20E3]"
)
# icons the codebase or a model uses for meaning: keep the meaning as words
_ICON_WORDS = {"\u2705": "Verified:", "\u2714": "Yes", "\u2713": "Yes", "\u274C": "No", "\u2716": "No",
               "\u26A0": "Warning:", "\U0001F6E1": "Security notice:"}
_SPACED_DASH = re.compile(r"[ \t]*[\u2014\u2015][ \t]*")
_CODE = re.compile(r"```.*?```|`[^`\n]*`", re.S)


def _tidy_prose(s: str) -> str:
    for icon, word in _ICON_WORDS.items():
        s = re.sub(re.escape(icon) + "\uFE0F?", word, s)
    # drop the emoji with the space before it: "high [fire]." -> "high."
    s = re.sub(r"[ \t]?(?:" + _EMOJI.pattern + ")", "", s)

    def dash(m: re.Match) -> str:
        a, b = m.string[max(0, m.start() - 1):m.start()], m.string[m.end():m.end() + 1]
        if a.isdigit() and b.isdigit():
            return "-"
        if not b or b == "\n":
            return ""
        return ", " if (a.isalnum() or a in ")*_\"'") and (b.isalnum() or b in "(*_\"'") else " - "

    s = _SPACED_DASH.sub(dash, s)
    s = s.replace("\u2012", "-")  # figure dash
    # collapse runs inside a line only: leading indentation is Markdown
    # structure (a nested list item), and flattening it un-nests the list
    return re.sub(r"(?<=\S)[ \t]{2,}", " ", s)


def tidy(text: str) -> str:
    """Plain-text house style for one complete piece of text."""
    if not ENABLED or not text:
        return text
    out, pos = [], 0
    for m in _CODE.finditer(text):
        out.append(_tidy_prose(text[pos:m.start()]))
        out.append(m.group(0))
        pos = m.end()
    out.append(_tidy_prose(text[pos:]))
    return "".join(out)


def tidy_obj(obj):
    """tidy() applied to every string in a JSON-like structure (reports)."""
    if isinstance(obj, str):
        return tidy(obj)
    if isinstance(obj, list):
        return [tidy_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: tidy_obj(v) for k, v in obj.items()}
    return obj


class StreamTidy:
    """tidy() for a token stream: holds back a short tail so a dash or an
    emoji sequence split across tokens is rewritten as a whole, and never
    touches text inside a code fence."""

    HOLD = 4

    def __init__(self):
        self.buf = ""
        self.last = ""

    def _emit(self, out: str) -> str:
        # a removed emoji at a chunk boundary must not leave a double space
        if out.startswith(" ") and self.last == " ":
            out = out.lstrip(" ")
        if out:
            self.last = out[-1]
        return out

    def feed(self, token: str) -> str:
        if not ENABLED:
            return token
        self.buf += token
        if self.buf.count("```") % 2 == 1:   # inside a fence: release as is
            out, self.buf = self.buf, ""
            return self._emit(out)
        cut = max(0, len(self.buf) - self.HOLD)
        while cut and (self.buf[cut - 1] in " \t\u2014\u2015\u200D\uFE0F" or 0xD800 <= ord(self.buf[cut - 1]) <= 0xDFFF):
            cut -= 1
        out, self.buf = self.buf[:cut], self.buf[cut:]
        return self._emit(tidy(out))

    def finish(self) -> str:
        out, self.buf = self.buf, ""
        return self._emit(tidy(out))
