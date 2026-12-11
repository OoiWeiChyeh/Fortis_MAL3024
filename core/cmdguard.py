"""
Disruptive-command warning.

An advisor that writes commands will sooner or later write one that stops a
production system or destroys the evidence an investigation needs. Code, not
the model, scans the commands in a reply and says what they would do. It
warns; it never removes a command, because sometimes it is the right one.
"""
from __future__ import annotations

import re
from typing import List

_FENCE = re.compile(r"```[^\n]*\n(.*?)(?:```|\Z)", re.S)
_INLINE = re.compile(r"`([^`\n]{4,200})`")

RULES = [(re.compile(p, re.I), what) for p, what in (
    (r"\brm\s+(?:-\w*[rf]\w*\s+)+", "deletes files without asking"),
    (r"\b(?:Remove-Item|ri|rd|rmdir|del)\b[^\n]*(?:-Recurse|/s\b)", "deletes files without asking"),
    (r"\b(?:mkfs(?:\.\w+)?|diskpart)\b|\bformat\s+[a-z]:|\bdd\s+[^\n]*of=/dev/", "erases a disk"),
    (r"(?<!no )(?<![\w-])\b(?:shutdown|reboot|halt|poweroff|Restart-Computer|Stop-Computer)\b|^\s*reload\b", "stops or restarts a system"),
    (r"\biptables\s+(?:-F|--flush)|\bnft\s+flush|\bufw\s+disable|netsh\s+advfirewall\s+set\s+\w+\s+state\s+off|"
     r"Set-NetFirewallProfile[^\n]*-Enabled\s+\$?false|systemctl\s+(?:stop|disable)\s+firewalld", "turns the firewall off"),
    (r"\b(?:wevtutil\s+(?:cl|clear-log)|Clear-EventLog|history\s+-c)\b|>\s*/var/log/|\bshred\b", "destroys log evidence"),
    (r"\bvssadmin\s+delete\s+shadows|\bwmic\s+shadowcopy\s+delete", "deletes backups"),
    (r"\b(?:DROP\s+(?:TABLE|DATABASE)|TRUNCATE\s+TABLE)\b|\bDELETE\s+FROM\s+\w+\s*;", "deletes database data"),
    (r"\b(?:Disable|Remove)-ADUser\b|\bnet\s+user\s+\S+\s+/(?:delete|active:no)|\buserdel\b", "removes user accounts"),
    (r"\bkubectl\s+delete\b|\bterraform\s+destroy\b|\baws\s+\S+\s+(?:delete|terminate)-", "deletes cloud resources"),
    (r"\bchmod\s+(?:-R\s+)?777\b|Set-MpPreference[^\n]*DisableRealtimeMonitoring\s+\$?true|\bsetenforce\s+0\b", "weakens protection"),
    (r"^\s*(?:interface\s+\S+[^\n]*\n\s*shutdown|no\s+(?:ip\s+route|router|access-list))\b", "takes part of the network down"),
)]


def findings(reply: str) -> List[str]:
    code = _FENCE.findall(reply or "") + _INLINE.findall(_FENCE.sub("", reply or ""))
    out: List[str] = []
    for c in code:
        for pat, what in RULES:
            m = pat.search(c) or re.search(pat.pattern, c, re.I | re.M)
            if m:
                line = f"`{' '.join(m.group(0).split())[:60]}` {what}"
                if line not in out:
                    out.append(line)
    return out


def note(reply: str, live: bool = True) -> str:
    hits = findings(reply)
    if not hits:
        return ""
    where = "This engagement is **live client data**." if live else "Try these in the lab first."
    return ("\n\n---\n**Before you run this:** " + "; ".join(hits[:4]) + f". {where} Get the change approved, take a backup, "
            "and keep the logs as evidence.")
