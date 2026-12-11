"""
Threat-report ingestion: one indicator list from whatever the analyst was sent.

    STIX 2.x bundle or TAXII envelope   ISACs, NACSA and vendor feeds
    MISP event (JSON)                   national CERT sharing communities
    anything else                       an advisory as text, PDF, image ...

Parsed by code, as untrusted input: sizes are capped, unknown objects are
ignored, and nothing in a feed is executed or followed. What a feed says it
no longer stands behind is left out and counted, not silently dropped:
revoked or expired STIX indicators, and MISP attributes not flagged for
detection (to_ids false).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from .ioc import extract_iocs, refang

MAX_OBJECTS = 20_000
HUNTABLE = ("ipv4", "ipv6", "domain", "url", "email", "md5", "sha1", "sha256")

# A domain on this list is context (a reference link, a shared platform), not
# an attacker's property. Hunting it would match ordinary browsing.
BENIGN_DOMAINS = frozenset("""
cisa.gov nist.gov mitre.org first.org us-cert.gov cve.org mycert.org.my cybersecurity.my nacsa.gov.my bnm.gov.my
microsoft.com live.com office.com office365.com sharepoint.com windows.net github.com githubusercontent.com
google.com googleapis.com drive.google.com docs.google.com gmail.com dropbox.com discord.com discordapp.com
telegram.org t.me pastebin.com bit.ly tinyurl.com amazonaws.com cloudfront.net cloudflare.com virustotal.com
any.run abuse.ch paloaltonetworks.com fortinet.com cisco.com citrix.com vmware.com ivanti.com connectwise.com
""".split())


@dataclass
class Indicator:
    type: str
    value: str
    source: str = ""        # "advisory text" | "STIX indicator--..." | "MISP attribute"
    note: str = ""


@dataclass
class IndicatorSet:
    title: str
    format: str                                  # stix | misp | text
    indicators: List[Indicator] = field(default_factory=list)
    skipped: Dict[str, int] = field(default_factory=dict)
    techniques: List[str] = field(default_factory=list)

    def add(self, ind: Indicator) -> None:
        if not any(i.type == ind.type and i.value == ind.value for i in self.indicators):
            self.indicators.append(ind)

    def skip(self, why: str) -> None:
        self.skipped[why] = self.skipped.get(why, 0) + 1


def benign_domain(host: str) -> bool:
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in BENIGN_DOMAINS)


def _host(url: str) -> str:
    h = re.sub(r"^[a-z]+://", "", url, flags=re.I).split("/", 1)[0].split("?", 1)[0].rsplit("@", 1)[-1]
    return h.split(":", 1)[0].lower()


# ---- STIX 2.x -----------------------------------------------------------------

_STIX_CMP = re.compile(r"([a-z0-9-]+):([A-Za-z0-9_.'\-]+)\s*=\s*'((?:\\.|[^'\\])*)'")
_STIX_TYPES = {"ipv4-addr": "ipv4", "ipv6-addr": "ipv6", "domain-name": "domain", "url": "url", "email-addr": "email",
               "email-message": "email"}


def _stix_value(obj: str, path: str, value: str) -> Optional[Tuple[str, str]]:
    value = re.sub(r"\\(.)", r"\1", value)
    if obj == "file" and "hash" in path.lower():
        kind = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(value))
        return (kind, value.lower()) if kind else None
    if obj in _STIX_TYPES and path.split(".")[-1] in ("value", "from_ref"):
        return _STIX_TYPES[obj], value
    return None


def _parse_date(s: str) -> Optional[datetime]:
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def from_stix(data: Dict, now: Optional[datetime] = None) -> IndicatorSet:
    now = now or datetime.now(timezone.utc)
    objs = [o for o in (data.get("objects") or [])[:MAX_OBJECTS] if isinstance(o, dict)]
    report = next((o for o in objs if o.get("type") in ("report", "grouping")), None)
    out = IndicatorSet((report or {}).get("name") or "STIX bundle", "stix")
    for o in objs:
        kind = o.get("type")
        if kind == "attack-pattern":
            for ref in o.get("external_references") or []:
                if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    out.techniques.append(str(ref["external_id"]))
        if kind != "indicator":
            continue
        if o.get("revoked"):
            out.skip("revoked by the feed")
            continue
        until = _parse_date(o.get("valid_until")) if o.get("valid_until") else None
        if until and until < now:
            out.skip("expired (valid_until has passed)")
            continue
        if o.get("pattern_type", "stix") != "stix":
            out.skip(f"pattern type {o.get('pattern_type')} not supported")
            continue
        found = [_stix_value(*m.groups()) for m in _STIX_CMP.finditer(str(o.get("pattern", "")))]
        found = [f for f in found if f]
        if not found:
            out.skip("STIX pattern with no supported value")
        for typ, val in found:
            out.add(Indicator(typ, val, str(o.get("id", "STIX"))))
    return out


# ---- MISP -----------------------------------------------------------------------

_MISP_TYPES = {"ip-src": "ipv4", "ip-dst": "ipv4", "domain": "domain", "hostname": "domain", "url": "url", "uri": "url",
               "link": None, "email-src": "email", "email-dst": "email", "email": "email",
               "md5": "md5", "sha1": "sha1", "sha256": "sha256"}


def _misp_parts(typ: str, value: str) -> List[Tuple[str, str]]:
    """MISP composite types carry two values: domain|ip, filename|sha256, ip-dst|port."""
    if "|" in typ:
        out = []
        for t, v in zip(typ.split("|"), value.split("|")):
            t = {"ip": "ip-dst"}.get(t, t)
            if t in _MISP_TYPES:
                out += _misp_parts(t, v)
        return out
    kind = _MISP_TYPES.get(typ)
    if not kind:
        return []
    if kind == "ipv4" and ":" in value:
        kind = "ipv6"
    return [(kind, value.strip())]


def from_misp(event: Dict) -> IndicatorSet:
    out = IndicatorSet(str(event.get("info") or "MISP event"), "misp")
    attrs = list(event.get("Attribute") or [])
    for o in event.get("Object") or []:
        attrs += (o or {}).get("Attribute") or []
    for a in attrs[:MAX_OBJECTS]:
        if not isinstance(a, dict):
            continue
        parts = _misp_parts(str(a.get("type", "")), str(a.get("value", "")))
        if not parts:
            continue
        if a.get("deleted"):
            out.skip("deleted in MISP")
        elif a.get("to_ids") is False:
            out.skip("not flagged for detection in MISP (to_ids false)")
        else:
            for typ, val in parts:
                out.add(Indicator(typ, val, "MISP attribute"))
    for tag in event.get("Tag") or []:
        out.techniques += re.findall(r"\bT\d{4}(?:\.\d{3})?\b", str((tag or {}).get("name", "")))
    return out


# ---- entry point ------------------------------------------------------------------

def load(text: str, *, title: str = "", now: Optional[datetime] = None) -> IndicatorSet:
    """Detects the format and returns the indicators worth hunting for."""
    data = None
    s = (text or "").lstrip("﻿ \r\n\t")
    if s[:1] in "{[":
        try:
            data = json.loads(s)
        except ValueError:
            data = None
    if isinstance(data, list) and data and isinstance(data[0], dict):
        data = data[0]
    if isinstance(data, dict) and isinstance(data.get("response"), list) and data["response"]:
        data = data["response"][0]                       # MISP REST search result
    if isinstance(data, dict) and isinstance(data.get("Event"), dict):
        out = from_misp(data["Event"])
    elif isinstance(data, dict) and isinstance(data.get("objects"), list):
        out = from_stix(data, now)                       # bundle, or TAXII 2.1 envelope
    else:
        out = IndicatorSet(title or "Advisory", "text")
        for i in extract_iocs(text or ""):
            if i.type == "attack_technique":
                out.techniques.append(i.value)
            elif i.type in HUNTABLE:
                out.add(Indicator(i.type, i.value, "advisory text", ", ".join(i.notes)))
    return _screen(out)


def _screen(s: IndicatorSet) -> IndicatorSet:
    """Keeps what is safe and useful to hunt; counts what is left out."""
    keep: List[Indicator] = []
    for i in s.indicators:
        i.value = refang(i.value).strip()
        if i.type in ("domain", "email", "md5", "sha1", "sha256"):
            i.value = i.value.lower().rstrip(".")
        if i.type == "ipv4":
            import ipaddress
            try:
                ip = ipaddress.IPv4Address(i.value)
            except ValueError:
                s.skip("not a valid IPv4 address")
                continue
            doc = any(ip in ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
            if not doc and (ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast):
                s.skip("internal or reserved address")
                continue
        if i.type == "domain" and benign_domain(i.value):
            s.skip("well-known site (reference or shared platform)")
            continue
        if i.type == "url" and benign_domain(_host(i.value)):
            # the exact link can still be malicious on a shared platform, a
            # reference to a government or vendor page is not
            if re.sub(r"^[a-z]+://[^/]+/?", "", i.value, flags=re.I) == "":
                s.skip("well-known site (reference or shared platform)")
                continue
        keep.append(i)
    # an HTTPS proxy or DNS log shows only the host of a URL, never its path,
    # so a feed that lists the URL alone would otherwise never be sighted
    for u in [k for k in keep if k.type == "url"]:
        host = _host(u.value)
        kind = "ipv4" if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host) else "domain"
        if "." in host and not benign_domain(host) and not any(k.type == kind and k.value == host for k in keep):
            keep.append(Indicator(kind, host, u.source, "host of a listed URL"))
    s.indicators = keep
    s.techniques = sorted(set(s.techniques))
    return s
