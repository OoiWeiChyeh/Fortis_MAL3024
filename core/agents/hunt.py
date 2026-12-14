"""
Indicator hunt: are we already affected?

Triage answers "do we run the affected product?". The next question in every
SOC is "has it reached us?", and the default platform could not answer it:
retrieval shows the model six excerpts, so in a log of thousands of lines it
almost never sees the one that matters, and then answers as if it had looked
(eval/hunt_bench.py measures this). A hunt is a search, so code does it:
every line of every log uploaded to the engagement is read and compared with
every indicator.

Matching is by token, not substring: 198.51.100.7 is not found inside
198.51.100.77, evil.top is not found inside notevil.top, and sub.evil.top
does count as evil.top. Each line costs the same however long the indicator
list is.

What a sighting means decides the priority, and the rule is fixed:

    P1  an indicator was contacted and not blocked
    P2  an indicator was seen, and the log does not say what happened
    P3  every sighting was blocked

A clean hunt is reported as "not seen in these logs, for these dates",
never as "not affected": absence from the logs supplied is not evidence of
absence. The report therefore always states what was searched.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote

from ..intel.feeds import Indicator, IndicatorSet
from ..intel.ioc import defang

LOG_TZ = timezone(timedelta(hours=float(os.getenv("FORTIS_LOG_TZ", "8") or 8)))  # Malaysia
MAX_LINE = 20_000
MAX_SIGHTINGS = 2_000
LOG_EXTENSIONS = (".log", ".txt", ".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".cef", ".leef", ".evt", ".syslog")

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
_HASH = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])")
_HOST = re.compile(r"(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{1,62}(?![A-Za-z0-9_-])")
_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}")
_URL = re.compile(r"(?:https?|ftp)://[^\s\"'<>,;|]+", re.I)
# bounded: a DNS name has at most 127 labels of 63 characters, and an unbounded
# repeat made a crafted line of "(1)a(1)a..." take over a second
_WIN_DNS = re.compile(r"(?<!\))(?:\(\d{1,2}\)[A-Za-z0-9_-]{1,63}){1,16}\(0\)")         # (3)www(4)evil(3)top(0)

_BLOCK = re.compile(r"\b(den(?:y|ied)|block(?:ed)?|drop(?:ped)?|reject(?:ed)?|TCP_DENIED|NXDOMAIN|sinkholed?|quarantined?|"
                    r"prevented|refused|reset-both)\b"
                    r"|\t(?:REJ|S0)(?:\t|$)"                      # Zeek conn_state: refused, no answer
                    r"|\s40[13] \d+ \d+ \d+$", re.I)            # IIS W3C status 401, 403
_ALLOW = re.compile(r"\b(allow(?:ed)?|accept(?:ed)?|permit(?:ted)?|TCP_(?:MISS|HIT|TUNNEL)\w*|delivered|status=sent|"
                    r"executed|connected|established|NOERROR|Process Create)\b"
                    r"|\tSF(?:\t|$)"                             # Zeek: normal, completed connection
                    r"|\s(?:200|30[1-8]) \d+ \d+ \d+$", re.I)   # IIS W3C


# ---- time -----------------------------------------------------------------------

_MONTHS = {m: i for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split(), 1)}
_ISO = re.compile(r"(20\d\d)[-/](\d\d)[-/](\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,]\d+)?\s*(Z|[+-]\d\d:?\d\d)?")
_APACHE = re.compile(r"(\d\d)/([A-Z][a-z]{2})/(20\d\d):(\d\d):(\d\d):(\d\d)(?:\s*([+-]\d{4}))?")
_FORTI = re.compile(r"date=(20\d\d)-(\d\d)-(\d\d)\s+time=(\d\d):(\d\d):(\d\d)")
_SYSLOG = re.compile(r"\b([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\b")
_USDATE = re.compile(r"\b(\d{1,2})/(\d{1,2})/(20\d\d)\s+(\d{1,2}):(\d\d):(\d\d)(?:\s*([AP]M))?")
_EPOCH = re.compile(r"^\W{0,3}(?:\w+=)?(1[6-9]\d{8})(?:\.\d{1,6})?(?![\d.])")   # only where a timestamp goes: ids look like one


def _tz(s: Optional[str]):
    if not s:
        return LOG_TZ
    if s.upper() == "Z":
        return timezone.utc
    s = s.replace(":", "")
    return timezone((1 if s[0] == "+" else -1) * timedelta(hours=int(s[1:3]), minutes=int(s[3:5])))


def parse_time(line: str, year: Optional[int] = None) -> Optional[datetime]:
    """Timestamp of a log line, in the log time zone (Malaysia unless set by
    FORTIS_LOG_TZ). A line without a zone is taken to be local time; an epoch
    is UTC."""
    head = line[:400]
    try:
        m = _FORTI.search(head)
        if m:
            return datetime(*map(int, m.groups()), tzinfo=LOG_TZ)
        m = _ISO.search(head)
        if m:
            return datetime(*map(int, m.groups()[:6]), tzinfo=_tz(m.group(7))).astimezone(LOG_TZ)
        m = _APACHE.search(head)
        if m and m.group(2).lower() in _MONTHS:
            return datetime(int(m.group(3)), _MONTHS[m.group(2).lower()], int(m.group(1)), int(m.group(4)), int(m.group(5)),
                            int(m.group(6)), tzinfo=_tz(m.group(7))).astimezone(LOG_TZ)
        m = _USDATE.search(head)
        if m:
            h = int(m.group(4)) % 12 + (12 if m.group(7) == "PM" else 0) if m.group(7) else int(m.group(4))
            return datetime(int(m.group(3)), int(m.group(1)), int(m.group(2)), h, int(m.group(5)), int(m.group(6)), tzinfo=LOG_TZ)
        m = _EPOCH.search(head)
        if m:
            return datetime.fromtimestamp(int(m.group(1)), LOG_TZ)
        m = _SYSLOG.search(head)
        if m and m.group(1).lower() in _MONTHS:
            now = datetime.now(LOG_TZ)
            t = datetime(year or now.year, _MONTHS[m.group(1).lower()], int(m.group(2)), *map(int, m.groups()[2:]), tzinfo=LOG_TZ)
            # syslog has no year: a December line read in January is last year's
            return t.replace(year=t.year - 1) if not year and t > now + timedelta(days=2) else t
    except (ValueError, OverflowError, OSError):
        return None
    return None


def looks_like_log(text: str, sample: int = 200) -> bool:
    """At least five lines, and most of them carry a timestamp. Keeps
    policies, advisories and inventories out of the hunt."""
    lines = [l for l in text.splitlines()[:sample * 2] if l.strip()][:sample]
    return len(lines) >= 5 and sum(parse_time(l) is not None for l in lines) / len(lines) >= 0.5


# ---- matching -------------------------------------------------------------------

@dataclass
class Sighting:
    indicator: str
    type: str
    file: str
    line: int
    when: Optional[str]
    outcome: str            # "blocked" | "not blocked" | "unknown"
    hosts: List[str]
    text: str


@dataclass
class HuntReport:
    title: str
    source_format: str
    indicators: int
    skipped: Dict[str, int]
    files: List[Dict] = field(default_factory=list)      # name, lines, first, last
    sightings: List[Sighting] = field(default_factory=list)
    truncated: bool = False
    priority: str = ""
    techniques: List[str] = field(default_factory=list)

    @property
    def matched(self) -> List[str]:
        return sorted({s.indicator for s in self.sightings})

    @property
    def hosts(self) -> List[str]:
        """The host to look at first comes first: one that got through."""
        rank = {"not blocked": 0, "unknown": 1, "blocked": 2}
        best: Dict[str, int] = {}
        for s in self.sightings:
            for h in s.hosts:
                best[h] = min(best.get(h, 9), rank[s.outcome])
        return sorted(best, key=lambda h: (best[h], h))

    def to_dict(self) -> Dict:
        return {"title": self.title, "source_format": self.source_format, "indicators": self.indicators,
                "skipped": self.skipped, "files": self.files, "matched": self.matched, "hosts": self.hosts,
                "priority": self.priority, "truncated": self.truncated,
                "sightings": [vars(s) for s in self.sightings]}


def _url_key(url: str) -> str:
    """Scheme, case of the host, default ports and a trailing slash do not
    change what was visited."""
    u = re.sub(r"^[a-z]+://", "", url.strip(), flags=re.I).rstrip("/.,)")
    host, slash, path = u.partition("/")
    return re.sub(r":(80|443)$", "", host.lower()) + slash + path


class Matcher:
    def __init__(self, indicators: Iterable[Indicator]):
        self.exact: Dict[str, Dict[str, str]] = {k: {} for k in ("ipv4", "ipv6", "hash", "domain", "email", "url")}
        for i in indicators:
            if i.type in ("md5", "sha1", "sha256"):
                self.exact["hash"][i.value.lower()] = i.value
            elif i.type == "url":
                self.exact["url"][_url_key(i.value)] = i.value
            elif i.type == "ipv6":
                try:
                    self.exact["ipv6"][ipaddress.IPv6Address(i.value).compressed] = i.value
                except ValueError:
                    pass
            elif i.type in self.exact:
                self.exact[i.type][i.value.lower()] = i.value

    def line(self, line: str) -> List[Tuple[str, str]]:
        """(type, indicator) pairs sighted on one line. A line that shows the
        full URL indicator does not also report its bare domain."""
        out: List[Tuple[str, str]] = []
        ex = self.exact
        if "%" in line:       # a link carried inside another link (?u=https%3A%2F%2Fevil.top)
            line = line + " " + unquote(line)
        if ex["ipv4"]:
            out += [("ipv4", ex["ipv4"][m]) for m in _IPV4.findall(line) if m in ex["ipv4"]]
        if ex["ipv6"] and line.count(":") > 1:
            for m in _IPV6.findall(line):
                try:
                    v = ipaddress.IPv6Address(m).compressed
                except ValueError:
                    continue
                if v in ex["ipv6"]:
                    out.append(("ipv6", ex["ipv6"][v]))
        if ex["hash"]:
            out += [("hash", ex["hash"][m.lower()]) for m in _HASH.findall(line) if m.lower() in ex["hash"]]
        urls_hit = set()
        if ex["url"]:
            for m in _URL.findall(line):
                key = _url_key(m)
                hit = ex["url"].get(key) or ex["url"].get(key.split("?", 1)[0])
                if hit:
                    out.append(("url", hit))
                    urls_hit.add(_url_key(hit).split("/", 1)[0].split(":", 1)[0])
        if ex["email"]:
            out += [("email", ex["email"][m.lower()]) for m in _EMAIL.findall(line) if m.lower() in ex["email"]]
        if ex["domain"]:
            hosts = [m.lower().rstrip(".") for m in _HOST.findall(line)]
            hosts += [".".join(re.findall(r"\(\d{1,2}\)([A-Za-z0-9_-]+)", m)).lower() for m in _WIN_DNS.findall(line)]
            for h in hosts:
                labels = h.split(".")
                for n in range(len(labels) - 1):
                    parent = ".".join(labels[n:])
                    if parent in ex["domain"]:
                        if parent not in urls_hit and h not in urls_hit:
                            out.append(("domain", ex["domain"][parent]))
                        break
        return list(dict.fromkeys(out))


def outcome_of(line: str) -> str:
    b, a = bool(_BLOCK.search(line)), bool(_ALLOW.search(line))
    return "blocked" if b and not a else "not blocked" if a and not b else "unknown"


def _hosts_on(line: str, known: Dict[str, str]) -> List[str]:
    out = []
    for m in _IPV4.findall(line):
        try:
            ip = ipaddress.IPv4Address(m)
        except ValueError:
            continue
        if ip in _RFC1918[0] or ip in _RFC1918[1] or ip in _RFC1918[2]:
            out.append(m)
    low = line.lower()
    if out:
        return list(dict.fromkeys(out))[:4]
    # by name only when no internal address is shown: a firewall or proxy puts
    # its own name on every line it writes, and it is not the affected host
    out += [name for key, name in known.items() if re.search(r"(?<![\w-])" + re.escape(key) + r"(?![\w-])", low)]
    return list(dict.fromkeys(out))[:4]


_RFC1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def hunt_lines(matcher: Matcher, name: str, lines: Iterable[str], known_hosts: Dict[str, str] = None) -> Tuple[List[Sighting], Dict]:
    found: List[Sighting] = []
    first = last = None
    n = 0
    for n, raw in enumerate(lines, 1):
        line = raw.rstrip("\r\n")[:MAX_LINE]
        hits = matcher.line(line)
        when = parse_time(line)
        if when:
            first = min(first, when) if first else when
            last = max(last, when) if last else when
        if not hits or len(found) >= MAX_SIGHTINGS:
            continue
        hosts = _hosts_on(line, known_hosts or {})
        for typ, ind in hits:
            found.append(Sighting(ind, typ, name, n, when.isoformat(sep=" ") if when else None, outcome_of(line), hosts, line.strip()[:300]))
    return found, {"name": name, "lines": n, "first": first.isoformat(sep=" ") if first else "", "last": last.isoformat(sep=" ") if last else ""}


def priority_of(sightings: List[Sighting]) -> str:
    if not sightings:
        return ""
    outcomes = {s.outcome for s in sightings}
    return "P1" if "not blocked" in outcomes else "P2" if "unknown" in outcomes else "P3"


def hunt(ind: IndicatorSet, logs: List[Tuple[str, Iterable[str]]], known_hosts: Dict[str, str] = None) -> HuntReport:
    r = HuntReport(ind.title, ind.format, len(ind.indicators), dict(ind.skipped), techniques=list(ind.techniques))
    m = Matcher(ind.indicators)
    for name, lines in logs:
        found, meta = hunt_lines(m, name, lines, known_hosts)
        r.sightings += found
        r.files.append(meta)
    r.truncated = any(sum(s.file == f["name"] for s in r.sightings) >= MAX_SIGHTINGS for f in r.files)
    r.sightings.sort(key=lambda s: (s.when or "9", s.file, s.line))
    r.priority = priority_of(r.sightings)
    return r


# ---- engagement wiring --------------------------------------------------------------

def engagement_logs(engagement_id: str, exclude: str = "") -> List[Tuple[str, List[str]]]:
    """Uploaded files of this engagement that look like logs."""
    from .. import vectorstore
    from ..uploads import raw_upload

    out = []
    for name in vectorstore.list_engagement_files(engagement_id):
        if name == exclude or not name.lower().endswith(LOG_EXTENSIONS):
            continue
        path = raw_upload(engagement_id, name)
        if not path:
            continue
        try:
            with open(path, encoding="utf-8-sig", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        if looks_like_log(text):
            out.append((name, text.splitlines()))
    return out


def run_hunt(engagement_id: str, text: str, *, title: str = "", exclude: str = "", save: bool = True) -> Tuple[HuntReport, Dict]:
    """Hunts one engagement's logs. Returns (report, {"markdown", "alert_id", "links"})."""
    from .. import store
    from ..intel import feeds
    from ..routers.intel import engagement_inventory
    from ..textstyle import tidy

    ind = feeds.load(text, title=title)
    if ind.format == "text" and len(text) > 200:
        from .triage import advisory_title
        ind.title = advisory_title(text)
    known = {a.name.lower(): a.name for a in engagement_inventory(engagement_id) if len(a.name) > 3}
    r = hunt(ind, engagement_logs(engagement_id, exclude), known)
    links: Dict[str, str] = {}
    alert_id = None
    if r.sightings and save:
        links = _write(engagement_id, r)
        t = alert_text(r)
        same = [a for a in store.list_alerts(engagement_id, "open") if a["title"] == tidy(t["title"])[:300] and a["links"] == links]
        alert_id = same[0]["id"] if same else store.add_alert(engagement_id, tidy(t["title"]), r.priority, tidy(t["why"]), tidy(t["next_step"]), links)
    return r, {"markdown": tidy(render(r, links)), "alert_id": alert_id, "links": links}


def _write(engagement_id: str, r: HuntReport) -> Dict[str, str]:
    import hashlib
    from ..config import settings
    from ..intel import exports
    from ..textstyle import tidy

    key = hashlib.sha256((engagement_id + r.title + "".join(f"{s.file}{s.line}{s.indicator}" for s in r.sightings)).encode()).hexdigest()[:8]
    slug = re.sub(r"[^a-z0-9]+", "-", r.title.lower()).strip("-")[:40] or "hunt"
    base = f"hunt-{slug}-{key}"
    files = {"Hunt report (.md)": (f"{base}.md", tidy(render(r, {}))),
             "Sightings (STIX 2.1)": (f"{base}.stix.json", exports.dumps(sightings_bundle(r)))}
    links = {}
    for label, (name, content) in files.items():
        with open(os.path.join(settings.report_dir, name), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        links[label] = f"/report/download/{name}"
    return links


def sightings_bundle(r: HuntReport) -> Dict:
    """The hunt result as STIX 2.1 Sighting objects, so it can be shared back
    to the community the indicators came from (NACSA, an ISAC, MISP)."""
    from ..intel import exports

    kinds = {"hash": {32: "md5", 40: "sha1", 64: "sha256"}}
    iocs = []
    for ind in r.matched:
        typ = next(s.type for s in r.sightings if s.indicator == ind)
        iocs.append({"type": kinds["hash"][len(ind)] if typ == "hash" else typ, "value": ind})
    bundle = exports.stix_bundle(f"Hunt: {r.title}", iocs, [], [], "")
    by_pattern = {o["pattern"]: o["id"] for o in bundle["objects"] if o["type"] == "indicator"}
    created_by = next((o["id"] for o in bundle["objects"] if o["type"] == "identity"), None)
    now = exports._ts()
    for ioc in iocs:
        sid = next((i for p, i in by_pattern.items() if ioc["value"].lower() in p.lower()), None)
        if not sid:
            continue
        mine = [s for s in r.sightings if s.indicator == ioc["value"]]
        times = sorted(datetime.fromisoformat(s.when).astimezone(timezone.utc) for s in mine if s.when)
        obj = {"type": "sighting", "spec_version": "2.1", "id": exports._id("sighting", r.title + ioc["value"]),
               "created": now, "modified": now, "sighting_of_ref": sid, "count": len(mine)}
        if created_by:
            obj["created_by_ref"] = created_by
        if times:
            obj["first_seen"], obj["last_seen"] = exports._ts(times[0]), exports._ts(times[-1])
            if times[0] == times[-1]:
                obj.pop("last_seen")
        bundle["objects"].append(obj)
    return bundle


def _d(s: Sighting) -> str:
    return defang(s.indicator, s.type)


def alert_text(r: HuntReport) -> Dict[str, str]:
    n, hosts = len(r.matched), r.hosts
    where = f" on {', '.join(hosts[:3])}" + (f" and {len(hosts) - 3} more" if len(hosts) > 3 else "") if hosts else ""
    seen = f"{n} indicator{'s' if n != 1 else ''} from this report appear{'s' if n == 1 else ''} in your logs{where}"
    if r.priority == "P1":
        why = f"{seen}, and at least one connection was not blocked. This may already be an incident."
        nxt = (f"Isolate {hosts[0] if hosts else 'the affected host'} and open an incident. If it is confirmed, the legal reporting "
               "deadlines run from discovery (NACSA 6 hours for critical infrastructure, PDP Commissioner 72 hours for personal data).")
    elif r.priority == "P2":
        why = f"{seen}. The logs do not say whether the connection succeeded."
        nxt = f"Check whether {hosts[0] if hosts else 'the host in the log'} completed the connection, then block the indicators."
    else:
        why = f"{seen}, and every attempt was blocked."
        nxt = f"Find out why {hosts[0] if hosts else 'the host'} tried to connect. Something on it made the attempt."
    return {"title": f"Seen in your logs: {r.title}", "why": why, "next_step": nxt}


def brief_section(r: HuntReport) -> str:
    """The hunt result inside a triage brief."""
    lines = sum(f["lines"] for f in r.files)
    out = ["### Already in your logs?", ""]
    if not r.indicators:
        return "\n".join(out + ["This advisory lists no indicators to search for."])
    if not r.sightings:
        return "\n".join(out + [f"Not seen: none of the {r.indicators} indicators appears in {lines:,} log lines "
                                f"({', '.join(f['name'] for f in r.files)}). This covers only the logs attached here."])
    out += [f"**Yes.** {alert_text(r)['why']}", "", "| First seen | Indicator | Lines | Outcome | Hosts | Where |", "|---|---|---|---|---|---|"]
    out += _sighting_rows(r)
    return "\n".join(out + ["", f"_Every line of {lines:,} was compared with every indicator by code, not by the model._"])


def _sighting_rows(r: HuntReport) -> List[str]:
    rows = []
    for ind in r.matched:
        mine = [s for s in r.sightings if s.indicator == ind]
        f = mine[0]
        hosts = list(dict.fromkeys(h for s in mine for h in s.hosts))
        rows.append(f"| {f.when[:19] if f.when else '-'} | `{_d(f)}` | {len(mine)} | {', '.join(sorted({s.outcome for s in mine}))} | "
                    f"{', '.join(hosts[:4]) or '-'} | {f.file} line {f.line} |")
    return rows


def render(r: HuntReport, links: Dict[str, str]) -> str:
    out = [f"## Indicator hunt: {r.title}", ""]
    total = sum(f["lines"] for f in r.files)
    if not r.indicators:
        return "\n".join(out + ["No indicators to hunt for were found in this source."
                                + (" Left out: " + "; ".join(f"{v} {k}" for k, v in r.skipped.items()) + "." if r.skipped else "")])
    if not r.files:
        return "\n".join(out + [f"{r.indicators} indicators are ready, but this engagement has no logs to search. Attach a log file "
                                "(proxy, firewall, DNS, mail or endpoint) and run the hunt again."])
    if r.sightings:
        t = alert_text(r)
        out += [f"**Priority {r.priority}.** {t['why']}", "", f"**Next step:** {t['next_step']}", ""]
        out += ["### Sightings", "", "| First seen | Indicator | Lines | Outcome | Hosts | Where |", "|---|---|---|---|---|---|"]
        out += _sighting_rows(r)
        out += ["", "### Timeline", ""]
        for s in r.sightings[:15]:
            out.append(f"- {s.when[:19] if s.when else 'no time'}: `{_d(s)}` {s.outcome} ({s.file} line {s.line})")
        if len(r.sightings) > 15:
            out.append(f"- and {len(r.sightings) - 15} more lines")
        out.append("")
    else:
        out += [f"**Not seen.** None of the {r.indicators} indicators appears in the logs searched. This covers only the logs and dates "
                "below; it does not prove the client is unaffected.", ""]
    out += ["### What was searched", "", "| Log | Lines | From | To |", "|---|---|---|---|"]
    out += [f"| {f['name']} | {f['lines']:,} | {f['first'][:19] or '-'} | {f['last'][:19] or '-'} |" for f in r.files]
    out += ["", f"{r.indicators} indicators checked against {total:,} log lines. Every line was read."
            + (" Left out: " + "; ".join(f"{v} {k}" for k, v in r.skipped.items()) + "." if r.skipped else "")]
    if r.truncated:
        out += ["", f"_Only the first {MAX_SIGHTINGS:,} sightings per log are listed._"]
    if r.sightings and r.techniques:
        from .. import playbooks as pbs
        pb = (pbs.select_for_techniques(r.techniques, k=1) or [None])[0]
        if pb:
            out += ["", f"### Response playbook: {pb['id']} {pb['title']}", ""] + [f"- {s}" for s in pb["steps"].get("contain", [])]
    if links:
        out += ["", "### Files", ""] + [f"- [{k}]({u})" for k, u in links.items()]
    return "\n".join(out)
