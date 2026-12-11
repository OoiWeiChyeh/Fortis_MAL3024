"""
Synthetic SOC logs with labelled indicator sightings (original dataset).

    python -m eval.log_gen <out_dir>        # writes the ten logs and gold.json

Ten log sources of a fictional Malaysian financial client, about 1,200 lines
each, generated from a fixed seed so every run produces the same bytes (which
is why the generator is in the repository and the 2 MB of logs is not). Real
client logs cannot be published, and public log sets are not labelled for
these advisories.

Planted in the ordinary traffic:

- sightings of the indicators in the 12 gold advisories, written the way
  each product really writes them: a port after the address, upper-case
  hashes, sub-domains, Windows DNS length-prefixed names, HTTP instead of
  HTTPS. The line, the indicator and whether it was blocked are recorded as
  the line is inserted, never derived from the code under test;
- traps: look-alikes that must not match (a neighbouring address, a domain
  with extra letters or an extra suffix, a hash with one changed digit, an
  address inside a longer number, ordinary visits to the vendor sites that
  advisories link to).

The first five formats were known when the matcher was written. The other
five ("held-out") were added after it was frozen, to measure whether it
generalises to products it was not designed for.

Advisories ADV-06 (no indicators) and ADV-10 (traps only) are deliberately
never sighted: a hunt that always finds something is useless.
"""
from __future__ import annotations

import hashlib
import json
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Tuple

MYT = timezone(timedelta(hours=8))
START = datetime(2026, 12, 1, 8, 0, 0, tzinfo=MYT)
LINES = 1200
DESIGN = ("squid-proxy.log", "fortigate-traffic.log", "windows-dns.log", "mail-gateway.log", "edr-events.jsonl")
HELD_OUT = ("suricata-eve.json", "paloalto-cef.log", "zeek-conn.log", "iis-w3c.log", "sysmon.csv")
CLEAN = {"ADV-06", "ADV-10"}          # never planted

BENIGN = ["www.maybank2u.com.my", "mail.google.com", "outlook.office365.com", "www.bursamalaysia.com", "login.microsoftonline.com",
          "cdn.jsdelivr.net", "www.thestar.com.my", "api.github.com", "update.googleapis.com", "ocsp.digicert.com",
          "www.hasil.gov.my", "teams.microsoft.com", "www.bnm.gov.my", "static.xx.fbcdn.net", "www.cisa.gov",
          "www.paloaltonetworks.com", "www.fortinet.com", "www.mycert.org.my"]
USERS = ["aisyah", "weiming", "kavitha", "faizal", "meiling", "rajesh", "nurul", "jason"]
PUBLIC = ["8.8.8.8", "1.1.1.1", "142.250.4.188", "104.18.32.7", "52.98.40.2", "20.190.159.0", "13.107.42.14", "151.101.1.140"]


class _Log:
    def __init__(self, name: str, rnd: random.Random):
        self.name, self.rnd, self.rows = name, rnd, []
        self.t = START

    def tick(self) -> datetime:
        self.t += timedelta(seconds=self.rnd.randint(5, 60))
        return self.t

    def client(self) -> str:
        return f"10.20.{self.rnd.randint(1, 6)}.{self.rnd.randint(10, 250)}"


def _hex(seed: str, n: int) -> str:
    return (hashlib.sha256(seed.encode()).hexdigest() * 3)[:n]


# ---- one writer per log format: (log, kind, value, outcome) -> line -------------
# kind: noise | ipv4 | domain | url | hash | email. outcome: blocked | not blocked | unknown

def w_squid(l: _Log, kind, v, oc):
    ts, c = l.tick(), l.client()
    code = "TCP_DENIED/403" if oc == "blocked" else l.rnd.choice(["TCP_TUNNEL/200", "TCP_MISS/200"])
    if kind == "noise":
        v = l.rnd.choice(BENIGN)
    tgt = f"GET {v}" if kind == "url" else f"CONNECT {v}:443"
    return f"{ts.timestamp():.3f} {l.rnd.randint(20, 900):6d} {c} {code} {l.rnd.randint(400, 90000)} {tgt} {l.rnd.choice(USERS)} HIER_DIRECT/{l.rnd.choice(PUBLIC)} text/html"


def w_forti(l: _Log, kind, v, oc):
    ts = l.tick()
    if kind == "noise":
        kind, v, oc = "ipv4", l.rnd.choice(PUBLIC), l.rnd.choice(["not blocked", "not blocked", "blocked"])
    act = {"blocked": "deny", "not blocked": "accept", "unknown": "timeout"}[oc]
    return (f'date={ts:%Y-%m-%d} time={ts:%H:%M:%S} devname="fgt-branch-jb" logid="0000000013" type="traffic" subtype="forward" '
            f'srcip={l.client()} srcport={l.rnd.randint(1024, 65000)} dstip={v} dstport=443 proto=6 action="{act}" policyid={l.rnd.randint(1, 40)} sentbyte={l.rnd.randint(0, 9999)}')


def w_dns(l: _Log, kind, v, oc):
    ts = l.tick()
    if kind == "noise":
        v = l.rnd.choice(BENIGN)
    name = "".join(f"({len(p)}){p}" for p in v.split(".")) + "(0)"
    res = "NXDOMAIN" if oc == "blocked" else "NOERROR" if oc == "not blocked" else "        "
    return f"{ts:%m/%d/%Y} {ts:%I:%M:%S %p} 0E5C PACKET  000001A2F4C0 UDP Rcv {l.client()}   {l.rnd.randint(4096, 65535):04x}   Q [0001   D   {res}] A      {name}"


def w_mail(l: _Log, kind, v, oc):
    ts = l.tick()
    if kind == "noise":
        v = f"{l.rnd.choice(USERS)}@{l.rnd.choice(['klsuppliers.com.my', 'penangfreight.com.my', 'gmail.com'])}"
    st = "status=sent (250 OK delivered)" if oc == "not blocked" else "NOQUEUE: reject: 554 5.7.1 rejected" if oc == "blocked" else "warning: header From"
    return f"{ts:%b} {ts.day:2d} {ts:%H:%M:%S} mx01 postfix/smtp[{l.rnd.randint(900, 9999)}]: {_hex(str(ts), 10).upper()}: from=<{v}>, to=<{l.rnd.choice(USERS)}@bayucapital.com.my>, {st}"


def w_edr(l: _Log, kind, v, oc):
    ts = l.tick()
    sha = v if kind == "hash" else _hex(str(ts) + l.name, 64)
    if kind == "noise":
        oc = "unknown"
    act = {"blocked": "prevented", "not blocked": "executed", "unknown": "observed"}[oc]
    key = {32: "md5", 40: "sha1", 64: "sha256"}[len(sha)]
    return json.dumps({"timestamp": ts.isoformat(), "host": f"FIN-LT-{l.rnd.randint(1, 30):02d}", "ip": l.client(), "user": l.rnd.choice(USERS),
                       "action": act, "process": l.rnd.choice(["invoice.exe", "chrome.exe", "agent.exe", "winword.exe"]), key: sha.upper()})


def w_eve(l: _Log, kind, v, oc):
    ts = l.tick()
    d = {"timestamp": ts.isoformat(), "flow_id": l.rnd.randint(10**12, 10**13), "src_ip": l.client(), "dest_ip": l.rnd.choice(PUBLIC), "dest_port": 443}
    if kind == "domain":
        d.update(event_type="dns", dns={"type": "query", "rrname": v, "rrtype": "A"})
    elif kind == "url":
        host, _, path = v.split("://", 1)[1].partition("/")
        d.update(event_type="http", http={"hostname": host, "url": "/" + path, "status": 200})
    elif kind == "ipv4":
        d.update(event_type="alert", dest_ip=v, alert={"action": "blocked" if oc == "blocked" else "allowed", "signature": "ET MALWARE CnC Checkin"})
    else:
        d.update(event_type="tls", tls={"sni": l.rnd.choice(BENIGN)})
    return json.dumps(d)


def w_cef(l: _Log, kind, v, oc):
    ts = l.tick()
    if kind == "noise":
        kind, v, oc = "ipv4", l.rnd.choice(PUBLIC), "not blocked"
    act = {"blocked": "reset-both", "not blocked": "allow", "unknown": "start"}[oc]
    ext = f"dst={v}" if kind == "ipv4" else f"dst={l.rnd.choice(PUBLIC)} request={v}" if kind == "url" else f"dst={l.rnd.choice(PUBLIC)} dhost={v}"
    return f"{ts:%b} {ts.day:2d} {ts:%H:%M:%S} fw-edge-01 CEF:0|Palo Alto Networks|PAN-OS|10.2.8|end|TRAFFIC|3|rt={ts:%b %d %Y %H:%M:%S} src={l.client()} {ext} dpt=443 act={act}"


def w_zeek(l: _Log, kind, v, oc):
    ts = l.tick()
    if kind == "noise":
        v, oc = l.rnd.choice(PUBLIC), "not blocked"
    state = {"blocked": "REJ", "not blocked": "SF", "unknown": "OTH"}[oc]
    return "\t".join([f"{ts.timestamp():.6f}", "C" + _hex(str(ts), 17), l.client(), str(l.rnd.randint(1024, 65000)), v, "443", "tcp", "ssl", "1.2", str(l.rnd.randint(1, 9999)), "512", state])


def w_iis(l: _Log, kind, v, oc):
    ts = l.tick().astimezone(timezone.utc)
    ref = "https://" + l.rnd.choice(BENIGN) + "/" if kind != "url" else v
    ip = v if kind == "ipv4" else l.rnd.choice(PUBLIC)
    return f"{ts:%Y-%m-%d %H:%M:%S} 10.20.1.5 POST /owa/auth.owa - 443 - {ip} Mozilla/5.0+(Windows+NT+10.0) {ref} {403 if oc == 'blocked' else 200} 0 0 {l.rnd.randint(5, 400)}"


def w_sysmon(l: _Log, kind, v, oc):
    ts = l.tick()
    if kind == "hash":
        key = {32: "MD5", 40: "SHA1", 64: "SHA256"}[len(v)]
        return f'"{ts:%Y-%m-%d %H:%M:%S}","1","Process Create","WS-{l.rnd.randint(1, 40):02d}","C:\\Users\\Public\\run.exe","{key}={v.upper()},IMPHASH={_hex(str(ts), 32).upper()}"'
    if kind == "domain":
        return f'"{ts:%Y-%m-%d %H:%M:%S}","22","Dns query","WS-{l.rnd.randint(1, 40):02d}","C:\\Windows\\System32\\svchost.exe","QueryName={v}"'
    return f'"{ts:%Y-%m-%d %H:%M:%S}","1","Process Create","WS-{l.rnd.randint(1, 40):02d}","C:\\Windows\\explorer.exe","SHA256={_hex(str(ts) + "s", 64).upper()}"'


# file -> (writer, kinds it can carry, outcomes it can record)
FORMATS = {
    "squid-proxy.log": (w_squid, ("domain", "url", "ipv4"), ("blocked", "not blocked")),
    "fortigate-traffic.log": (w_forti, ("ipv4",), ("blocked", "not blocked", "unknown")),
    "windows-dns.log": (w_dns, ("domain",), ("blocked", "not blocked")),
    "mail-gateway.log": (w_mail, ("email",), ("blocked", "not blocked", "unknown")),
    "edr-events.jsonl": (w_edr, ("hash",), ("blocked", "not blocked")),
    "suricata-eve.json": (w_eve, ("domain", "url", "ipv4"), None),
    "paloalto-cef.log": (w_cef, ("domain", "url", "ipv4"), ("blocked", "not blocked")),
    "zeek-conn.log": (w_zeek, ("ipv4",), ("blocked", "not blocked")),
    "iis-w3c.log": (w_iis, ("ipv4", "url"), ("blocked", "not blocked")),
    "sysmon.csv": (w_sysmon, ("hash", "domain"), None),
}


def _eve_outcome(kind, rnd):
    return rnd.choice(["blocked", "not blocked"]) if kind == "ipv4" else "unknown"


def _variant(kind: str, v: str, name: str, rnd: random.Random) -> str:
    """The same indicator, written the way a log might write it."""
    if kind == "domain":
        return rnd.choice([v, "www." + v, "a7f3." + v, v.upper() if name != "windows-dns.log" else v])
    if kind == "url":
        scheme, rest = v.split("://", 1)
        host, _, path = rest.partition("/")
        return rnd.choice([v, f"http://{host}/{path}", f"{scheme}://{host.upper()}/{path}", f"{v}?id={rnd.randint(1, 99)}"])
    if kind == "email":
        return rnd.choice([v, v.capitalize()])
    return v


def _traps(kind: str, v: str, rnd: random.Random) -> List[str]:
    if kind == "ipv4":
        a, b, c, d = v.split(".")
        near = str((int(d) + rnd.choice([1, 2, 3])) % 254)
        longer = v + str(rnd.randint(0, 5)) if int(d) < 20 else v[:-1]
        return [f"{a}.{b}.{c}.{near}", longer]
    if kind == "domain":
        return ["not" + v, v + ".internal.bayucapital.com.my", v.replace(".", "-") + ".com"]
    if kind == "url":
        return ["https://www.bursamalaysia.com/" + v.rsplit("/", 1)[-1]]
    if kind == "hash":
        return [v[:-1] + ("0" if v[-1] != "0" else "1")]
    return [v + ".my", "x" + v.split("@")[0] + "@klsuppliers.com.my"]


def generate(out: Path, gold_advisories: List[Dict], seed: int = 3024) -> Dict:
    out.mkdir(parents=True, exist_ok=True)
    gold = {"sightings": [], "traps": [], "lines": 0}
    by_kind: Dict[str, List[Tuple[str, str]]] = {}
    for g in gold_advisories:
        for typ, vals in g["iocs"].items():
            k = "hash" if typ in ("md5", "sha1", "sha256") else typ
            by_kind.setdefault(k, []).extend((g["id"], v) for v in vals)
    for name in DESIGN + HELD_OUT:
        rnd = random.Random(f"{seed}:{name}")
        log = _Log(name, rnd)
        writer, kinds, outcomes = FORMATS[name]
        plan = []          # (kind, adv, indicator, text, outcome, is_trap)
        for k in kinds:
            pool = by_kind.get(k, [])
            live = [p for p in pool if p[0] not in CLEAN]
            for adv, v in rnd.sample(live, min(len(live), 5)):
                for _ in range(rnd.randint(1, 4)):
                    oc = _eve_outcome(k, rnd) if name == "suricata-eve.json" else ("not blocked" if k == "hash" else "unknown") if name == "sysmon.csv" else rnd.choice(outcomes)
                    plan.append((k, adv, v, _variant(k, v, name, rnd), oc, False))
            for adv, v in rnd.sample(pool, min(len(pool), 6)):
                for t in _traps(k, v, rnd):
                    if t not in {p[1] for p in pool}:
                        plan.append((k, adv, v, t, rnd.choice(outcomes) if outcomes else "unknown", True))
        at = sorted(rnd.sample(range(40, LINES - 5), len(plan)))
        rnd.shuffle(plan)
        slots = dict(zip(at, plan))
        rows = []
        for i in range(1, LINES + 1):
            if i in slots:
                k, adv, v, text, oc, trap = slots[i]
                rows.append(writer(log, k, text, oc))
                entry = {"file": name, "line": i, "advisory": adv, "indicator": v, "kind": k}
                if trap:
                    gold["traps"].append({**entry, "written": text})
                else:
                    gold["sightings"].append({**entry, "outcome": oc})
            else:
                rows.append(writer(log, "noise", "", "not blocked"))
        (out / name).write_text("\n".join(rows) + "\n", encoding="utf-8", newline="\n")
        gold["lines"] += len(rows)
    (out / "gold.json").write_text(json.dumps(gold, indent=1), encoding="utf-8")
    return gold


if __name__ == "__main__":
    adv = json.loads((Path(__file__).parent / "datasets/advisories/advisories_gold.json").read_text(encoding="utf-8"))
    g = generate(Path(sys.argv[1]), adv)
    print(f"{g['lines']} lines, {len(g['sightings'])} sightings, {len(g['traps'])} traps -> {sys.argv[1]}")
