"""
KEV watch agent: notices newly exploited vulnerabilities that affect a
client, without anyone pasting an advisory.

Triage (core/agents/triage.py) only runs when an analyst brings an
advisory. The most urgent class of event, "attackers are exploiting
something we run", is published first as a CISA KEV entry, often days
before a vendor or MyCERT advisory. This agent closes that gap:

1. collect: the KEV catalogue from the vendored snapshot, a saved feed file
   or (opt-in) a fresh download, parsed as untrusted data by
   core.intel.sync.build_kev;
2. diff: entries not seen by the previous run (or added on/after a given
   date, for replay);
3. match: every new entry against every engagement's uploaded asset
   inventory, by code, not by the model;
4. act: one P1 alert per affected asset in the priority queue, with a brief
   (.md) in the reports folder, a suggested SOC playbook and the CISA
   remediation due date.

Noise control, because a watcher that floods the queue gets switched off:
- the first run only records a baseline (1,790 existing KEV entries must not
  become 1,790 alerts);
- matching is on product, never on vendor alone (a Microsoft Office entry
  must not alert on a Windows domain controller), and "Multiple Products"
  entries need the vendor to agree and the product to be named in the
  description;
- several new CVEs for the same asset in one run become one alert;
- an (engagement, CVE, asset) combination is never alerted twice.

eval/kev_watch_bench.py replays the catalogue split by date against a
labelled inventory and compares this matcher with vendor-level and
exact-string matching.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field, asdict
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set

from ..intel.inventory import Asset

# Words that say what kind of thing a product is, not which product it is.
GENERIC = {
    "server", "client", "agent", "gateway", "firewall", "router", "switch", "switches", "saas", "cloud", "portal",
    "multiple", "products", "product", "software", "edition", "editions", "enterprise", "community", "and", "the",
    "of", "for", "core", "kernel", "security", "secure", "email", "management", "manager", "center", "centre",
    "series", "appliance", "appliances", "os", "platform", "data", "services", "service", "web", "application",
    "remote", "support", "online", "built-in", "code", "media", "protection", "suite", "system", "systems", "hcm",
}
_TOKEN = re.compile(r"[a-z0-9][a-z0-9+-]*(?:\.[a-z0-9+-]+)*")
MATCHER_VERSION = "v2"  # v1: before the held-out replay (eval/results/kevwatch/v1-frozen)
_STATE_NAME = "kev_watch_state.json"
_RUN_HISTORY = 50
_REMOTE_TOOLS = re.compile(r"screenconnect|anydesk|teamviewer|beyondtrust|remote (support|access|monitoring)|rmm\b|\bmsp\b", re.I)


def tokens(text: str) -> Set[str]:
    return set(_TOKEN.findall((text or "").lower()))


def distinctive(text: str, drop: str = "") -> Set[str]:
    return tokens(text) - GENERIC - tokens(drop)


def _mentions(haystack: str, needle: str) -> bool:
    n = needle.strip()
    if len(n) < 3 or n.lower() in GENERIC:
        return False
    return re.search(r"(?<![\w-])" + re.escape(n) + r"(?![\w-])", haystack, re.I) is not None


def match_rule(entry: Dict, asset: Asset) -> Optional[str]:
    """Why this KEV entry concerns this asset, or None. Three rules, tried
    in order; see the module docstring for the noise reasoning."""
    # v2 (after the held-out replay): a product field that only repeats the
    # vendor ("Microsoft | Microsoft") names no product, so the vendor's
    # words are dropped from it
    kev_prod = distinctive(entry.get("product", ""), drop=entry.get("vendor", ""))
    asset_all = tokens(f"{asset.vendor} {asset.product}")
    if kev_prod and kev_prod <= asset_all:
        return "KEV product names the asset's product"           # NetScaler -> NetScaler ADC
    asset_own = distinctive(asset.product, drop=asset.vendor)
    # v2: the asset's product must lead the KEV product field, so that
    # "Exchange" does not match "Internet Key Exchange (IKE)"
    head = [t for t in _TOKEN.findall(entry.get("product", "").lower()) if t not in GENERIC and t not in tokens(entry.get("vendor", ""))]
    if asset_own and head and head[0] in asset_own and asset_own <= tokens(entry.get("product", "")):
        return "asset product named in the KEV entry"            # Windows Server -> Microsoft Windows
    if not kev_prod and tokens(entry.get("vendor", "")) & tokens(asset.vendor):
        if _mentions(f"{entry.get('name', '')} {entry.get('description', '')}", asset.product):
            return "same vendor, product named in the description"  # Fortinet Multiple Products -> FortiOS
    return None


def match_vendor(entry: Dict, asset: Asset) -> Optional[str]:
    """Comparison baseline: vendor-level matching (what a naive feed rule does)."""
    return "vendor" if tokens(entry.get("vendor", "")) & distinctive(asset.vendor) else None


def match_exact(entry: Dict, asset: Asset) -> Optional[str]:
    """Comparison baseline: the triage agent's exact product-string match."""
    return "exact" if _mentions(f"{entry.get('vendor', '')} {entry.get('product', '')}", asset.product) else None


MATCHERS = {"fortis": match_rule, "vendor": match_vendor, "exact": match_exact}


@dataclass
class Hit:
    cve: str
    asset: str
    rule: str
    vendor: str
    product: str
    name: str
    date_added: str
    due_date: str
    ransomware: str
    internet_facing: Optional[bool]
    version: str


@dataclass
class EngagementResult:
    engagement_id: str
    client: str
    environment: str
    assets_checked: int
    hits: List[Hit] = field(default_factory=list)
    alert_ids: List[int] = field(default_factory=list)
    suppressed_repeats: int = 0


@dataclass
class WatchReport:
    at: str
    catalog_version: str
    mode: str                      # baseline | delta | replay
    new_entries: int
    engagements: List[EngagementResult] = field(default_factory=list)
    dry_run: bool = False
    note: str = ""

    @property
    def alerts(self) -> int:
        return sum(len(e.alert_ids) for e in self.engagements)

    def to_dict(self) -> Dict:
        d = asdict(self)
        d["alerts"] = self.alerts
        return d


# ---- state -------------------------------------------------------------------

def _state_path() -> Path:
    from ..config import DATA_DIR
    return Path(DATA_DIR) / _STATE_NAME


def load_state() -> Dict:
    p = _state_path()
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except ValueError:
            pass
    return {"catalog_version": None, "seen": [], "alerted": [], "runs": []}


def _save_state(state: Dict) -> None:
    p = _state_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=0), encoding="utf-8")
    os.replace(tmp, p)


# ---- collection ----------------------------------------------------------------

def load_catalogue(source: str = "local", path: Optional[str] = None) -> Dict:
    """local: the catalogue Fortis grounds answers on; file: a saved CISA
    feed or a catalogue built by core.intel.sync; download: CISA, now."""
    from ..intel import sync
    from ..intel.enrich import kev_catalogue

    if source == "file":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        return raw if "vulnerabilities" in raw and isinstance(raw["vulnerabilities"], dict) else sync.build_kev(raw)
    if source == "download":
        from .. import prefs
        if prefs.offline():
            raise ConnectionError("Offline mode is on (Settings, Privacy).")
        cat = sync.build_kev(json.loads(sync._download(sync.KEV_URL)))
        save_downloaded(cat)
        return cat
    return kev_catalogue()


def save_downloaded(cat: Dict) -> None:
    """A downloaded catalogue goes to the data folder, never into the
    repository, and from then on also grounds answers (core.intel.enrich)."""
    from ..config import DATA_DIR
    from ..intel import enrich

    out = Path(DATA_DIR) / "intel" / "cisa_kev.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(cat, indent=0, ensure_ascii=False), encoding="utf-8")
    enrich.kev_catalogue.cache_clear()


# ---- matching -------------------------------------------------------------------

def match_inventory(entries: Iterable[Dict], assets: List[Asset], matcher: str = "fortis") -> List[Hit]:
    fn = MATCHERS[matcher]
    hits = []
    for e in entries:
        for a in assets:
            rule = fn(e, a)
            if rule:
                hits.append(Hit(e["cve"], a.name, rule, e.get("vendor", ""), e.get("product", ""), e.get("name", ""),
                                e.get("date_added", ""), e.get("due_date", ""), e.get("ransomware", ""),
                                a.internet_facing, a.version))
    return hits


def _playbook_for(asset: Asset) -> Optional[Dict]:
    from .. import playbooks as pbs

    tech = []
    if asset.internet_facing:
        tech.append("T1190")
    if _REMOTE_TOOLS.search(f"{asset.product} {asset.role}"):
        tech.append("T1219")
    chosen = pbs.select_for_techniques(tech, k=1) if tech else []
    return chosen[0] if chosen else None


def _alert_text(hits: List[Hit], asset: Asset) -> Dict[str, str]:
    cves = sorted({h.cve for h in hits})
    product = f"{hits[0].vendor} {hits[0].product}".strip()
    due = min((h.due_date for h in hits if h.due_date), default="")
    many = len(cves) > 1
    title = (f"KEV watch: {len(cves)} newly exploited flaws in {product} ({asset.name})" if many
             else f"KEV watch: {cves[0]} exploited, affects {asset.name}")
    facing = (" It is reachable from the internet, so treat it as urgent." if asset.internet_facing
              else " It is not internet-facing, which lowers but does not remove the risk.")
    why = (f"CISA lists {', '.join(cves)} as exploited in the wild, and you run {asset.product}"
           f"{' ' + asset.version if asset.version else ''} on {asset.name}.{facing}")
    nxt = f"Confirm the version on {asset.name} against the vendor advisory, then patch or apply the workaround"
    nxt += f" (CISA's deadline for US federal agencies: {due})." if due else "."
    pb = _playbook_for(asset)
    if pb:
        nxt += f" If it was exposed before patching, follow playbook {pb['id']} {pb['title']}."
    return {"title": title, "why": why, "next_step": nxt, "playbook": pb["id"] if pb else ""}


def _brief(eng: Dict, asset: Asset, hits: List[Hit], text: Dict[str, str], cat: Dict) -> str:
    lines = [f"## {text['title']}", "", f"**Client:** {eng.get('client_name', '')} ({eng.get('environment', 'live')} engagement)",
             f"**Priority:** P1. The rubric: an exploited vulnerability (CISA KEV) in a product the client runs.", "",
             "### At a glance", "", f"- **Why it matters:** {text['why']}", f"- **Next step:** {text['next_step']}", "",
             "### Matched entries", "", "| CVE | Product | Added to KEV | Due | Ransomware use | Match rule |", "|---|---|---|---|---|---|"]
    for h in sorted(hits, key=lambda x: x.cve):
        lines.append(f"| `{h.cve}` | {h.vendor} {h.product} | {h.date_added} | {h.due_date or '-'} | {h.ransomware or '-'} | {h.rule} |")
    lines += ["", f"**Asset:** {asset.name}, {asset.vendor} {asset.product} {asset.version}".rstrip()
              + (f", {asset.role}" if asset.role else ""), "",
              "_A match means the client runs the product. Affected version ranges are not evaluated "
              "automatically: confirm the installed version against the vendor advisory._", "",
              f"Source: CISA Known Exploited Vulnerabilities catalogue {cat.get('catalog_version', '')}."]
    if text["playbook"]:
        from .. import playbooks as pbs
        pb = pbs.by_id(text["playbook"])
        lines += ["", f"### Response playbook: {pb['id']} {pb['title']}", ""]
        lines += [f"- {s}" for s in pb["steps"].get("contain", [])]
    return "\n".join(lines) + "\n"


# ---- the run -----------------------------------------------------------------------

def run_watch(*, source: str = "local", path: Optional[str] = None, since: Optional[str] = None,
              engagement_ids: Optional[List[str]] = None, dry_run: bool = False,
              catalogue: Optional[Dict] = None) -> WatchReport:
    from .. import store
    from ..config import settings
    from ..routers.intel import engagement_inventory
    from ..textstyle import tidy

    cat = catalogue or load_catalogue(source, path)
    vulns = cat.get("vulnerabilities", {})
    state = load_state()
    seen = set(state.get("seen", []))
    alerted = set(state.get("alerted", []))
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")

    if since:
        date.fromisoformat(since)  # validates
        new = [dict(v, cve=c) for c, v in vulns.items() if v.get("date_added", "") >= since]
        mode = "replay"
    elif not seen:
        report = WatchReport(now, cat.get("catalog_version", ""), "baseline", 0, dry_run=dry_run,
                             note=f"First run: recorded {len(vulns)} existing KEV entries as the baseline. "
                                  "Only entries added after this will raise alerts.")
        if not dry_run:
            state.update(catalog_version=cat.get("catalog_version"), seen=sorted(vulns))
            state["runs"] = (state.get("runs", []) + [{"at": now, "mode": "baseline", "new": 0, "alerts": 0,
                                                       "catalog_version": cat.get("catalog_version")}])[-_RUN_HISTORY:]
            _save_state(state)
        return report
    else:
        new = [dict(v, cve=c) for c, v in vulns.items() if c not in seen]
        mode = "delta"

    report = WatchReport(now, cat.get("catalog_version", ""), mode, len(new), dry_run=dry_run)
    engagements = [store.get_engagement(e) for e in engagement_ids] if engagement_ids else store.list_engagements()
    for eng in filter(None, engagements):
        if eng.get("status") not in (None, "active"):
            continue
        assets = engagement_inventory(eng["id"])
        res = EngagementResult(eng["id"], eng.get("client_name", ""), eng.get("environment", "live"), len(assets))
        report.engagements.append(res)
        if not assets or not new:
            continue
        hits = match_inventory(new, assets)
        fresh = [h for h in hits if f"{eng['id']}|{h.cve}|{h.asset}" not in alerted]
        res.suppressed_repeats = len(hits) - len(fresh)
        res.hits = fresh
        by_asset: Dict[str, List[Hit]] = {}
        for h in fresh:
            by_asset.setdefault(h.asset, []).append(h)
        for name, group in by_asset.items():
            asset = next(a for a in assets if a.name == name)
            text = _alert_text(group, asset)
            if dry_run:
                continue
            fname = f"kev-watch-{re.sub(r'[^a-z0-9]+', '-', name.lower())}-{now[:10]}-{len(state.get('runs', []))}.md"
            with open(os.path.join(settings.report_dir, fname), "w", encoding="utf-8", newline="\n") as fh:
                fh.write(tidy(_brief(eng, asset, group, text, cat)))
            aid = store.add_alert(eng["id"], tidy(text["title"]), "P1", tidy(text["why"]), tidy(text["next_step"]),
                                  {"Watch brief (.md)": f"/report/download/{fname}"})
            res.alert_ids.append(aid)
            alerted.update(f"{eng['id']}|{h.cve}|{h.asset}" for h in group)
    if not dry_run:
        state.update(catalog_version=cat.get("catalog_version"), seen=sorted(seen | set(vulns)), alerted=sorted(alerted))
        state["runs"] = (state.get("runs", []) + [{"at": now, "mode": mode, "new": len(new), "alerts": report.alerts,
                                                   "catalog_version": cat.get("catalog_version")}])[-_RUN_HISTORY:]
        _save_state(state)
    return report


def render_report(r: WatchReport) -> str:
    """Chat reply for /watch."""
    if r.mode == "baseline":
        return f"**KEV watch** (CISA KEV {r.catalog_version}): {r.note}"
    head = (f"**KEV watch** (CISA KEV {r.catalog_version}, {r.mode}): {r.new_entries} new exploited "
            f"{'entry' if r.new_entries == 1 else 'entries'} checked against {len(r.engagements)} engagement"
            f"{'' if len(r.engagements) == 1 else 's'}. ")
    head += f"{r.alerts} new alert{'' if r.alerts == 1 else 's'} in the priority queue." if not r.dry_run else "Dry run: nothing saved."
    rows = []
    for e in r.engagements:
        if not e.assets_checked:
            rows.append(f"- {e.client}: no asset inventory uploaded, so nothing to match. Upload a CSV with a product column.")
            continue
        if not e.hits:
            extra = f" ({e.suppressed_repeats} already alerted)" if e.suppressed_repeats else ""
            rows.append(f"- {e.client}: {e.assets_checked} assets, no newly affected asset{extra}.")
            continue
        assets = sorted({h.asset for h in e.hits})
        rows.append(f"- {e.client}: **{len(e.hits)} match{'es' if len(e.hits) != 1 else ''}** on {', '.join(assets)}")
        for h in sorted(e.hits, key=lambda x: (x.asset, x.cve)):
            rows.append(f"  - `{h.cve}` {h.vendor} {h.product} on {h.asset} ({h.rule})")
    return head + ("\n\n" + "\n".join(rows) if rows else "")


async def scheduled(hours: float) -> None:
    """Opt-in background loop (FORTIS_KEV_WATCH_HOURS). A failed download is
    logged and retried next time; it never stops the app."""
    import asyncio
    import logging

    log = logging.getLogger("fortis.kev_watch")
    await asyncio.sleep(30)  # let startup finish first
    while True:
        try:
            r = await asyncio.to_thread(run_watch, source="download")
            log.info("KEV watch %s: %d new entries, %d alerts", r.catalog_version, r.new_entries, r.alerts)
        except Exception as e:  # network down, feed changed shape, disk full
            log.warning("KEV watch failed, will retry: %s", e)
        await asyncio.sleep(max(hours, 0.25) * 3600)


def status() -> Dict:
    s = load_state()
    return {"catalog_version": s.get("catalog_version"), "seen": len(s.get("seen", [])),
            "alerted": len(s.get("alerted", [])), "runs": s.get("runs", [])[-10:][::-1],
            "matcher_version": MATCHER_VERSION}


def main(argv=None) -> int:
    import argparse

    ap = argparse.ArgumentParser(prog="python -m core.agents.kev_watch", description="Check new CISA KEV entries against every engagement's asset inventory.")
    ap.add_argument("--source", choices=["local", "file", "download"], default="local")
    ap.add_argument("--file", help="saved KEV feed (with --source file)")
    ap.add_argument("--since", help="replay: treat entries added on/after YYYY-MM-DD as new")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    from .. import store
    store.init_db()
    print(render_report(run_watch(source=args.source, path=args.file, since=args.since, dry_run=args.dry_run)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
