"""KEV watch agent: matcher rules (including the traps from the replay),
baseline-first behaviour, grouping, de-duplication, API and /watch."""
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.agents import kev_watch as W
from core.intel.inventory import Asset, parse_inventory

DATA = Path(__file__).resolve().parents[2] / "eval" / "datasets"
INVENTORY = (DATA / "docs" / "bayu-capital-asset-inventory.csv").read_text(encoding="utf-8")
ASSETS = {a.name: a for a in parse_inventory(INVENTORY)}


def _e(vendor, product, desc="", cve="CVE-2026-0001", added="2026-12-01"):
    return {"cve": cve, "vendor": vendor, "product": product, "name": f"{vendor} {product} flaw",
            "description": desc, "date_added": added, "due_date": "2026-12-22", "ransomware": "Unknown"}


# ---- matcher ------------------------------------------------------------------

@pytest.mark.parametrize("entry,asset", [
    (_e("Microsoft", "Windows"), "dc01"),
    (_e("Citrix", "NetScaler"), "adc-dmz-01"),
    (_e("Broadcom", "VMware vCenter"), "vc-01"),
    (_e("Fortinet", "Multiple Products", "Fortinet FortiOS, FortiProxy and FortiPAM contain a flaw."), "fgt-branch-jb"),
    (_e("Microsoft", "Microsoft", "Microsoft Exchange Server contains a cross-site scripting flaw in OWA."), "exch-01"),
    (_e("OpenBSD", "OpenSSH"), "bastion-01"),
    (_e("Palo Alto Networks", "PAN-OS"), "fw-edge-01"),
])
def test_relevant_entries_match(entry, asset):
    assert W.match_rule(entry, ASSETS[asset])


@pytest.mark.parametrize("entry,asset", [
    (_e("Microsoft", "Office"), "dc01"),                                  # vendor only
    (_e("Microsoft", "SharePoint"), "exch-01"),
    (_e("Microsoft", "Internet Key Exchange (IKE) Service Extensions"), "exch-01"),  # word collision
    (_e("Microsoft", "Microsoft", "Microsoft Exchange Server OWA flaw."), "dc01"),   # product = vendor
    (_e("Fortinet", "FortiMail"), "fgt-branch-jb"),
    (_e("Broadcom", "VMware ESX"), "vc-01"),
    (_e("Barracuda Networks", "Multiple Products", "Barracuda Application Delivery Controller (ADC) flaw."), "adc-dmz-01"),
    (_e("Cisco", "Secure Email Gateway"), "core-sw-01"),
])
def test_traps_do_not_match(entry, asset):
    assert W.match_rule(entry, ASSETS[asset]) is None


def test_vendor_baseline_is_noisy_and_exact_baseline_misses():
    office = _e("Microsoft", "Office")
    assert W.match_vendor(office, ASSETS["dc01"])
    assert W.match_exact(_e("Citrix", "NetScaler"), ASSETS["adc-dmz-01"]) is None


def test_replay_benchmark_held_out_scores():
    """Regression guard on eval/kev_watch_bench.py's labelled windows."""
    from core.intel.enrich import kev_catalogue

    gold = json.loads((DATA / "kev_watch_gold.json").read_text(encoding="utf-8"))
    cat = kev_catalogue()["vulnerabilities"]
    assets = list(ASSETS.values())
    for w in gold["windows"]:
        new = [dict(v, cve=c) for c, v in cat.items() if w["from"] <= v["date_added"] <= w["to"] and c not in w["ambiguous"]]
        truth = {(c, a) for c, g in w["relevant"].items() for a in g["assets"]}
        scores = {}
        for m in W.MATCHERS:
            pairs = {(h.cve, h.asset) for h in W.match_inventory(new, assets, m)}
            p = len(pairs & truth) / len(pairs) if pairs else 0
            r = len(pairs & truth) / len(truth)
            scores[m] = 2 * p * r / (p + r) if p + r else 0
        assert scores["fortis"] >= 0.9, (w["name"], scores)
        assert scores["fortis"] > scores["vendor"] and scores["fortis"] > scores["exact"]


# ---- the run ------------------------------------------------------------------

@pytest.fixture
def isolated(monkeypatch, tmp_path):
    import core.config
    monkeypatch.setattr(core.config, "DATA_DIR", str(tmp_path))
    return tmp_path


@pytest.fixture
def client_with_inventory(isolated):
    from core.main import app
    with TestClient(app) as c:
        eng = c.post("/engagements", json={"client_name": "Watch Test Berhad", "engagement_name": "kev watch"}).json()
        r = c.post("/upload", files={"file": ("assets.csv", INVENTORY.encode())}, data={"engagement_id": eng["id"]})
        assert r.status_code == 200, r.text
        yield c, eng


def _catalogue(*entries, version="2026.12.01"):
    return {"catalog_version": version, "date_released": "2026-12-01T00:00:00Z",
            "vulnerabilities": {e["cve"]: {k: v for k, v in e.items() if k != "cve"} for e in entries}}


def test_first_run_is_a_baseline_without_alerts(isolated):
    from core import store
    store.init_db()
    before = len(store.list_alerts())
    r = W.run_watch(catalogue=_catalogue(_e("Microsoft", "Windows")))
    assert r.mode == "baseline" and r.alerts == 0
    assert len(store.list_alerts()) == before
    assert W.load_state()["seen"] == ["CVE-2026-0001"]


def test_delta_alerts_once_grouped_per_asset(client_with_inventory):
    c, eng = client_with_inventory
    old = _e("Microsoft", "Windows", cve="CVE-2026-0001")
    W.run_watch(catalogue=_catalogue(old), engagement_ids=[eng["id"]])               # baseline
    new = [_e("Citrix", "NetScaler", cve="CVE-2026-0002"), _e("Citrix", "NetScaler", cve="CVE-2026-0003"),
           _e("Microsoft", "Office", cve="CVE-2026-0004")]
    r = W.run_watch(catalogue=_catalogue(old, *new), engagement_ids=[eng["id"]])
    assert r.mode == "delta" and r.new_entries == 3
    res = r.engagements[0]
    assert {h.cve for h in res.hits} == {"CVE-2026-0002", "CVE-2026-0003"}               # Office ignored
    assert len(res.alert_ids) == 1                                                       # grouped: one asset
    alerts = [a for a in c.get("/intel/alerts", params={"engagement_id": eng["id"]}).json()["alerts"]]
    assert len(alerts) == 1 and alerts[0]["priority"] == "P1" and "adc-dmz-01" in alerts[0]["title"]
    assert "\u2014" not in alerts[0]["why"] + alerts[0]["next_step"]
    url = alerts[0]["links"]["Watch brief (.md)"]
    brief = c.get(url)
    assert brief.status_code == 200 and "CVE-2026-0002" in brief.text and "Response playbook" in brief.text
    again = W.run_watch(catalogue=_catalogue(old, *new), engagement_ids=[eng["id"]])
    assert again.new_entries == 0 and again.alerts == 0                                    # nothing new
    replay = W.run_watch(catalogue=_catalogue(old, *new), engagement_ids=[eng["id"]], since="2026-01-01")
    assert replay.engagements[0].suppressed_repeats == 2                                   # NetScaler never twice
    assert {h.asset for h in replay.engagements[0].hits} == {"dc01"}                       # baseline entry, first alert


def test_dry_run_saves_nothing(client_with_inventory):
    c, eng = client_with_inventory
    r = W.run_watch(catalogue=_catalogue(_e("Citrix", "NetScaler")), since="2026-01-01",
                    engagement_ids=[eng["id"]], dry_run=True)
    assert r.engagements[0].hits and r.alerts == 0
    assert not W.load_state()["seen"]


def test_engagement_without_inventory_is_reported(isolated):
    from core import store
    store.init_db()
    eng = store.create_engagement("No Inventory Sdn Bhd", "watch")
    r = W.run_watch(catalogue=_catalogue(_e("Citrix", "NetScaler")), since="2026-01-01", engagement_ids=[eng["id"]])
    assert "no asset inventory uploaded" in W.render_report(r)


def test_downloaded_catalogue_is_preferred_only_when_newer(isolated):
    from core.intel import enrich
    W.save_downloaded(_catalogue(_e("Acme", "Widget", cve="CVE-2099-0001"), version="2099.01.01")
                      | {"date_released": "2099-01-01T00:00:00Z"})
    try:
        assert "CVE-2099-0001" in enrich.kev_catalogue()["vulnerabilities"]
        W.save_downloaded(_catalogue(_e("Acme", "Widget", cve="CVE-2099-0001")) | {"date_released": "2000-01-01"})
        assert "CVE-2099-0001" not in enrich.kev_catalogue()["vulnerabilities"]
    finally:
        enrich.kev_catalogue.cache_clear()


# ---- API and slash command ------------------------------------------------------

def test_watch_endpoint_validation_and_status(isolated):
    from core.main import app
    with TestClient(app) as c:
        assert c.post("/intel/watch", json={"source": "ftp"}).status_code == 400
        assert c.post("/intel/watch", json={"since": "yesterday"}).status_code == 400
        assert c.post("/intel/watch", json={"engagement_id": "nope"}).status_code == 404
        r = c.post("/intel/watch", json={})
        assert r.status_code == 200 and r.json()["mode"] == "baseline"
        st = c.get("/intel/watch").json()
        assert st["runs"][0]["mode"] == "baseline" and st["seen"] > 1000 and st["matcher_version"] == W.MATCHER_VERSION


def test_watch_slash_command(isolated):
    from server.orchestration import Orchestrator
    from core import store
    store.init_db()
    o = Orchestrator()
    assert "Usage" in o.handle_command("/watch please")
    assert "KEV watch" in o.handle_command("/watch dry-run")
    assert "Usage" in o.handle_command("/watch since 2026-13-45")
