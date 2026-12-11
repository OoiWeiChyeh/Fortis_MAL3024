"""Indicator hunt: feed parsing (STIX, MISP, text), token matching and its
traps, outcome and priority, the triage hand-over, and client separation."""
import asyncio
import json

import pytest
from fastapi.testclient import TestClient

from core.agents import hunt as H
from core.agents import triage as T
from core.intel import exports, feeds
from core.intel.feeds import Indicator, IndicatorSet

FORTI = ('date=2026-12-0{d} time=02:14:1{d} devname="fw" srcip=10.20.1.5 srcport=5000 dstip={ip} dstport=443 action="{act}"')


def _matcher(*pairs):
    return H.Matcher([Indicator(t, v) for t, v in pairs])


def _log(ip="203.0.113.41", act="accept", noise=20):
    return [FORTI.format(d=1, ip="8.8.8.8", act="accept")] * noise + [FORTI.format(d=2, ip=ip, act=act)]


# ---- matching -------------------------------------------------------------------

@pytest.mark.parametrize("line", [
    "CONNECT 203.0.113.7:443", "dstip=203.0.113.7 x", "dst outside:203.0.113.7/443", "::ffff:203.0.113.7",
    "A   www.evil-c2.top.", "(3)www(7)evil-c2(3)top(0)", "host=EVIL-C2.TOP", "https://a.b.evil-c2.top/x",
    "SHA256=" + "AB" * 32, '"sha256": "' + "ab" * 32 + '"', "from=<Bad@Evil-Mail.xyz>",
    "GET http://EVIL-URL.site/p/a.php?id=1", "redirect=https%3A%2F%2Fevil-c2.top%2Fx",
])
def test_sightings(line):
    m = _matcher(("ipv4", "203.0.113.7"), ("domain", "evil-c2.top"), ("sha256", "ab" * 32), ("email", "bad@evil-mail.xyz"),
                 ("url", "https://evil-url.site/p/a.php"))
    assert m.line(line), line


@pytest.mark.parametrize("line", [
    "dstip=203.0.113.77", "dstip=1203.0.113.7", "oid 1.3.6.203.0.113.7.2", "version 203.0.113.7.1",
    "notevil-c2.top", "evil-c2.top.corp.example.com", "evil-c2.topics.org", "evil-c2-top.com",
    "SHA256=" + "AB" * 31 + "AC", "SHA512=" + "AB" * 64, "xbad@evil-mail.xyz.my", "https://evil-url.sites.org/p/a.php",
])
def test_lookalikes_do_not_match(line):
    m = _matcher(("ipv4", "203.0.113.7"), ("domain", "evil-c2.top"), ("sha256", "ab" * 32), ("email", "bad@evil-mail.xyz"),
                 ("url", "https://evil-url.site/p/a.php"))
    assert m.line(line) == [], line


@pytest.mark.parametrize("line,expected", [
    ('action="deny"', "blocked"), ("TCP_DENIED/403", "blocked"), ('"action": "allowed"', "not blocked"),
    ("status=sent (250 ok)", "not blocked"), ("no verdict here", "unknown"), ("accept then deny", "unknown"),
    ("1.2\tssl\tREJ", "blocked"), ("1.2\tssl\tSF", "not blocked"),
])
def test_outcome(line, expected):
    assert H.outcome_of(line) == expected


@pytest.mark.parametrize("line,expected", [
    ("2026-12-03T02:14:11Z x", "2026-12-03 10:14:11+08:00"),
    ("date=2026-12-03 time=02:14:11 x", "2026-12-03 02:14:11+08:00"),
    ("[03/Dec/2026:02:14:11 +0800] x", "2026-12-03 02:14:11+08:00"),
    ("1764727200.123 x", "2025-12-03 10:00:00+08:00"),
    ("12/03/2026 02:14:11 PM x", "2026-12-03 14:14:11+08:00"),
])
def test_timestamps_become_malaysian_time(line, expected):
    assert H.parse_time(line).isoformat(sep=" ") == expected


def test_syslog_without_a_year_is_never_in_the_future():
    from datetime import datetime, timedelta
    assert H.parse_time("Dec 31 23:59:59 mx01 postfix") <= datetime.now(H.LOG_TZ) + timedelta(days=2)


def test_priority_rule_and_clean_hunt():
    ind = IndicatorSet("t", "text", [Indicator("ipv4", "203.0.113.41")])
    assert H.hunt(ind, [("fw.log", _log(act="accept"))]).priority == "P1"
    assert H.hunt(ind, [("fw.log", _log(act="timeout"))]).priority == "P2"
    assert H.hunt(ind, [("fw.log", _log(act="deny"))]).priority == "P3"
    clean = H.hunt(ind, [("fw.log", _log(ip="203.0.113.42"))])
    assert not clean.sightings and clean.priority == ""
    text = H.render(clean, {})
    assert "Not seen" in text and "does not prove" in text and "21" in text


def test_policies_and_inventories_are_not_logs():
    assert H.looks_like_log("\n".join(_log()))
    assert not H.looks_like_log("# Access policy\n" + "All staff must use MFA.\n" * 30)
    assert not H.looks_like_log("hostname,vendor,product\n" + "a,b,c\n" * 30)


# ---- feeds ------------------------------------------------------------------------

def test_stix_bundle_round_trip_and_stale_indicators():
    b = exports.stix_bundle("Campaign", [{"type": "ipv4", "value": "203.0.113.41"}, {"type": "sha256", "value": "ab" * 32}],
                            ["T1566.001"], [])
    b["objects"] += [{"type": "indicator", "id": "indicator--1", "pattern": "[domain-name:value = 'old.top']", "pattern_type": "stix",
                      "valid_until": "2020-01-01T00:00:00Z"},
                     {"type": "indicator", "id": "indicator--2", "pattern": "[domain-name:value = 'gone.top']", "revoked": True}]
    s = feeds.load(json.dumps(b))
    assert s.format == "stix" and {(i.type, i.value) for i in s.indicators} == {("ipv4", "203.0.113.41"), ("sha256", "ab" * 32)}
    assert s.techniques == ["T1566.001"]
    assert s.skipped == {"expired (valid_until has passed)": 1, "revoked by the feed": 1}


def test_misp_event():
    ev = {"Event": {"info": "Phish kit", "Tag": [{"name": "misp-galaxy:mitre-attack-pattern=\"Phishing - T1566\""}], "Attribute": [
        {"type": "ip-dst|port", "value": "203.0.113.41|443", "to_ids": True},
        {"type": "filename|sha256", "value": "a.exe|" + "ab" * 32, "to_ids": True},
        {"type": "domain", "value": "context.top", "to_ids": False},
        {"type": "ip-dst", "value": "10.0.0.5", "to_ids": True}],
        "Object": [{"Attribute": [{"type": "hostname", "value": "c2.evil.top", "to_ids": True}]}]}}
    s = feeds.load(json.dumps(ev))
    assert s.format == "misp" and s.title == "Phish kit" and s.techniques == ["T1566"]
    assert {i.value for i in s.indicators} == {"203.0.113.41", "ab" * 32, "c2.evil.top"}
    assert sum(s.skipped.values()) == 2


def test_reference_sites_are_not_hunted_but_links_on_shared_platforms_are():
    s = feeds.load("See https://www.cisa.gov/ and block https://drive.google.com/uc?id=EVIL and evil-c2[.]top")
    vals = {i.value for i in s.indicators}
    assert "evil-c2.top" in vals and "https://drive.google.com/uc?id=EVIL" in vals
    assert not any(v in vals for v in ("www.cisa.gov", "drive.google.com", "https://www.cisa.gov/"))


def test_a_listed_url_is_also_hunted_by_host():
    """An HTTPS proxy log shows the host only."""
    b = {"type": "bundle", "objects": [{"type": "indicator", "id": "indicator--1", "pattern_type": "stix",
                                        "pattern": "[url:value = 'https://evil-url.site/p/a.php']"}]}
    s = feeds.load(json.dumps(b))
    assert H.Matcher(s.indicators).line("CONNECT evil-url.site:443")


def test_malformed_feeds_do_not_raise():
    for t in ("{", "[]", '{"objects": [1, null, {"type": "indicator"}]}', '{"Event": {"Attribute": [null, {"type": 5}]}}'):
        feeds.load(t)


# ---- engagement, API, triage hand-over ----------------------------------------------

@pytest.fixture
def client():
    from server.app import app
    with TestClient(app) as c:
        yield c


def _eng(c, name):
    import os
    return c.post("/engagements", json={"client_name": name, "engagement_name": os.urandom(3).hex()}).json()["id"]


def _up(c, eid, name, text):
    r = c.post("/upload", files={"file": (name, text.encode())}, data={"engagement_id": eid})
    assert r.status_code == 200, r.text


def test_two_clients_with_the_same_file_name_stay_separate(client):
    """Regression: originals were found by name alone, so one client's logs
    and inventory were used for the other."""
    a, b = _eng(client, "Alpha Berhad"), _eng(client, "Beta Berhad")
    _up(client, a, "fw.log", "\n".join(_log()))
    _up(client, b, "fw.log", "\n".join(_log(ip="8.8.4.4")))           # newest upload, same name
    ra = client.post("/intel/hunt", json={"engagement_id": a, "text": "C2 203.0.113.41"}).json()
    rb = client.post("/intel/hunt", json={"engagement_id": b, "text": "C2 203.0.113.41"}).json()
    assert ra["priority"] == "P1" and ra["alert_id"] and not rb["sightings"] and rb["alert_id"] is None


def test_deleting_an_engagement_removes_its_originals(client):
    from core import uploads
    e = _eng(client, "Delete Me")
    _up(client, e, "fw-delete.log", "\n".join(_log()))
    path = uploads.raw_upload(e, "fw-delete.log")
    assert path
    client.delete(f"/engagements/{e}")
    import os
    assert not os.path.exists(path)


def test_hunt_api_reports_and_links(client):
    e = _eng(client, "Gamma")
    assert client.post("/intel/hunt", json={"engagement_id": "none", "text": "x"}).status_code == 404
    assert client.post("/intel/hunt", json={"engagement_id": e, "text": " "}).status_code == 400
    r = client.post("/intel/hunt", json={"engagement_id": e, "text": "C2 203.0.113.41"}).json()
    assert "no logs to search" in r["markdown"]
    _up(client, e, "fw.log", "\n".join(_log()))
    r = client.post("/intel/hunt", json={"engagement_id": e, "text": "C2 203.0.113.41"}).json()
    assert r["sightings"][0]["line"] == 21 and r["hosts"] == ["10.20.1.5"]
    assert "203[.]0[.]113[.]41" in r["markdown"] and "\u2014" not in r["markdown"]
    b = client.get(r["links"]["Sightings (STIX 2.1)"]).json()
    sight = [o for o in b["objects"] if o["type"] == "sighting"]
    assert len(sight) == 1 and sight[0]["count"] == 1 and sight[0]["sighting_of_ref"].startswith("indicator--")


class _LLM:
    async def __call__(self, messages, temperature=0.2, json_mode=False, max_tokens=None):
        return '{"techniques": []}' if json_mode else "### Summary\nNote."


ADVISORY = "Title: New C2 campaign\nThe actor uses 203.0.113.41 for command and control of infected hosts in this campaign."


def _triage(hunter):
    return asyncio.run(T.triage(ADVISORY, llm=_LLM(), inventory=[], hunter=hunter))


def _hunter(act):
    def go():
        r = H.hunt(feeds.load(ADVISORY), [("fw.log", _log(act=act))])
        return {**r.to_dict(), "markdown": H.brief_section(r), **(H.alert_text(r) if r.sightings else {})}
    return go


def test_log_evidence_raises_the_triage_priority():
    assert _triage(None).priority == "P4"
    r = _triage(_hunter("accept"))
    assert r.priority == "P1" and "Raised from P4 to P1" in r.priority_reason
    assert "Already in your logs?" in r.markdown and "was not blocked" in r.guidance["why"]
    assert any(s.name == "hunt logs" for s in r.steps)


def test_blocked_attempts_never_lower_or_hide_a_higher_priority():
    r = T.TriageResult(title="t", priority="P1", priority_reason="", sector_targeted=False, iocs=[], cves=[], techniques=[],
                       dropped_techniques=[], exposures=[{"name": "fw-1", "vendor": "V", "product": "P", "version": "", "role": ""}],
                       narrative="", verification={}, repaired=False, hunt=_hunter("deny")())
    assert r.hunt["priority"] == "P3" and "you run it on fw-1" in T.plain_guidance(r)["why"]


def test_the_same_hunt_twice_adds_one_alert(client):
    e = _eng(client, "Once")
    _up(client, e, "fw.log", chr(10).join(_log()))
    ids = {client.post("/intel/hunt", json={"engagement_id": e, "text": "C2 203.0.113.41"}).json()["alert_id"] for _ in range(2)}
    assert len(ids) == 1


def test_host_to_isolate_is_the_one_that_got_through_never_the_logging_device():
    ind = IndicatorSet("t", "text", [Indicator("ipv4", "203.0.113.41")])
    lines = ['date=2026-12-02 time=02:00:00 devname="fw-edge-01" srcip=10.1.1.1 dstip=203.0.113.41 action="deny"',
             'date=2026-12-02 time=03:00:00 devname="fw-edge-01" srcip=10.9.9.9 dstip=203.0.113.41 action="accept"'] * 3
    r = H.hunt(ind, [("fw.log", lines)], {"fw-edge-01": "fw-edge-01"})
    assert r.hosts == ["10.9.9.9", "10.1.1.1"] and "Isolate 10.9.9.9" in H.alert_text(r)["next_step"]


def test_message_ids_are_not_read_as_dates():
    t = H.parse_time("Dec  1 08:00:47 mx01 postfix/smtp[900]: 1918273645: from=<a@b.com>")
    assert (t.month, t.day) == (12, 1)


def test_hunt_command(client):
    from core import store
    from server.orchestration import Orchestrator
    e = _eng(client, "Delta")
    _up(client, e, "fw.log", "\n".join(_log()))
    o = Orchestrator()
    o.activate(e)
    try:
        assert "Usage" in o.handle_command("/hunt")
        assert "Priority P1" in o.handle_command("/hunt C2 is 203[.]0[.]113[.]41")
    finally:
        store.clear_active_engagement("local")
