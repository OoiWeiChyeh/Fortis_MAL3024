"""Settings: schema, app lock, activity log, alert delivery, privacy controls,
advisor rules. The rule tested throughout: a setting is enforced by code, not
only drawn on the screen."""
import http.server
import json
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core import applock, audit, cmdguard, config, housekeeping, notify, prefs, rag, redact, store

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "DATA_DIR", str(tmp_path))
    store.init_db()
    audit.clear()
    applock._STATE.update(unlocked=False, last=0.0, pending_totp=None)
    notify.last_delivery.clear()
    yield tmp_path
    prefs._CACHE.update(path=None)
    applock._STATE.update(unlocked=False, last=0.0)


@pytest.fixture
def client():
    from server.app import app
    with TestClient(app) as c:
        yield c


def _eng(env="live"):
    return store.create_engagement("Settings Bhd", f"case {time.time_ns()}", environment=env)["id"]


# ---- schema ------------------------------------------------------------------------

def test_every_setting_is_used_by_code():
    """A switch nobody reads is a lie to the user."""
    src = "\n".join(p.read_text(encoding="utf-8") for d in ("core", "server") for p in (ROOT / d).rglob("*.py") if p.name != "prefs.py")
    page = (ROOT / "server" / "static" / "index.html").read_text(encoding="utf-8")
    own = (ROOT / "core" / "prefs.py").read_text(encoding="utf-8")
    for key in prefs.SCHEMA:
        assert f'get("{key}")' in src or f'get("{key}")' in own or f"prefs.{key}" in page, f"nothing reads '{key}'"


def test_every_setting_is_on_the_page():
    page = (ROOT / "server" / "static" / "index.html").read_text(encoding="utf-8")
    for key in prefs.SCHEMA:
        assert f'data-pref="{key}"' in page, key


@pytest.mark.parametrize("bad", [
    {"lock_minutes": 7}, {"safe_links": "yes"}, {"quiet_from": "25:00"}, {"webhook_url": "http://example.com/x"},
    {"webhook_url": "file:///etc/passwd"}, {"webhook_url": "https://user:pw@example.com"}, {"frameworks": ["MADE_UP"]},
    {"org_rules": "x" * 1501}, {"no_such_setting": 1}, {"notify_min": "P9"},
])
def test_bad_values_are_refused_and_nothing_is_saved(client, bad):
    assert client.post("/settings", json={"org_name": "Should not be saved", **bad}).status_code == 400
    assert prefs.get("org_name") == ""


def test_a_damaged_settings_file_falls_back_to_safe_defaults(isolated):
    Path(prefs.path()).write_text('{"lock_minutes": 9999, "safe_links": "no", "org_name": "Kept"}', encoding="utf-8")
    assert prefs.get("lock_minutes") == 5 and prefs.get("safe_links") is True and prefs.get("org_name") == "Kept"
    Path(prefs.path()).write_text("{not json", encoding="utf-8")
    prefs._CACHE.update(path=None)
    assert prefs.get("org_name") == ""


# ---- app lock ------------------------------------------------------------------------

PIN = "481592"


def test_locked_means_the_api_refuses(client):
    e = _eng()
    assert client.post("/lock/pin", json={"pin": PIN}).status_code == 200
    assert client.get("/engagements").status_code == 200          # whoever set the PIN stays in
    client.post("/lock/now")
    for method, path in (("get", "/engagements"), ("get", f"/chat/history/{e}"), ("get", "/report/download/x.pdf"),
                         ("post", "/intel/iocs"), ("get", "/settings"), ("post", "/export"), ("delete", f"/engagements/{e}")):
        assert getattr(client, method)(path).status_code == 423, path
    # the lock's own endpoints cannot be used to get around it
    for path in ("/lock/pin", "/lock/remove", "/lock/totp/start", "/lock/totp/confirm", "/lock/totp/remove"):
        assert client.post(path, json={"pin": "999888", "current": PIN}).status_code == 423, path
    assert client.post("/lock/activity").json()["locked"] is True
    assert client.get("/engagements").status_code == 423
    assert client.get("/ui/").status_code == 200                  # the page itself still loads
    assert client.post("/lock/unlock", json={"pin": "000000"}).status_code == 403
    assert client.post("/lock/unlock", json={"pin": PIN}).status_code == 200
    assert client.get("/engagements").status_code == 200


def test_pin_is_never_stored_as_text(isolated):
    applock.set_pin(PIN)
    assert PIN not in (isolated / "lock.json").read_text()


@pytest.mark.parametrize("weak", ["", "1234", "111111", "123456", "987654", "abcdef", "1" * 13])
def test_weak_pins_are_refused(weak):
    with pytest.raises(ValueError):
        applock.set_pin(weak)


def test_locks_when_idle_and_on_restart():
    applock.set_pin(PIN)
    assert not applock.is_locked()
    assert applock.is_locked(now=time.time() + 5 * 60 + 5)
    applock.unlock(PIN)
    prefs.update({"lock_minutes": 0})
    assert not applock.is_locked(now=time.time() + 24 * 3600)      # only when asked
    applock._STATE.update(unlocked=False)                          # what a restart does
    assert applock.is_locked()


def test_wrong_tries_are_slowed_and_a_restart_does_not_reset_it():
    applock.set_pin(PIN)
    applock.lock_now()
    for _ in range(applock.FREE_TRIES):
        assert not applock.unlock("000001")[0]
    assert applock.wait_seconds() > 20
    applock._STATE.update(unlocked=False)
    assert not applock.unlock(PIN)[0]                              # even the right PIN waits
    d = applock._read(); d["until"] = 0; applock._write(d)
    assert applock.unlock(PIN)[0]


def test_totp_matches_the_rfc_6238_test_vectors():
    s = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"                         # "12345678901234567890"
    for t, code in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (2000000000, "279037")):
        assert applock.totp_at(s, t // 30) == code


def test_second_step_and_code_replay(client):
    client.post("/lock/pin", json={"pin": PIN})
    assert client.post("/lock/totp/start", json={"current": "000001"}).status_code == 403
    secret = client.post("/lock/totp/start", json={"current": PIN}).json()["secret"]
    assert client.post("/lock/totp/confirm", json={"code": "000000"}).status_code == 400 and not applock.has_totp()
    step = int(time.time() // 30)
    assert client.post("/lock/totp/confirm", json={"code": applock.totp_at(secret, step)}).status_code == 200
    client.post("/lock/now")
    assert client.post("/lock/unlock", json={"pin": PIN}).status_code == 403                       # PIN alone is not enough
    assert client.post("/lock/unlock", json={"pin": PIN, "code": applock.totp_at(secret, step)}).status_code == 403   # used already
    assert client.post("/lock/unlock", json={"pin": PIN, "code": applock.totp_at(secret, step + 1)}).status_code == 200


def test_recovery_code_works_once_and_removes_the_lock():
    codes = applock.set_pin(PIN)
    assert len(set(codes)) == 10
    applock.lock_now()
    assert not applock.unlock(recovery="AAAAA-AAAAA")[0]
    assert applock.unlock(recovery=codes[3].lower())[0] and not applock.enabled()


def test_pin_before_export_covers_every_way_out(client):
    e = _eng()
    store.set_active_engagement("local", e)
    try:
        client.post("/lock/pin", json={"pin": PIN})
        client.post("/settings", json={"lock_export": True})
        assert client.get("/export/options").json()["ask_pin"] is True
        assert client.post("/export", json={"engagement_id": e, "format": "md"}).status_code == 403
        assert client.post("/export", json={"engagement_id": e, "format": "md", "pin": PIN}).status_code == 200
        assert "needs your PIN" in client.post("/api/command", json={"text": "/export md"}).json()["text"]
        assert client.post("/report/generate", json={"engagement_id": e, "format": "pdf", "allow_stub": True}).status_code == 403
        assert client.post("/api/report/save", json={"engagement_id": e, "format": "pdf", "allow_stub": True}).status_code == 403
        assert client.post("/settings/export-data", json={}).status_code == 403
    finally:
        store.clear_active_engagement("local")


# ---- activity log ------------------------------------------------------------------------

def _tamper(sql):
    with store._conn() as c:
        c.execute(sql)


@pytest.mark.parametrize("sql,why", [
    ("UPDATE audit SET detail = 'nothing to see' WHERE id = 2", "Entry 2 was changed"),
    ("DELETE FROM audit WHERE id = 2", "Entry 2 is missing"),
    ("DELETE FROM audit WHERE id = 4", "newest entries were removed"),
    ("DELETE FROM audit", "newest entries were removed"),
    ("INSERT INTO audit VALUES (5, '2026-12-11', 'forged', '', 'abc')", "Entry 5 was changed"),
    ("UPDATE audit SET id = CASE id WHEN 2 THEN 3 WHEN 3 THEN 2 ELSE id END WHERE id IN (2, 99)", "Entry 2"),
])
def test_tampering_is_detected(sql, why):
    for i in range(4):
        audit.record("exported", f"file {i}")
    assert audit.verify() == {"ok": True, "entries": 4}
    try:
        _tamper(sql)
    except Exception:
        _tamper("UPDATE audit SET id = 99 WHERE id = 2")
    r = audit.verify()
    assert not r["ok"] and why in r["why"]


def test_the_log_says_what_was_done_not_what_was_said(client):
    e = _eng()
    client.post("/upload", files={"file": ("notes.txt", b"the secret merger plan")}, data={"engagement_id": e})
    client.post("/settings", json={"webhook_url": "https://hooks.example.com/T0/secretpath"})
    client.post("/export", json={"engagement_id": e, "format": "md"})
    log = json.dumps(client.get("/settings/audit").json())
    assert "file uploaded" in log and "settings changed" in log and "webhook_url" in log and "exported" in log
    assert "merger" not in log and "secretpath" not in log
    assert client.get("/settings/audit").json()["check"]["ok"]


# ---- alerts --------------------------------------------------------------------------------

@pytest.fixture
def hook():
    got = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append((self.path, json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
            self.send_response(302 if self.path == "/redirect" else 200)
            if self.path == "/redirect":
                self.send_header("Location", "/stolen")
            self.end_headers()

        def do_GET(self):
            got.append((self.path, None))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    s = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_port}", got
    s.shutdown()


def test_webhook_sends_no_client_details_unless_asked(hook):
    url, got = hook
    prefs.update({"webhook_url": url + "/hook"})
    assert notify.on_alert("P1", "Exchange at Bayu Capital exploited", wait=True) == "sent"
    assert "1 P1" in got[0][1]["text"] and "Bayu" not in got[0][1]["text"]
    prefs.update({"webhook_details": True})
    notify.on_alert("P1", "Exchange at Bayu Capital exploited", wait=True)
    assert "Bayu" in got[1][1]["text"]


def test_threshold_and_quiet_hours(hook):
    url, got = hook
    prefs.update({"webhook_url": url, "notify_min": "P2", "quiet_from": "22:00", "quiet_to": "07:00"})
    night, day = datetime(2026, 12, 11, 2, 0), datetime(2026, 12, 11, 9, 0)
    assert notify.on_alert("P3", "low", now=day, wait=True) == "queue only"
    assert notify.on_alert("P2", "held", now=night, wait=True) == "held" and not got
    assert notify.on_alert("P1", "urgent", now=night, wait=True) == "sent" and len(got) == 1
    assert notify.flush(now=night) == 0
    assert notify.flush(now=day) == 1 and "1 P2" in got[-1][1]["text"] and not notify.held()


def test_redirects_are_not_followed_and_failures_lose_nothing(hook):
    url, got = hook
    prefs.update({"webhook_url": url + "/redirect"})
    assert notify.on_alert("P1", "x", wait=True) == "failed"
    assert [p for p, _ in got] == ["/redirect"] and notify.last_delivery["why"] == "HTTP 302"
    notify._hold([{"priority": "P2", "title": "kept"}])
    assert notify.flush() == 0 and notify.held()


def test_offline_mode_stops_every_outgoing_connection(hook, monkeypatch):
    url, got = hook
    prefs.update({"webhook_url": url, "offline": True})
    assert notify.on_alert("P1", "x", wait=True) == "shown" and not got
    from core.agents import kev_watch
    from core.intel import sync
    from engine import model_manager
    monkeypatch.setattr(sync, "_download", lambda *a: pytest.fail("went online"))
    with pytest.raises(ConnectionError):
        kev_watch.load_catalogue("download")
    with pytest.raises(ConnectionError):
        model_manager.download_tier(next(iter(model_manager.TIERS)))
    monkeypatch.delenv("HF_HUB_OFFLINE", raising=False)


# ---- privacy ---------------------------------------------------------------------------------

def test_history_off_keeps_nothing():
    e = _eng()
    prefs.update({"save_history": False})
    store.append_chat_message(e, "user", "do not keep this")
    assert store.get_chat_history(e) == []


def test_secrets_are_masked_in_what_is_saved_and_exported(client):
    e = _eng()
    store.append_chat_message(e, "user", "config says management_password: admin123, customer IC 880101-14-5678, C2 203.0.113.9")
    saved = store.get_chat_history(e)[0]["content"]
    assert "admin123" not in saved and "880101-14-5678" not in saved and "203.0.113.9" in saved
    r = client.post("/export", json={"engagement_id": e, "kind": "message", "format": "md", "text": "password: Hunter2xyz!"}).json()
    assert r["masked_secrets"] == 1 and "Hunter2xyz" not in client.get(r["download_url"]).text
    prefs.update({"mask_secrets": False})
    store.append_chat_message(e, "user", "password: Hunter2xyz!")
    assert "Hunter2xyz!" in store.get_chat_history(e)[-1]["content"]


def test_old_chats_are_deleted_on_schedule():
    e = _eng()
    store.append_chat_message(e, "user", "old")
    store.append_chat_message(e, "user", "new")
    with store._conn() as c:
        c.execute("UPDATE chat_messages SET created_at = ? WHERE content = 'old'", ((datetime.now(timezone.utc) - timedelta(days=8)).isoformat(),))
    assert "chats_deleted" not in housekeeping.tick()
    prefs.update({"history_days": 7})
    assert housekeeping.tick()["chats_deleted"] >= 1
    assert [t["content"] for t in store.get_chat_history(e)] == ["new"]


def test_data_export_and_wipe(client):
    e = _eng()
    store.append_chat_message(e, "user", "hello")
    prefs.update({"webhook_url": "https://hooks.example.com/secret"})
    z = client.post("/settings/export-data", json={}).json()
    import io, zipfile
    data = zipfile.ZipFile(io.BytesIO(client.get(z["download_url"]).content))
    assert {"engagements.json", "chats.json", "alerts.json", "settings.json"} <= set(data.namelist())
    assert "hello" in data.read("chats.json").decode() and "hooks.example.com" not in data.read("settings.json").decode()
    assert client.post("/settings/wipe", json={"confirm": "yes"}).status_code == 400
    assert store.get_engagement(e)
    applock.set_pin(PIN)
    assert client.post("/settings/wipe", json={"confirm": "DELETE EVERYTHING"}).status_code == 403 and store.get_engagement(e)
    assert client.post("/settings/wipe", json={"confirm": "DELETE EVERYTHING", "pin": PIN}).status_code == 200
    assert store.list_engagements() == [] and applock.enabled() and audit.verify()["ok"]


def test_wipe_never_touches_a_folder_outside_the_data_folder(client, tmp_path_factory):
    """The report folder can be pointed at the user's own documents."""
    from core.config import settings
    mine = Path(settings.report_dir) / "my-thesis.docx"       # outside this test's data folder
    mine.write_text("precious")
    try:
        assert client.post("/settings/wipe", json={"confirm": "DELETE EVERYTHING"}).status_code == 200
        assert mine.exists()
    finally:
        mine.unlink()


# ---- advisor ---------------------------------------------------------------------------------

def test_rules_and_profile_reach_the_model_beside_the_question_not_in_the_system_prompt():
    e, other = _eng(), _eng()
    prefs.update({"org_rules": "Never suggest disabling TLS 1.2\n- Prefer zero trust", "strict_sources": True,
                  "answer_format": "incident", "profiles": {e: "Azure, Sentinel, FortiGate 7.4"}})
    m = rag.build_chat_messages(e, "How do we respond?")
    assert "Never suggest disabling TLS 1.2" in m[-1]["content"] and "FortiGate 7.4" in m[-1]["content"]
    assert "Preserve evidence" in m[-1]["content"] and "not verified" in m[-1]["content"]
    assert "TLS 1.2" not in m[0]["content"]
    assert "FortiGate 7.4" not in rag.build_chat_messages(other, "How do we respond?")[-1]["content"]


def test_defaults_add_nothing_to_the_prompt():
    assert rag.standing_instructions(_eng()) == ""


def test_chosen_standards_limit_what_is_retrieved():
    from core.frameworks import seed_all_frameworks
    from core import vectorstore
    seed_all_frameworks()
    q = "access control and authentication"
    free = {h["metadata"]["framework"] for h in vectorstore.query_frameworks_hybrid(q, 8)}
    only = {h["metadata"]["framework"] for h in vectorstore.query_frameworks_hybrid(q, 8, frameworks=["ISO_27001", "PCI_DSS"])}
    assert only and only <= {"ISO_27001", "PCI_DSS"} and not free <= only
    prefs.update({"frameworks": ["PCI_DSS"]})
    block = rag.build_context_block(_eng(), q)
    assert "[PCI_DSS" in block and "[NIST_CSF" not in block


@pytest.mark.parametrize("cmd,expected", [
    ("```bash\nsudo rm -rf /var/www\n```", "deletes files"), ("run `vssadmin delete shadows /all`", "deletes backups"),
    ("```\nwevtutil cl Security\n```", "destroys log evidence"), ("`netsh advfirewall set allprofiles state off`", "firewall off"),
    ("```\niptables -F\n```", "firewall off"), ("`DROP TABLE users`", "database data"), ("`Set-MpPreference -DisableRealtimeMonitoring $true`", "weakens"),
    ("```\ninterface Gi0/0\n shutdown\n```", "network down"),
])
def test_disruptive_commands_are_flagged(cmd, expected):
    assert expected in cmdguard.note(cmd)


@pytest.mark.parametrize("safe", ["Do not shut down the server.", "`Get-EventLog -LogName Security`", "```\niptables -L -n\nshow run\n```",
                                  "The attacker ran rm -rf on it.", "`no shutdown`", "Check `DELETE` requests in the IIS log."])
def test_ordinary_advice_is_not(safe):
    assert cmdguard.note(safe) == ""


def test_masking_gate_on_the_gold_set():
    from eval.redact_bench import GOLD, _fill
    secrets = masked = destroyed = 0
    for i in map(json.loads, GOLD.read_text(encoding="utf-8").splitlines()):
        out = redact.mask(_fill(i["text"]))[0]
        secrets += len(i["secrets"])
        masked += sum(_fill(x) not in out for x in i["secrets"])
        destroyed += sum(_fill(x) not in out for x in i["keep"])
    assert destroyed == 0 and masked / secrets >= 0.9


@pytest.mark.parametrize("unit", ["a-", "a.", "password-", "a@", "1.", "eyJ", "a://b:", "(1)a"])
def test_hostile_text_cannot_hang_fortis(unit):
    """Regression: masking took a minute on 20,000 characters of "a-"."""
    from core import lang, playbooks
    from core.agents import hunt
    from core.intel.feeds import Indicator
    text = unit * (20_000 // len(unit))
    m = hunt.Matcher([Indicator("domain", "evil.top"), Indicator("email", "a@evil.top"), Indicator("url", "http://evil.top/x")])
    for f in (lambda t: redact.mask(t), m.line, cmdguard.findings, playbooks.is_incident_question, lang.expand):
        t0 = time.perf_counter()
        f(text)
        assert time.perf_counter() - t0 < 2.0


def test_weakening_the_lock_needs_the_pin(client):
    client.post("/lock/pin", json={"pin": PIN})
    client.post("/settings", json={"lock_export": True})
    assert client.post("/settings", json={"lock_export": False}).status_code == 403
    assert client.post("/settings", json={"lock_minutes": 0}).status_code == 403
    assert prefs.get("lock_export") is True
    assert client.post("/settings", json={"lock_minutes": 15}).status_code == 200          # tightening or a neutral change is free
    assert client.post("/settings", json={"lock_export": False, "pin": PIN}).status_code == 200
