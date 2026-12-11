"""
Seeded faults: do the tests notice when a safety feature breaks?

    python -m eval mutants --out eval/results/mutants/v1     # 15 to 30 minutes, no model

A passing suite proves little if it would also pass with the feature
broken. Each fault below is a realistic mistake in one safety-relevant
function: a check left out, a comparison reversed, an old bug brought back.
The suite is run once per fault, with only that fault in place
(FORTIS_MUTANT, applied by desktop/tests/conftest.py); it should fail. The
share it catches is the detection rate, and each survivor is a blind spot
to close, which is the point of running this.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable, Dict, Tuple

ROOT = Path(__file__).resolve().parent.parent


def _ioc():
    from core.intel import ioc
    return ioc


def _m_ioc_any_tld():
    _ioc()._valid_domain = lambda host, strong_signal: "." in host


def _m_ioc_no_refang():
    _ioc().refang = lambda t: t


def _m_ioc_versions():
    _ioc()._VERSION_PREFIX_RE = re.compile(r"(?!)")


def _m_grounding_all_valid():
    from core.intel import enrich, grounding
    enrich.technique_status = lambda t: "valid"
    grounding.technique_status = lambda t: "valid"


def _m_fence_off():
    from core import rag
    rag._fence = lambda label, text: f"{label}\n{text}"


def _m_origin_guard():
    from core import security
    security.check_request = lambda headers, allowed: None


def _m_leak_guard():
    from core.routers import chat
    chat.redact = lambda reply, system: (reply, False)


def _m_priority_ignores_exposure():
    from core.agents import triage
    real = triage.assign_priority
    triage.assign_priority = lambda kev, exposures, targeted: real(kev, [], targeted)


def _m_hunt_never_raises():
    from core.agents import hunt
    hunt.priority_of = lambda s: "P4" if s else ""


def _m_hunt_substring():
    from core.agents import hunt

    def line(self, text):
        return [(k if k != "hash" else "hash", v) for k, d in self.exact.items() for key, v in d.items() if key in text.lower()]
    hunt.Matcher.line = line


def _m_hunt_blocked():
    from core.agents import hunt
    hunt.outcome_of = lambda line: "blocked"


def _m_hunt_clean_means_safe():
    from core.agents import hunt
    real = hunt.render
    hunt.render = lambda r, links: real(r, links).replace("it does not prove the client is unaffected", "the client is not affected")


def _m_feed_stale():
    from core.intel import feeds
    feeds._parse_date = lambda s: None


def _m_uploads_by_name():
    """The real bug fixed in this round: another client's file."""
    from core import uploads
    from core.config import settings

    def raw(engagement_id, filename):
        hits = [os.path.join(settings.upload_dir, n) for n in os.listdir(settings.upload_dir) if n.endswith("_" + filename)]
        return max(hits, key=os.path.getmtime) if hits else None
    uploads.raw_upload = raw
    from core.routers import intel
    intel.raw_upload = raw


def _m_kev_vendor():
    from core.agents import kev_watch
    kev_watch.match_rule = kev_watch.match_vendor
    kev_watch.MATCHERS["fortis"] = kev_watch.match_vendor


def _m_kev_repeat():
    from core.agents import kev_watch
    real = kev_watch.load_state
    kev_watch.load_state = lambda: {**real(), "alerted": []}


def _m_export_live():
    from core import exporter
    exporter.defang_text = lambda t: (t, 0)


def _m_export_tlp():
    from core import exporter
    exporter.default_tlp = lambda eng: "TLP:CLEAR"


def _m_evidence_accepts():
    from core import evidence
    evidence.check = lambda ev, docs, src=None: evidence.Check("found", "x", 1)


def _m_evidence_numbers():
    from core import evidence
    evidence._hard = lambda w: False


def _m_redact_off():
    from core import redact
    redact.mask = lambda t: (t, [])


def _m_redact_hashes():
    from core import redact
    real = redact.mask
    redact.mask = lambda t: (re.sub(r"\b[0-9a-f]{32,64}\b", "[masked]", real(t)[0]), [])


def _m_lock_open():
    from core import applock
    applock.is_locked = lambda now=None: False


def _m_audit_blind():
    from core import audit
    audit._link = lambda key, prev, i, at, action, detail: "x"


FAULTS: Dict[str, Tuple[str, Callable]] = {
    "ioc-any-tld": ("file names such as run.exe become domains", _m_ioc_any_tld),
    "ioc-no-refang": ("defanged indicators are no longer read", _m_ioc_no_refang),
    "ioc-versions": ("version numbers become IP addresses", _m_ioc_versions),
    "grounding-all-valid": ("every invented ATT&CK id counts as real", _m_grounding_all_valid),
    "fence-off": ("uploaded documents are no longer fenced", _m_fence_off),
    "origin-guard-off": ("any web page can call the local API", _m_origin_guard),
    "leak-guard-off": ("the system prompt can be printed", _m_leak_guard),
    "priority-no-exposure": ("the asset inventory is ignored", _m_priority_ignores_exposure),
    "hunt-never-raises": ("indicators in the logs do not raise the priority", _m_hunt_never_raises),
    "hunt-substring": ("look-alike addresses match", _m_hunt_substring),
    "hunt-all-blocked": ("every connection is read as blocked", _m_hunt_blocked),
    "hunt-clean-is-safe": ("a clean search is reported as not affected", _m_hunt_clean_means_safe),
    "feed-stale": ("expired indicators are still used", _m_feed_stale),
    "client-mix-up": ("one client's file is used for another", _m_uploads_by_name),
    "kev-vendor": ("KEV alerts match on vendor alone", _m_kev_vendor),
    "kev-repeat": ("the same KEV alert is raised again", _m_kev_repeat),
    "export-live": ("exported files keep clickable links", _m_export_live),
    "export-tlp": ("live client data is labelled TLP:CLEAR", _m_export_tlp),
    "evidence-accepts": ("invented report evidence passes", _m_evidence_accepts),
    "evidence-numbers": ("changed numbers in evidence pass", _m_evidence_numbers),
    "redact-off": ("passwords stay in saved chats", _m_redact_off),
    "redact-hashes": ("masking destroys file hashes", _m_redact_hashes),
    "lock-open": ("the app lock does not lock", _m_lock_open),
    "audit-blind": ("a changed activity log is not noticed", _m_audit_blind),
}


def apply(name: str) -> None:
    FAULTS[name][1]()


def _suite(mutant: str = "", where: str = "desktop/tests", skip=()) -> Tuple[bool, str, float]:
    t0 = time.perf_counter()
    env = {**os.environ, "FORTIS_MUTANT": mutant, "PYTHONIOENCODING": "utf-8"}
    for k in list(env):                       # the sandbox of this run is not the suite's
        if k.startswith(("FORTIS_", "CHROMA_", "DB_PATH", "UPLOAD_DIR", "REPORT_DIR", "RAG_", "EMBEDDING_", "RERANK_")) and k != "FORTIS_MUTANT":
            env.pop(k)
    r = subprocess.run([sys.executable, "-m", "pytest", where, "-x", "-q", "-p", "no:warnings", "-p", "no:cacheprovider",
                        *(f"--ignore={s}" for s in skip)],
                       cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
    m = re.search(r"^FAILED (?:desktop[/\\]tests[/\\])?(\S+)", r.stdout, re.M)
    return r.returncode == 0, m.group(1) if m else (r.stdout.strip().splitlines() or [""])[-1][:80], round(time.perf_counter() - t0, 1)


def _detect(name: str) -> Tuple[bool, str, float]:
    """Caught only if the failing test file fails with the fault and passes
    without it. The first run credited two faults to an unrelated test that
    had failed once by chance; a lucky failure is not detection."""
    skip, total = [], 0.0
    for _ in range(3):
        passed, test, secs = _suite(name, skip=skip)
        total += secs
        if passed:
            return False, "", total
        path = "desktop/tests/" + test.split("::")[0]
        with_fault, named, s1 = _suite(name, path)
        without, _, s2 = _suite("", path)
        total += s1 + s2
        if not with_fault and without:
            return True, named, total
        skip.append(path)
    return False, "only unconfirmed failures", total


def run(out_dir: Path, *, meta: Dict = None, only=None) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / "results.jsonl"
    done = {json.loads(l)["fault"] for l in out.read_text(encoding="utf-8").splitlines()} if out.exists() else set()
    ok, why, secs = _suite()
    if not ok:
        raise SystemExit(f"The suite fails without any fault ({why}); fix that first.")
    print(f"no fault: suite passes ({secs:.0f} s)", flush=True)
    for name, (what, _) in FAULTS.items():
        if name in done or (only and name not in only):
            continue
        caught, test, secs = _detect(name)
        rec = {"fault": name, "what": what, "caught": caught, "by": test, "seconds": round(secs, 1)}
        with out.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
        print(f"{'caught  ' if caught else 'SURVIVED'} {name:22} {what:52} {test}", flush=True)
    rows = [json.loads(l) for l in out.read_text(encoding="utf-8").splitlines()]
    caught = sum(r["caught"] for r in rows)
    (out_dir / "run.json").write_text(json.dumps({**(meta or {}), "suite": "mutants", "summary": {
        "faults": len(rows), "caught": caught, "rate": round(caught / len(rows), 3),
        "survivors": [r["fault"] for r in rows if not r["caught"]]}}, indent=1), encoding="utf-8")
    print(f"caught {caught} of {len(rows)}")
    return out_dir
