"""
Automated UI checks against a running Fortis server, driven through the
Chrome DevTools Protocol in headless Microsoft Edge or Chrome.

    python -m server.app --port 8798                       # terminal 1
    python eval/ui_audit.py axe   --axe axe.min.js --out docs/evaluation/a11y-axe.json
    python eval/ui_audit.py keys  --out docs/evaluation/a11y-keyboard.json
    python eval/ui_audit.py shot  --state model --width 390 --out shot.png

axe:  WCAG 2.2 A/AA (+ best-practice) audit with Deque's open-source
      axe-core (MPL-2.0, not vendored: download axe.min.js 4.10.x from
      cdnjs or npm and pass its path) across the main UI states.
keys: keyboard-only walkthrough: tabs through the page and every dialog,
      records each focus stop with its accessible name and whether a
      visible focus indicator is drawn.
shot: screenshot of one UI state at a given viewport width.
motion: walks the main interactions with motion on, with the computer set to
      reduce motion and with Settings set to less motion; every animation
      must be short, only progress indicators may loop, and the two reduced
      modes must move nothing.
filmstrip: frames of the priority queue opening, for the evidence folder.

Only the standard library and websocket-client (already installed with
Fortis's dependencies) are used.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import websocket

BROWSERS = [r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            shutil.which("chromium") or "", shutil.which("google-chrome") or ""]

# name -> JavaScript that brings the UI into that state
STATES = {
    "main": "",
    "model": "document.getElementById('model-btn').click()",
    "new-engagement": "document.getElementById('btn-new-eng').click()",
    "privacy": "document.getElementById('btn-privacy') && document.getElementById('btn-privacy').click()",
    "feedback": "document.getElementById('btn-feedback') && document.getElementById('btn-feedback').click()",
    "menu": "document.getElementById('menu-btn').click()",
    "queue": "document.getElementById('queue-btn').click()",
    "export": "document.getElementById('export-btn').click()",
    "link-preview": "{const a=document.createElement('a');a.href='https://example.com/x';document.getElementById('chat-inner').appendChild(a);a.click();}",
    **{f"settings-{t}": f"openSettings('{t}')" for t in ("security", "alerts", "advisor", "privacy", "reports", "look", "log", "about")},
}


class Browser:
    def __init__(self, port: int = 9337):
        exe = next((b for b in BROWSERS if b and Path(b).exists()), None)
        if not exe:
            sys.exit("Edge or Chrome is required")
        self.profile = tempfile.mkdtemp(prefix="fortis-ui-audit-")
        self.proc = subprocess.Popen([exe, "--headless=new", "--disable-gpu", f"--remote-debugging-port={port}",
                                      f"--user-data-dir={self.profile}", "about:blank"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(80):
            try:
                tabs = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/json").read())
                page = next(t for t in tabs if t["type"] == "page")
                break
            except Exception:
                time.sleep(0.25)
        self.ws = websocket.create_connection(page["webSocketDebuggerUrl"], timeout=600)
        self.n = 0
        self.cmd("Page.enable")

    def cmd(self, method, **params):
        self.n += 1
        self.ws.send(json.dumps({"id": self.n, "method": method, "params": params}))
        while True:
            m = json.loads(self.ws.recv())
            if m.get("id") == self.n:
                return m.get("result", {})

    def js(self, expr):
        r = self.cmd("Runtime.evaluate", expression=expr, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in r:
            raise RuntimeError(json.dumps(r["exceptionDetails"])[:500])
        return r.get("result", {}).get("value")

    def open(self, url, width=1440, height=1000, state="main", wait=4.0):
        self.cmd("Emulation.setDeviceMetricsOverride", width=width, height=height, deviceScaleFactor=1, mobile=width < 600)
        self.cmd("Page.navigate", url=url)
        time.sleep(wait)
        if STATES.get(state):
            self.js(STATES[state])
            time.sleep(1.5)

    def key(self, key, code, vk, shift=False):
        mods = 8 if shift else 0
        for t in ("rawKeyDown", "keyUp"):
            self.cmd("Input.dispatchKeyEvent", type=t, key=key, code=code, windowsVirtualKeyCode=vk, modifiers=mods)

    def screenshot(self, path):
        Path(path).write_bytes(base64.b64decode(self.cmd("Page.captureScreenshot", format="png")["data"]))

    def close(self):
        try:
            self.proc.kill()
            self.proc.wait(timeout=10)
        except Exception:
            pass
        shutil.rmtree(self.profile, ignore_errors=True)


AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]


def run_axe(b: Browser, url: str, axe_src: str, states):
    report = []
    for state, width in states:
        b.open(url, width=width, height=1000 if width > 600 else 844, state=state)
        b.js(axe_src + ";1")
        res = b.js("axe.run(document, {runOnly: {type: 'tag', values: %s}}).then(r => ({"
                   "violations: r.violations.map(v => ({id: v.id, impact: v.impact, help: v.help, "
                   "wcag: v.tags.filter(t => /^wcag\\d/.test(t)), nodes: v.nodes.length, "
                   "targets: v.nodes.slice(0, 5).map(x => x.target.join(' '))})), passes: r.passes.length,"
                   "incomplete: r.incomplete.map(v => v.id)}))" % json.dumps(AXE_TAGS))
        report.append({"state": state, "width": width, **res})
        print(f"{state:15s} {width:5d}px  violations={len(res['violations'])}  rules passed={res['passes']}"
              f"  needs manual review={len(res['incomplete'])}")
        for v in res["violations"]:
            print(f"     [{v['impact']}] {v['id']} x{v['nodes']}: {v['help']} {v['wcag']}")
            for t in v["targets"]:
                print(f"          {t}")
    return report


KEYS_JS = """(() => {
  const el = document.activeElement;
  if (!el || el === document.body) return null;
  const cs = getComputedStyle(el);
  const name = (el.getAttribute('aria-label') || el.labels?.[0]?.textContent || el.textContent || el.value
                || el.getAttribute('title') || el.placeholder || '').trim().replace(/\\s+/g, ' ').slice(0, 60);
  const ring = (cs.outlineStyle !== 'none' && parseFloat(cs.outlineWidth) > 0) || cs.boxShadow !== 'none';
  return {tag: el.tagName.toLowerCase(), id: el.id || null, name, visibleFocus: ring,
          dialog: el.closest('dialog') ? el.closest('dialog').id : null};
})()"""


def run_keys(b: Browser, url: str, max_stops=60):
    out = {}
    for state in ("main", "model", "new-engagement", "privacy", "feedback", "queue", "export", "settings-security", "settings-alerts", "settings-advisor", "settings-privacy"):
        b.open(url, state=state)
        if state == "main":
            b.js("document.activeElement && document.activeElement.blur(); 1")
        stops, seen = [], set()
        for _ in range(max_stops):
            b.key("Tab", "Tab", 9)
            time.sleep(0.08)
            s = b.js(KEYS_JS)
            if not s:
                continue
            k = (s["tag"], s["id"], s["name"])
            if k in seen:
                break  # wrapped round: the dialog traps focus / the page cycled
            seen.add(k)
            stops.append(s)
        missing_name = [s for s in stops if not s["name"]]
        no_ring = [s for s in stops if not s["visibleFocus"]]
        out[state] = {"stops": stops, "without_accessible_name": missing_name, "without_visible_focus": no_ring}
        print(f"{state:15s} focus stops={len(stops):3d}  unnamed={len(missing_name)}  no visible focus={len(no_ring)}")
        for s in no_ring + missing_name:
            print(f"     {s}")
        if state != "main":
            b.key("Escape", "Escape", 27)
            time.sleep(0.4)
            closed = b.js("!document.querySelector('dialog[open]')")
            out[state]["escape_closes"] = closed
            print(f"     Escape closes the dialog: {closed}")
    return out


# ---- motion ---------------------------------------------------------------------
# What the page does in each step of the walk, and what each animation may be.
MOTION_STEPS = [
    ("open the priority queue", "document.getElementById('queue-btn').click()"),
    ("close it", "dlgQueue.close()"),
    ("a reply with a table arrives", "addMsg('assistant', '### Sightings\\n\\n| a | b |\\n|---|---|\\n| 1 | 2 |\\n\\n- [ ] isolate the host')"),
    ("open Settings", "openSettings('security')"),
    ("switch to another Settings tab", "document.getElementById('tab-alerts').click()"),
    ("close Settings", "dlgSettings.close()"),
]
MAX_MS = 800          # duration + delay of any one animation
# loops are allowed only for something that shows work in progress
LOOP_OK = ("spin", "rp-indeterminate")
SNAPSHOT_JS = """(() => document.getAnimations().map((a) => {
  const t = a.effect ? a.effect.getComputedTiming() : {};
  const el = a.effect && a.effect.target;
  return {name: a.animationName || a.transitionProperty || a.constructor.name, kind: a.constructor.name,
          duration: t.duration, delay: t.delay || 0, iterations: t.iterations,
          target: el ? (el.id ? '#' + el.id : el.tagName.toLowerCase() + (el.className && el.className.baseVal === undefined ? '.' + String(el.className).split(' ')[0] : '')) : ''};
}))()"""


def run_motion(b: Browser, url: str) -> dict:
    """Walks the main interactions three times: as installed, with the
    computer set to reduce motion, and with Settings set to less motion,
    and records every animation that starts."""
    out = {}
    for mode in ("normal", "computer-reduce", "settings-reduce"):
        b.cmd("Emulation.setEmulatedMedia", features=[{"name": "prefers-reduced-motion",
                                                       "value": "reduce" if mode == "computer-reduce" else "no-preference"}])
        b.open(url, wait=1)
        # through the real setting, as a user would, then a fresh page
        b.js("fetch('/settings', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({motion: %s})}).then((r) => r.status)"
             % ('"reduce"' if mode == "settings-reduce" else '"system"'))
        b.open(url, wait=4)
        for _ in range(30):
            if b.js("typeof openSettings === 'function' && typeof addMsg === 'function' && document.documentElement.dataset.motion !== undefined"):
                break
            time.sleep(1)
        seen = []
        for label, action in MOTION_STEPS:
            b.js(action + "; 1")
            for _ in range(3):                      # animations start over a few frames
                time.sleep(0.06)
                for a in b.js(SNAPSHOT_JS) or []:
                    a["step"] = label
                    if a not in seen:
                        seen.append(a)
            time.sleep(0.9)
        moving = [a for a in seen if (a["duration"] or 0) > 1]
        too_long = [a for a in moving if a["duration"] != "Infinity" and a["iterations"] not in ("Infinity", None)
                    and (a["duration"] or 0) * (a["iterations"] or 1) + (a["delay"] or 0) > MAX_MS]
        loops = [a for a in moving if a["iterations"] == "Infinity" and a["name"] not in LOOP_OK]
        out[mode] = {"animations": len(moving), "too_long": too_long, "unexpected_loops": loops,
                     "names": sorted({a["name"] for a in moving}), "detail": moving}
        print(f"{mode:16s} animations={len(moving):3d}  longer than {MAX_MS} ms={len(too_long)}  loops={len(loops)}  "
              f"kinds: {', '.join(sorted({a['name'] for a in moving})) or 'none'}")
        for a in too_long + loops:
            print(f"     {a}")
    b.cmd("Emulation.setEmulatedMedia", features=[])
    b.js("fetch('/settings', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({motion: 'system'})}).then((r) => r.status)")
    return out


def filmstrip(b: Browser, url: str, out: str, times=(0, 60, 120, 200, 320, 520)) -> None:
    """Frames of the priority queue opening, taken by pausing every
    animation and moving it to each time: the same frames on every run."""
    from PIL import Image
    import io
    b.open(url, wait=4)
    b.js("document.getElementById('queue-btn').click(); 1")
    time.sleep(0.05)
    b.js("document.getAnimations().forEach((a) => a.pause()); 1")
    frames = []
    for t in times:
        b.js(f"document.getAnimations().forEach((a) => {{ a.currentTime = {t}; }}); 1")
        time.sleep(0.15)
        png = base64.b64decode(b.cmd("Page.captureScreenshot", format="png", clip={"x": 300, "y": 40, "width": 840, "height": 760, "scale": 0.5})["data"])
        frames.append((t, Image.open(io.BytesIO(png)).convert("RGB")))
    w, h = frames[0][1].size
    from PIL import ImageDraw
    sheet = Image.new("RGB", (w * len(frames) + 10 * (len(frames) + 1), h + 46), "white")
    d = ImageDraw.Draw(sheet)
    for i, (t, im) in enumerate(frames):
        x = 10 + i * (w + 10)
        sheet.paste(im, (x, 36))
        d.text((x, 10), f"{t} ms", fill="black")
    sheet.save(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("mode", choices=["axe", "keys", "shot", "motion", "filmstrip"])
    ap.add_argument("--url", default="http://127.0.0.1:8798")
    ap.add_argument("--axe", help="path to axe.min.js (axe mode)")
    ap.add_argument("--state", default="main", choices=sorted(STATES))
    ap.add_argument("--width", type=int, default=1440)
    ap.add_argument("--height", type=int, default=1000)
    ap.add_argument("--js", help="shot mode: JavaScript to run before capturing (e.g. scroll the chat)")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    b = Browser()
    try:
        if a.mode == "axe":
            if not a.axe:
                sys.exit("--axe path/to/axe.min.js is required")
            states = [(s, 1440) for s in ("main", "model", "new-engagement", "privacy", "feedback", "queue", "export", "link-preview")] + [
                (f"settings-{t}", 1440) for t in ("security", "alerts", "advisor", "privacy", "reports", "look", "log", "about")] + [
                ("menu", 390), ("main", 390), ("settings-security", 390), ("settings-privacy", 390)]
            res = run_axe(b, a.url, Path(a.axe).read_text(encoding="utf-8"), states)
        elif a.mode == "keys":
            res = run_keys(b, a.url)
        elif a.mode == "motion":
            res = run_motion(b, a.url)
        elif a.mode == "filmstrip":
            filmstrip(b, a.url, a.out or "filmstrip.png")
            res = None
        else:
            b.open(a.url, width=a.width, height=a.height, state=a.state)
            if a.js:
                b.js(a.js + ";1")
                time.sleep(1.0)
            b.screenshot(a.out or "shot.png")
            res = None
        if res is not None and a.out:
            Path(a.out).parent.mkdir(parents=True, exist_ok=True)
            Path(a.out).write_text(json.dumps(res, indent=1), encoding="utf-8")
    finally:
        b.close()


if __name__ == "__main__":
    main()
