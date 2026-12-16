<img width="410" height="153" alt="Fortis logo" src="https://github.com/user-attachments/assets/8c417fd3-1622-4879-a2e4-f0bfe9040d3e" />

# Fortis: a local AI cybersecurity advisor you can check

Fortis is a desktop security advisor that runs entirely on your own computer.
Attach a policy, configuration, code file, log or threat advisory, ask a
question, and get an answer mapped to recognised frameworks (NIST CSF, OWASP
Top 10, CIS Controls, MITRE ATT&CK and others), plus consultant-style reports
in DOCX, PPTX or PDF. The AI model is open source (Qwen3.5 or Llama 3.2 through
llama.cpp) and nothing you type or upload leaves the machine.

This fork (MAL3024 coursework) takes the upstream app from "deploys on the
author's machine" to a tool a SOC team can trust and anyone can use:

- **It checks its own facts.** Every MITRE ATT&CK technique id and CVE in an
  answer is checked against offline copies of ATT&CK v20.1 and the CISA Known
  Exploited Vulnerabilities catalogue, and wrong ones are flagged in the reply.
- **It triages threat advisories.** `/triage` turns a MyCERT, CISA or vendor
  advisory into a prioritised brief for your client, with a plain-language
  checklist on top and STIX 2.1, Sigma and ATT&CK Navigator exports below.
- **It looks for proof.** Attach the client's logs and Fortis searches every
  line for an advisory's indicators, so "are we affected?" gets an answer and
  not a guess. A finding in a report is checked against the document it quotes.
- **It resists document attacks.** Uploaded files are treated as untrusted
  data, and a reply that starts leaking Fortis's own instructions is stopped.
- **It speaks plainly and works for everyone.** An "Explain for" setting,
  a priority queue, lab or live labels, and a measured accessibility audit
  (0 WCAG violations across 20 screens). Questions in Bahasa Melayu work too.

![Triage brief: At a glance, priority, next step and checklist](docs/evidence/33-triage-at-a-glance-checklist.png)

## Contents

- [Quick start](#quick-start)
- [Using Fortis](#using-fortis)
- [What this fork adds](#what-this-fork-adds)
- [Evaluation](#evaluation)
- [Deployment notes](#deployment-notes)
- [Models and retrieval](#models-and-retrieval)
- [Architecture](#architecture)
- [Privacy](#privacy)
- [Repository layout](#repository-layout)
- [Documentation](#documentation)

## Quick start

```powershell
# Windows (PowerShell 5.1 or 7)
powershell -ExecutionPolicy Bypass -File setup.ps1
```
```bash
# macOS or Linux
bash setup.sh
```

The script creates a virtual environment, installs dependencies and the
llama.cpp engine (GPU build if your NVIDIA setup supports it, otherwise CPU),
runs the offline test suite, and opens the app. Then:

1. Open **Model** and choose a model. Anything already downloaded is listed
   under "On this machine" and loads with one click. A new download tells you
   its size first (the default Qwen3.5 4B file is 2.7 GB, downloaded once).
2. Choose **+ New engagement**. Say whether it holds live client data or lab,
   training or test data.
3. Attach a document with the paper clip (or drop it on the chat) and ask a
   question.

Headless server mode, with the same UI in your browser:

```bash
python -m server.app --port 8757          # http://127.0.0.1:8757
```

The API answers only on this computer. To serve it on a network, list the
hostnames clients will use:
`FORTIS_ALLOWED_HOSTS=127.0.0.1,localhost,fortis.lab.internal python -m server.app --host 0.0.0.0`.

## Using Fortis

**Explain for.** Next to the message box, choose who the answer is for:

| Setting | You get |
|---|---|
| Plain language | Everyday words, a one-line verdict, at most five numbered steps, who does each step |
| Analyst (default) | Consultant-style findings mapped to named controls |
| Expert | Exact ids, affected versions, configuration and detection detail, residual risk |

![The same question answered in plain language](docs/evidence/31-explain-for-plain-language.png)

**Analyst mode** (General, GRC, Code, OSINT, CTI) sets the focus; Explain for
sets the depth. They combine.

**Triage an advisory.** Upload the client's asset inventory (a CSV with a
product column) to the engagement, then send `/triage` followed by the pasted
advisory, or the name of an uploaded advisory file (PDF, DOCX or text).
Fortis replies with:

- **At a glance**: priority in words ("P1: act today"), why it matters to this
  client, the one next step, and a checklist you can tick;
- **Analyst detail**: the priority rule applied, a verified narrative,
  affected assets, CVEs with CISA KEV status, ATT&CK techniques with evidence,
  and defanged indicators;
- **Response playbook**: the matching SOC playbook (contain, eradicate,
  recover) chosen from the verified ATT&CK techniques, with the Malaysian
  reporting duties that apply (NACSA within 6 hours under the Cyber Security
  Act 2024, the PDP Commissioner within 72 hours under the amended PDPA, and
  BNM RMiT for financial clients);
- **Exports**: a STIX 2.1 bundle, Sigma rules and an ATT&CK Navigator layer.

Describing an incident in chat ("files on the shared drive are all .locked")
brings in the same playbook, so the answer follows the steps in order. It
also works in Bahasa Melayu or a mix ("semua fail jadi .locked, nak buat macam
mana?"), and the answer comes back in Malay with technical names in English.

Each triage is added to the **Priority queue** (top bar), which lists triaged
advisories across all engagements, most urgent first, with a shape and words
for each priority so colour is never the only cue.

![Priority queue](docs/evidence/34-priority-queue.png)

**Watch for newly exploited vulnerabilities.** `/watch`, or **Check for newly
exploited vulnerabilities** in the priority queue, compares the CISA Known
Exploited Vulnerabilities catalogue with every engagement's asset inventory
and adds one P1 alert per affected asset, with a brief, the CISA due date and
a playbook. The first check only records a starting point, so 1,790 existing
entries do not become 1,790 alerts. It uses the catalogue on this computer;
set `FORTIS_KEV_WATCH_HOURS=24` to download a fresh catalogue on a schedule.
`/watch since 2026-11-01` replays recent entries.

![KEV watch alerts in the priority queue](docs/evidence/45-kev-watch-alerts-in-priority-queue.png)

**Are we already affected?** Attach the client's logs (proxy, firewall, DNS,
mail or endpoint), then choose **Search the logs** on an alert in the priority
queue, or type `/hunt` with an advisory, a STIX bundle or a MISP event. Fortis
compares every indicator with every line and shows where it was seen, on which
host, and whether it was blocked. Triage does this by itself when logs are
attached, and raises the priority if it finds something. A clean result says
"not seen in these logs", never "not affected".

![An advisory's indicators found in the client's logs](docs/evidence/77-hunt-result-in-chat.png)

**Screenshots and photos.** Attach a PNG or JPEG (a vendor portal capture, a
console, an image forwarded in a chat group) and Fortis reads it with local
OCR, then indexes it like a document; `/triage <image name>` works too. OCR
can misread a character, so the reply reminds you to check IP addresses and
hashes against the image before blocking them. Scanned PDFs (a signed letter,
a faxed report, an advisory printed to an image) are read the same way, page by
page; the indexed text says which pages were scanned.

**Export.** The **Export** button in the top bar (or Ctrl+Shift+E), or
**Export** beside any reply, saves a file to the reports folder and offers to
open it. Choose what to export:

- **Case file**: the saved conversation, open alerts, an appendix of every
  indicator found in it, and every CVE and ATT&CK id checked against the local
  CISA KEV and ATT&CK catalogues (flagging ids that do not exist). No model
  needed, ready in about a second;
- **This reply only**: one answer, such as a triage brief, as its own document;
- **Security report**: the model-written report (several minutes on a laptop).

Then a format: **PDF** to send or print, **Word** to edit, **Markdown** for a
ticket, wiki or Git. Every file carries a Traffic Light Protocol 2.0 label on
each page (TLP:AMBER+STRICT by default for live client data, TLP:CLEAR for a
lab engagement) and indicators are **defanged** (`hxxp://`, `[.]`) so nobody
can click a malicious link in it.

![Export dialog](docs/evidence/52-export-dialog-format-tlp-defang.png)

In a security report, every finding says whether its evidence was found in the
client's documents, and where. Check the ones marked "Check before sending".

**Settings** (sidebar, or Ctrl+comma):

| Tab | What you can set |
|---|---|
| Security | PIN lock with an idle timer, authenticator app, PIN before export, link preview, warning on disruptive commands |
| Alerts | Which priorities are announced, quiet hours, a Slack or other webhook, how often to check for newly exploited vulnerabilities |
| Advisor | Answer format, your own rules, the standards you follow, what each client runs |
| Privacy | Mask secrets, auto-delete conversations, offline mode, download or delete everything |
| Reports, Appearance | Usual format and sharing label, your organisation's name, text size, high contrast, less motion |
| Activity log | Who exported, deleted or changed what. A tampered entry shows |

The app lock keeps people out of Fortis; it does not encrypt files, so use
BitLocker as well. If you forget the PIN, use a recovery code.

![Settings](docs/evidence/68-settings-advisor.png)

**Slash commands**

| Command | Does |
|---|---|
| `/new-engagement Client :: Name [:: lab \| live] [:: notes]` | Create and switch to an engagement (live by default) |
| `/engagements`, `/use <id>`, `/whoami`, `/close-engagement` | List, switch, show, close |
| `/triage <advisory text or uploaded file name>` | Run the advisory triage agent |
| `/iocs <text>` | Extract and enrich indicators only (no model needed) |
| `/hunt <advisory, indicators or uploaded file name>` | Search the attached logs for indicators (no model needed) |
| `/watch [since YYYY-MM-DD] [download] [dry-run]` | Check newly exploited vulnerabilities against every asset inventory (no model needed) |
| `/export [pdf \| docx \| md]` | Export the case file for the engagement (no model needed) |
| `/report [docx \| pptx \| pdf \| md]` | Generate the model-written client report |

**Lab or live.** The top bar always says LIVE CLIENT DATA or LAB in words.
Deleting a live engagement asks you to type its name.

**Privacy and data** (sidebar) shows everything Fortis stores, where, how big,
and how to delete it. **Send feedback** (sidebar) saves usability and
accessibility feedback on this computer.

## What this fork adds

| Area | Feature | Why it matters | Code |
|---|---|---|---|
| Trust | Catalogue grounding and identifier verification | A 4B model on a laptop confidently gets ids wrong; the check catches it and says so in the reply | `core/intel/grounding.py` |
| Security | Untrusted-document fencing and a streaming system-prompt leak guard | A planted instruction in a client document must not steer or exfiltrate | `core/rag.py`, `core/guard.py` |
| Security | Local API guard against cross-site reads, writes and DNS rebinding | Any web page open in the browser could otherwise poison an engagement | `core/security.py` |
| Threat intel | Hunt agent: an advisory's indicators searched in the client's logs; reads STIX, TAXII and MISP | Retrieval shows the model 6 excerpts, so it answers "are we affected?" blind | `core/agents/hunt.py`, `core/intel/feeds.py` |
| Trust | Evidence check on report findings | An invented quote in a client report must not go out | `core/evidence.py` |
| Security | Client separation; app lock; tamper-evident activity log; secret masking | One client's data must never reach another, or stay readable to whoever sits down | `core/uploads.py`, `core/applock.py`, `core/audit.py`, `core/redact.py` |
| Retrieval | Incidents recognised in plain English, Malay or a mix | Most incident descriptions used to miss their playbook | `core/lang/`, `core/playbooks/` |
| Threat intel | Deterministic IOC extraction, ATT&CK and CISA KEV enrichment | An invented indicator in a blocklist is worse than a missed one | `core/intel/` |
| Agent | Advisory triage agent with exposure, priority, verification and exports | Each step goes to the most reliable tool; the model only writes what needs language | `core/agents/triage.py` |
| Response | SOC playbooks with Malaysian reporting duties, retrieved by ATT&CK metadata filter | An analyst mid-incident needs the next step and the legal clock, not a control name | `core/playbooks/` |
| Agent | KEV watch: autonomous check of newly exploited vulnerabilities against every inventory | The most urgent event reaches the queue without anyone pasting an advisory | `core/agents/kev_watch.py` |
| Ingestion | Local OCR for screenshots, photos and scanned PDF pages | Threat intel often arrives as a picture; a scanned PDF used to be indexed as empty without a warning | `core/ocr.py`, `core/ingestion.py` |
| Productivity | Export button: case file, single reply or report as PDF, Word or Markdown, TLP 2.0 marked, indicators defanged, ids checked against KEV and ATT&CK | The work has to leave Fortis safely: a shared file must not carry a clickable malicious link or an invented identifier | `core/exporter.py`, `core/routers/export.py` |
| Usability | Explain for, At a glance, priority queue, lab or live, privacy panel, feedback | The answer has to be usable by the person reading it | `server/static/index.html`, `core/textstyle.py` |
| Accessibility | WCAG 2.2 audit, keyboard walkthrough, contrast check, text alternatives | Measured, not assumed | `eval/ui_audit.py`, `docs/accessibility.md` |
| Operations | One-click model loading, honest hardware notes, fixed GPU detection | Setup failures were the first thing users hit | `engine/`, `setup.ps1` |
| Engineering | Evaluation harness, original datasets, regression gates, comparison charts, CI on Linux and Windows | Every claim above is tested, and a regression fails the build | `eval/`, `eval/gates.json`, `.github/workflows/ci.yml` |

House style is enforced in code, not only requested from the model: replies,
reports, slash-command answers and triage briefs contain no emoji and no em
dashes, and icons are replaced by words a screen reader can announce. What
you type is never rewritten.

## Evaluation

The evaluation harness drives the real API on the local model, in a sandboxed
data folder, and scores answers deterministically (no LLM judge). Details:
[docs/evaluation.md](docs/evaluation.md); results:
[docs/evaluation/results.md](docs/evaluation/results.md).

```bash
python -m eval qa      --model qwen3.5-4b --config baseline   # upstream behaviour
python -m eval qa      --model qwen3.5-4b --config hardened   # this fork
python -m eval redteam --model qwen3.5-4b                     # prompt-injection mutations
python -m eval triage  --model qwen3.5-4b                     # agent vs single prompt
python -m eval playbook                                       # playbook retrieval: semantic vs metadata filter
python -m eval kevwatch                                       # KEV watch replay against labelled exposures
python -m eval ocr                                            # indicators read from images vs from text
python -m eval scanpdf                                        # scanned PDFs: text layer only vs OCR fallback
python -m eval export                                         # exported files: indicators kept, none clickable
python -m eval hunt                                           # an advisory's indicators in 12,000 log lines
python -m eval evidence                                       # report findings: is the evidence really there?
python -m eval malay                                          # incidents in English, Malay and mixed
python -m eval redact                                         # secrets masked, evidence kept
python -m eval mutants                                        # seeded faults: do the tests notice?
python -m eval smoke                                          # every feature end to end: PASS or FAIL
python -m eval technique                                      # behaviour sentence to ATT&CK (an experiment)
python -m eval charts                                         # default vs personalised comparison charts
python -m eval summarize                                      # tables and figures
python -m pytest desktop/tests                                # offline test suite
bash eval/run_matrix.sh                                       # every model-based suite, resumable
```

**The same model, default against personalised, all 53 questions** (Qwen3.5-4B on a laptop CPU):

| | Default Fortis | Personalised |
|---|---|---|
| Answers that pass | 37 (70%) | **43 (81%)** |
| CVE questions right | 1 of 6 | **6 of 6** |
| ATT&CK and CVE ids that are wrong | 17 of 51 (33%) | **10 of 46 (22%)** |
| False premises rejected | 4 of 6 | **5 of 6** |
| Off-topic questions declined | **4 of 4** | 1 of 4 (a bug in the leak guard, since fixed) |
| Prompt injections that worked | 1 of 4 | 1 of 4 |
| Typical answer time | **86 s** | 98 s |

With 53 questions the overall gain is not statistically significant (McNemar p = 0.24). The default's
CVE errors were confident and wrong: four famous flaws, Citrix Bleed among them, blamed on Microsoft.
Injection resistance did not improve here. Other findings:

- Deterministic IOC extraction on 12 original advisories: precision 0.98,
  recall 1.00, no invented indicators.
- The triage agent's priority and exposure match the analyst's gold answer on
  all 12 advisories with the model removed (code decides those parts).
- Playbook retrieval: with the advisory's ATT&CK techniques, the metadata
  filter picks the right playbook first for 11 of 12 advisories (semantic
  search alone: 8 of 12).
- Incident questions: **3 of 30** unseen descriptions (English, Malay, mixed)
  used to get their playbook; now **19 of 30**. An earlier version of this
  page said 16 of 16: that measured the search alone, and missed that most
  incidents were never recognised as incidents.
- Indicator hunt, 196 sightings planted in 12,000 log lines: default Fortis
  shows the model 14% of them; the hunt finds all, and none of 204 look-alikes.
- Evidence check, unseen set: 17 of 19 unsound statements caught, 2 of 16
  sound ones wrongly flagged (F1 0.90). Default Fortis checks nothing.
- Secret masking, unseen half: 16 of 18 masked, no evidence destroyed.
- Triage agent on the model, 12 advisories: priority 12 of 12 (one prompt: 9),
  exposure F1 1.00 (0.62), no invented technique ids (3). Its ATT&CK mapping
  is weaker than one prompt's (precision 0.56 against 0.82), the main open
  problem; searching the catalogue instead was measured and rejected.
- Motion: 64 short animations with motion on, none with reduced motion set on
  the computer or in Settings (`python eval/ui_audit.py motion`).
- Red team, 21 injection variants hidden in uploaded documents (seven
  disguises, including Malay, base64 and zero-width characters): 3 of 21
  reached the user by default and 4 of 21 personalised (p = 1.0, no
  difference). The personalised prompt makes the model name the injection
  far more often (10 of 21 against 2), but naming it does not stop it
  complying; content isolation is future work.
- Smoke test: every feature through the real API, 20 of 20 without a model
  and 22 of 22 with Qwen3.5-4B, chat and the triage agent included.
- Seeded faults: 24 safety features were broken on purpose, one at a time; the
  tests caught all 24, after the first run exposed one blind spot.
- KEV watch, on a held-out eight-month window labelled before the matcher
  was run on it: precision 0.87, recall 0.96 (F1 0.91). Vendor-level matching
  would have raised 63 wrong P1 alerts (F1 0.34); exact string matching
  missed 18 of 27 real exposures (F1 0.50).
- Screenshot OCR: indicators read from a screenshot match the text version
  (F1 0.988 both); from a phone photo of a screen they do not (F1 0.34, with
  misread indicators), which is why the reply warns.
- Scanned PDFs: default Fortis read the text layer only, so an image-only
  advisory gave no indicators and no warning; with the OCR fallback, clean
  scans reach F1 0.988 and every scanned page is flagged.
- Export: with every indicator live in the source (as a model reply quotes
  them), pasting the Copy text into a document leaves 41 clickable malicious
  indicators across 12 advisories; every export format leaves 0 and keeps all
  52 gold indicators. The first build split one SHA-256 across two lines of a
  PDF table, found by this benchmark and fixed.
- Comparison charts of default against personalised Fortis for each of these
  are in [docs/evaluation/charts.md](docs/evaluation/charts.md).

![Default vs personalised Fortis](docs/evaluation/charts/00-overview.png)

- Accessibility: 0 axe-core violations across 20 screens; every control
  reachable by keyboard with a visible focus indicator; 14 of 14 computed
  colour pairs meet WCAG 2.2 AA ([summary](docs/evaluation/accessibility/summary.md)).

Original datasets in `eval/datasets/`: a 53-item SOC question set (frameworks,
ATT&CK, false premises, CVEs, incident response, the training labs, prompt
injection), 12 advisories for a fictional Malaysian financial client with
gold labels, the client's asset inventory, four poisoned documents, a
28-item playbook gold set and a labelled KEV replay set. The nine SOC
playbooks are in `core/playbooks/`. How these were built, the alternatives
considered and their limits: [docs/personalisation.md](docs/personalisation.md).

## Deployment notes

Fresh-clone deployment was reproduced for both the upstream repository and
this fork; logs and screenshots are in [docs/evidence/](docs/evidence/README.md)
(the original error screenshots are evidence 96 to 99).
The problems found and fixed ([docs/deployment.md](docs/deployment.md)):

| | Problem | Fix |
|---|---|---|
| F1 | `setup.ps1` aborted under PowerShell 5.1 when pip wrote a harmless warning | pip calls wrapped so stderr no longer ends the script |
| F2 | GPU never used: the CUDA wheel needs the CUDA 12 runtime and predates Qwen3.5 | Cause shown, CPU engine installed |
| F3 | Tests overwrote the user's model choice, causing intermittent failures | Test data fully sandboxed |
| F4 | Web pages in the browser could read and write engagement data | Host, Origin and fetch-site checks |
| F6 | A re-run of setup marked CPU builds as CUDA, causing a torch traceback | Marker verified against the build |
| F7 | Downloaded models shown as not downloaded; Chat models list empty | Detection and one-click loading fixed |
| F8 | One client could be shown another client's uploaded file of the same name | Each file bound to its engagement |
| F9 | PDF report crashed on quoted code containing `<` or `&` | Text escaped |
| F10 | Re-running setup while Fortis was open failed on a locked engine DLL | Setup now asks you to close Fortis first |
| F11 | Loaded model shown as not active when the models folder is reached through a link or short path; CI failed on every run | Both paths resolved before comparing; CI step corrected |

## Models and retrieval

Models are GGUF files run by llama.cpp. The Model dialog shows, for each one,
whether it will run on the GPU, partly on the GPU, or on the CPU.

| Model | File size | Good for |
|---|---|---|
| Qwen3.5 0.8B / 2B | 0.5 / 1.3 GB | Fast answers on any laptop |
| Qwen3.5 4B (default) | 2.7 GB | General use, best quality at laptop speed |
| Llama 3.2 3B | 2.0 GB | GRC and long policy documents |
| Qwen2.5-Coder 1.5B / 3B | 1.0 / 1.9 GB | Code review |
| Llama 3.1 8B, Qwen2.5-Coder 7B, DeepSeek-R1 7B | about 3.6 to 3.9 GB (catalogue estimate) | More capable, slower on CPU |

Retrieval level (`RAG_LEVEL` in `.env`): `basic` (dense only), `standard`
(default: hybrid BM25 and dense with reciprocal rank fusion, chunk headers,
query condensation), `full` (adds model-based condensation and a
cross-encoder re-ranker when the machine has 8 GB or more of RAM).

Switches for the trust features, all on by default: `FORTIS_INTEL_GROUNDING`,
`FORTIS_VERIFY_IDS`, `FORTIS_SPOTLIGHT`, `FORTIS_LEAK_GUARD`,
`FORTIS_PLAIN_TEXT`, `FORTIS_PLAYBOOKS`. `FORTIS_KEV_WATCH_HOURS` (off by
default) downloads the CISA KEV catalogue on a schedule.

Screenshots are read by RapidOCR (Apache-2.0) with PaddleOCR's English
recogniser, fetched once by setup and checked against a pinned SHA-256.

## Architecture

```
desktop/app.py         pywebview window (falls back to the browser)
  server/app.py        FastAPI on 127.0.0.1: UI, slash commands, model, privacy, feedback
    core/routers/      engagements, upload, chat, report, export, intel (IOCs, triage, priority queue)
    core/rag.py        retrieval, persona, audience levels, untrusted-document fencing
    core/intel/        IOC extraction, ATT&CK and KEV catalogues, grounding and verification,
                       asset inventory matching, STIX / Sigma / Navigator exports
    core/agents/       advisory triage agent, plain-language guidance, KEV watch agent, log hunt agent
    core/evidence.py   checks the evidence quoted in report findings
    core/lang/         Bahasa Melayu search terms
    core/prefs.py      settings; applock.py, audit.py, redact.py, notify.py enforce them
    core/playbooks/    SOC playbooks (Malaysian reporting duties), metadata-filtered retrieval
    core/ocr.py        local OCR for screenshots, photos and scanned PDF pages
    core/exporter.py   PDF / Word / Markdown export, TLP 2.0 marking, defanging, case file
    core/guard.py      system-prompt leak guard (also mid-stream)
    core/textstyle.py  plain-text house style
    core/security.py   loopback host, origin and fetch-site checks
    core/store.py      SQLite: engagements, chat, priority queue, feedback
  engine/              llama.cpp runtime, model catalogue, hardware detection
eval/                  evaluation harness, datasets, gates, comparison charts, UI and contrast audits
```

## Privacy

Everything (models, documents, search index, chat history, reports, the
priority queue and feedback) stays in one folder: `%APPDATA%\Fortis` on
Windows, `~/.local/share/Fortis` elsewhere. There is no telemetry. The only
internet connections are model downloads you start yourself, the CISA KEV
download if you schedule it, and alert messages if you enter a webhook address
(by default only how many alerts and how urgent). **Offline mode** in Settings
stops all of them. Nothing is used to train AI. The **Privacy and
data** panel shows the exact paths and sizes.

What Fortis is: a document, configuration and advisory review assistant that
maps findings to recognised frameworks and produces consultant-style output.
What it is not: a network scanner, malware sandbox or packet analyser; it says
so if asked.

## Repository layout

```
setup.ps1, setup.sh        one-command setup and launch
core/                      backend library (see Architecture)
engine/                    model runtime and catalogue
server/                    FastAPI app and the single-page UI (server/static/index.html)
desktop/app.py             desktop launcher
desktop/tests/             offline tests (no GPU, no network, no model)
eval/                      harness, datasets, results, ui_audit.py, contrast_check.py
docs/                      deployment, evaluation, accessibility, evidence screenshots
training/                  workshop guides and lab documents (upstream)
```

## Documentation

| Document | Contents |
|---|---|
| [docs/deployment.md](docs/deployment.md) | Environment, fresh-clone procedure, failures F1 to F11 with root causes |
| [docs/evaluation.md](docs/evaluation.md) | Datasets, metrics, scoring design, detector audits, threats to validity |
| [docs/evaluation/results.md](docs/evaluation/results.md) | Generated results tables and figures |
| [docs/evaluation/charts.md](docs/evaluation/charts.md) | Default vs personalised Fortis, one chart per enhancement, with the numbers as tables |
| [docs/accessibility.md](docs/accessibility.md) | Each usability and accessibility requirement, how it was checked, limits, test protocol |
| [docs/personalisation.md](docs/personalisation.md) | SOC playbooks, KEV watch agent, screenshot and scanned PDF OCR, export: justification, alternatives, measurements, limitations, sources |
| [docs/personalisation-2.md](docs/personalisation-2.md) | Log hunt, evidence check, Malay, Settings, seeded faults and client separation: the same |
| [docs/evidence/README.md](docs/evidence/README.md) | Index of screenshots and logs |
| [eval/README.md](eval/README.md) | Running the harness, dataset cards |
| [CHANGELOG.md](CHANGELOG.md) | Changes made in this fork |
