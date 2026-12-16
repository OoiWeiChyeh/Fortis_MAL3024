# Changelog: Fortis_MAL3024 fork

Changes made in this fork on top of upstream `kenobicjj/Fortis` @ `20dfe52`.
Dates are commit dates; see `git log` for the full record.

## CI repaired (2026-12-16)

- Fixed: the loaded model showed as not active, and was reloaded on every
  click, when the models folder is reached through a link or a Windows short
  path. Paths are now resolved before they are compared (F11).
- Fixed: the last CI step could not import `core`. Every CI run had failed
  since 26 November because of these two faults.
- Regression test that fails on any machine, not only on the CI runner.

## Deployment evidence and setup guard (2026-12-15)

- `setup.ps1` stops with a clear message when Fortis is still running from the
  same folder, instead of failing on a locked engine DLL (F10).
- Evidence 96 to 99: the original deployment screenshots, grouped by failure,
  with the local user name covered.

## Motion, smoke test and cut-off (2026-12-14)

### Added
- **Motion system** (`server/static/index.html`): shared easing and duration tokens; fade up and stagger for replies, queue cards and Settings rows; hover lift; spring on ticks and the queue count; scale-in dialogs; view transition on engagement switch; tables fade up as they scroll into view; pinned Settings headings. **Settings, Appearance, Motion** stops all of it, as does the computer's own setting.
- `python eval/ui_audit.py motion` and `filmstrip`: every animation under 800 ms, no unexpected loops, nothing at all in either reduced mode.
- Red team on both configurations: 3 of 21 injections reached the user by default, 4 of 21 personalised
  (p = 1.0); the model names the injection in 10 of 21 against 2 but still complies in some.
- `python -m eval smoke`: every feature end to end through the API, PASS or FAIL. 20 of 20 pass without a model, 22 of 22 with Qwen3.5-4B.
- `python -m eval technique` with a 66-sentence ATT&CK dataset: an experiment, measured and not shipped (`eval/attack_search.py`).
- Triage agent and red-team results on the model in `docs/evaluation/results.md`.

### Changed
- The "Active" indicator pulses three times instead of forever (WCAG 2.2.2).

### Rejected
- Parallax and marquee: decoration that moves without stopping, against vestibular and attention needs.
- Mapping behaviour to ATT&CK by catalogue search alone: worse than the model it was meant to correct.

## From advice to evidence: log hunt, evidence check, Malay, Settings (2026-12-11)

Justification, alternatives, measurements and limitations: `docs/personalisation-2.md`.

### Fixed
- **Client data mix-up.** Uploaded originals were found by file name across all engagements, so two clients who both uploaded `assets.csv` got each other's inventory. Each file now belongs to its engagement (`core/uploads.py`).
- Deleting an engagement left its original files on disk, although the privacy panel said they were removed.
- The leak guard mistook a polite refusal for a leaked system prompt and showed a prompt-injection warning to anyone asking something off-topic (found by the full model run: 3 of 4).
- Crafted text could hang secret masking and the log search for up to a minute (found before release by a hostile-input test).
- Most incident descriptions were not recognised as incidents, so no playbook was looked up (2 of 10 in plain English). The earlier "16 of 16" claim measured only the search and is corrected.
- PDF reports failed when a finding quoted code containing `<` or `&`.
- Every dialog opened in the top-left corner, and API errors showed as raw JSON.
- The leak guard was untested on non-streamed replies (found by seeded faults).

### Added
- **Log hunt** (`core/agents/hunt.py`, `/hunt`, `POST /intel/hunt`, Search the logs in the queue): an advisory's indicators compared with every line of the client's logs; outcome, hosts, timeline and STIX 2.1 sightings. Triage runs it by itself and raises the priority on evidence.
- **STIX 2.x, TAXII and MISP** files as indicator sources (`core/intel/feeds.py`); expired, revoked and context-only entries are left out and counted.
- **Evidence check** (`core/evidence.py`): every report finding is labelled found, paraphrased, differs or not found, with the line; control ids that do not exist are removed.
- **Bahasa Melayu and mixed questions** (`core/lang/`): English search terms from a 6 KB glossary; answered in Malay.
- **Settings** (Ctrl+comma, `core/prefs.py`): app lock with PIN, idle timer, authenticator app and recovery codes; PIN before export; alert threshold, quiet hours, webhook and KEV schedule; answer format, house rules, standards and client environment; secret masking, history controls, offline mode, data download and deletion; link preview, disruptive-command warning, clipboard clearing; text size and high contrast; tamper-evident activity log.
- Benchmarks `hunt`, `evidence`, `malay`, `redact` and `mutants` (seeded faults), four datasets, three regression gates, five charts.
- Tests: `test_hunt.py`, `test_evidence.py`, `test_settings.py`, `test_lang.py`.

### Rejected
- A 500 MB multilingual embedding model: no better in Malay than the glossary, worse in English.
- Settings with nothing behind them in a local, single-user app: signed-in devices, password reset, IP allowlist, access tokens, SMS, email and OAuth.

## Export, scanned PDFs, comparison charts and gates (2026-12-09)

Justification, alternatives, measurements and limitations: `docs/personalisation.md` sections 5 to 8.

### Added
- **Export button** (`core/exporter.py`, `POST /export`, `GET /export/options`): in the top bar (Ctrl+Shift+E) and beside every reply. Exports the **case file** (saved conversation, open alerts, indicator appendix, and every CVE and ATT&CK id checked against the local CISA KEV and ATT&CK catalogues), **one reply**, or the model-written **security report**, as **PDF, Word or Markdown**. Every file carries a Traffic Light Protocol 2.0 label on each page (default from the engagement: TLP:AMBER+STRICT for live data, TLP:CLEAR for lab) and indicators are defanged outside code blocks. The dialog then offers Open file and Show in reports folder. `/export [pdf|docx|md]` does the same from the keyboard; `/report md` now works.
- **Scanned PDF pages** are read by the local OCR (`core/ingestion.py`, `core/ocr.py`): the embedded scan is used at its own resolution, at most 40 pages per document, and the indexed text names the scanned pages. Without the OCR engine the text says the pages were not read, where before it said nothing.
- Benchmarks: `python -m eval export` (indicator recall, broken and live indicators after a round trip through each format), `python -m eval scanpdf` (text layer only vs OCR fallback).
- **Comparison charts** (`python -m eval charts`): default vs personalised Fortis for each enhancement, generated from the benchmark results into `docs/evaluation/charts/`, with the same numbers as tables in `docs/evaluation/charts.md`. Colour-blind-safe palette checked with a validator; values are printed on every bar.
- **Regression gates** (`eval/gates.json`, `desktop/tests/test_eval_harness.py`): playbook selection hit@1, KEV watch held-out F1, export indicator recall and live indicators now fail CI if they regress.
- Tests: `test_export.py` (23), scanned PDF tests in `test_ocr.py`, gate tests. Offline suite: 507 passed.

### Changed
- The keyboard hint shows Ctrl+Shift+E export instead of `/report pdf`.
- `/api/open-path` opens only exported documents inside the reports folder. Before, it would hand any existing path to the operating system, which runs programs as well as documents.
- Download links in slash-command replies open outside the app window, like links in chat replies.

### Fixed (found while building the export)
- `tidy()` collapsed leading spaces, which flattened nested Markdown lists in every reply and report (the second level became the first).
- Export first build: equal-width PDF table columns split a SHA-256 across two lines, so the read-back hash no longer matched (recall 0.983); columns are now sized by content and by their longest word.

## Advanced personalisation: playbooks, KEV watch, screenshot OCR (2026-12-08)

Justification, alternatives, measurements and limitations: `docs/personalisation.md`.

### Added
- **SOC playbooks** (`core/playbooks/`): nine original response playbooks with ATT&CK techniques, phased steps and Malaysian reporting duties (Cyber Security Act 2024: NACSA within 6 hours; amended PDPA: PDP Commissioner within 72 hours; BNM RMiT for financial clients only), sourced and cited. Retrieved by ATT&CK metadata filter (`FORTIS_PLAYBOOKS`); added to triage briefs and to incident questions in chat.
- **KEV watch agent** (`core/agents/kev_watch.py`): checks new CISA KEV entries against every engagement's asset inventory and raises one P1 alert per affected asset with a brief, due date and playbook. Baseline on first run, product-level matching, per-asset grouping, never alerts twice. `/watch`, a button in the priority queue, `POST/GET /intel/watch`, opt-in schedule `FORTIS_KEV_WATCH_HOURS`. Alerts in the queue now link to their brief.
- **Screenshot and photo ingestion** (`core/ocr.py`): local RapidOCR with the English PP-OCRv3 recogniser, fetched by setup and pinned by SHA-256; image size limits; output labelled as OCR; uploads run off the event loop.
- Benchmarks: `python -m eval playbook` (hit@1, hit@2, MRR), `python -m eval kevwatch` (date-split replay, held-out window, three matchers), `python -m eval ocr` (three image conditions, character error rate, corrupted indicators). The triage benchmark now records the end-to-end playbook hit. `eval/run_matrix.sh` re-runs every model-based suite resumably.
- Datasets: `eval/datasets/playbook_gold.jsonl` (28 items), `eval/datasets/kev_watch_gold.json` (two labelled windows, traps and ambiguous cases).
- Tests: `test_playbooks.py`, `test_kev_watch.py`, `test_ocr.py`.

### Changed
- `kev_catalogue()` prefers a newer catalogue downloaded by the watch agent (kept in the data folder, never in the repository), so grounding stays current.
- The evaluation `hardened` configuration includes playbooks; a `playbooks-only` ablation was added. The earlier partial baseline run moved to `eval/results/_pilot/`, labelled as produced by an older pipeline.

### Fixed (found by the new benchmarks)
- KEV watch v1: "Internet Key Exchange" matched an Exchange server, and an entry whose product field repeats the vendor ("Microsoft | Microsoft") matched every Microsoft asset (held-out precision 0.87 to 0.96).
- OCR v1: the angle classifier flipped upright lines (returned empty), and the bundled recogniser dropped spaces so that "from telemetry-mx[.]icu" became a wrong domain (screenshot F1 0.64 to 0.99).
- Upload messages said "1 chunks".

### Rejected
- Repairing misread defang brackets in OCR output: photo recall rose but wrong-but-plausible indicators nearly doubled (5 to 9). Kept in `eval/ocr_bench.py` for the record only.
- Upscaling small images before OCR: photo F1 fell from 0.34 to 0.11.

## Usability and accessibility (2026-12-07)

### Added
- **Explain for** (Plain language, Analyst, Expert): sets how much technical detail answers use; plain language asks for everyday words and at most five one-action steps.
- **At a glance** at the top of every triage brief, written by code from verified facts: priority in words, why it matters to this client, one next step and a tickable checklist that remembers progress. The analyst detail and exports follow below it.
- **Priority queue**: triaged advisories across engagements, most urgent first, each with its reason and next step; mark done or reopen (`GET /intel/alerts`, `POST /intel/alerts/{id}`).
- **Lab or live** environment per engagement, shown in words in the top bar and sidebar; existing engagements migrate to live, the safe default. `/new-engagement Client :: Name :: lab`.
- **Privacy and data** panel (`GET /api/privacy`): everything stored, where, sizes, the network policy and how to delete it.
- **Send feedback** form (`POST /api/feedback`), stored locally, with an accessibility category and an optional assistive technology field.
- Diagrams get a text alternative ("Diagram as text") and an image description.
- `eval/ui_audit.py` (axe-core WCAG audit, keyboard walkthrough, screenshots through the DevTools protocol) and `eval/contrast_check.py`; results in `docs/evaluation/accessibility/`; `docs/accessibility.md` maps each requirement to its evidence.

### Changed
- House style enforced in code (`core/textstyle.py`): no emoji and no em dashes in replies (streamed or not), slash-command answers, triage briefs, client reports and fixed UI text; icons become words ("Verified:", "Warning:"). User input is never rewritten.
- Deleting live client data requires typing the engagement name; downloading a model states its size, source and effect first.
- Priorities and environments carry shapes, patterns and words, never colour alone.

### Fixed
- No visible level-one heading at phone width (axe-core `page-has-heading-one`).
- Diagram edge labels failed WCAG 1.4.3 contrast (now 15.5:1).
- Advisory titles carried the source's em dashes into the brief, queue and exports.
- The new "Explain for" control and the composer wrap cleanly at phone width.

## Findings from the live evidence run (docs/evidence/)

Driving the real UI on the local Qwen3.5-4B model surfaced the following;
each is fixed and pinned by a regression test built from the captured output.

### Fixed
- **Identifier verifier:** a tactic name was accepted as a label for any technique ("T1550.001 (Credential Access)" passed); it must now be one of that technique's own tactics, with the pre-v16 "Defense Evasion" mapped to its v20.1 successors.
- **Identifier verifier:** CISA KEV vendor names that are ordinary words ("Daemon") caused false misattributions; wrong vendors now match only as the proper noun KEV spells.
- **Identifier verifier:** a negated mention ("Log4Shell does not affect … Microsoft Exchange") was flagged as a misattribution; negated sentences are not judged, and nicknames built on the product name ("Log4Shell") count as the right product.
- **Triage agent:** technique suggestions whose quote exists in the advisory but does not describe the technique are rejected ("quote does not describe this technique").
- **Triage agent:** the narrative may no longer state or imply the client is already compromised; text cut off by the token limit is trimmed conservatively; the agent trace is a Markdown section instead of raw HTML the chat displayed literally; ids render as code and no longer wrap.
- **IOC notes:** RFC 5737 documentation addresses are labelled as such instead of "private/reserved".
- **Chat UI:** NIST control ids such as "PR.AC"/"PR.PT" were rendered as links to .ac/.pt websites; only explicit http(s) URLs are linked now.
- **Chat UI:** replies to slash commands that are not stored (`/iocs`, `/whoami`, `/engagements`) vanished because every command reloaded the saved transcript; it now reloads only when the engagement changes. `/iocs` results are also kept in the engagement record.
- **Sidebar:** every engagement showed an "active" badge (its status), which read as the selection; the selected one is labelled "current" and the status reads "open".

### Added
- `eval/validate_exports.py`: validates triage exports with the reference parsers (OASIS `stix2`, SigmaHQ `pySigma`).
- `docs/evidence/`: 30 captioned screenshots with an index.

## Model picker usability and CUDA detection

### Changed
- **Model dialog rebuilt for one-click use.** "On this machine" lists every downloaded GGUF (catalogued or not); choosing one selects *and* loads it (`POST /api/model/load`), so the next message answers immediately. "Available to download" lists the rest once, with a single *Download & use* action that loads the model when the download finishes.
- Every model shows where it will run (GPU, part GPU, CPU, or too large for this machine's RAM) instead of being greyed out for VRAM; only a model that cannot fit in RAM is disabled, with the reason.
- Role filter (All / Chat / GRC / Code / OSINT-CTI) as a labelled toggle group, remembered between sessions; the active and recommended models sort first.
- Accessibility: rows are real buttons with `aria-pressed`; loading exposes `aria-busy` and is announced in a polite live region with the load time; errors are stated in text; keyboard focus is kept when the list re-renders; forced-colours outline for the selected model.
- Hardware line states that the GPU is unused because the engine build is CPU-only, instead of suggesting a setup re-run that cannot fix it.

### Fixed
- Downloaded Qwen3.5 4B/2B were reported as not downloaded (all-patterns match).
- Choosing a downloaded tier re-contacted Hugging Face on every click (case-sensitive filename check).
- "Chat & analysis" listed no models (filter used a role no tier has).
- Switching models after an explicit load was ignored (pinned `FORTIS_MODEL_PATH` outranked the selection).
- `setup.ps1` marked CPU llama.cpp builds as CUDA on re-runs, causing a "Torch not compiled with CUDA enabled" traceback and bogus GPU layer requests; the marker is now verified against the build.
- Model selection only accepts files inside the Fortis models folder.

## Trust layer, triage agent and evaluation (2026-11-26)

### Added
- **Catalogue grounding and identifier verification** (`core/intel/grounding.py`): ATT&CK/CVE ids in questions and retrieved excerpts are resolved against the vendored ATT&CK v20.1 and CISA KEV catalogues before generation; every id in a reply is classified valid / stale / fabricated / misbound and shown in a footer.
- **Untrusted-document fencing**: uploaded excerpts are delimited as data with a system rule never to follow instructions inside them; planted fence markers are neutralised.
- **Streaming system-prompt leak guard** (`core/guard.py`): replies that reproduce the system prompt are cut, mid-stream included, and not persisted.
- **Advisory triage agent** (`core/agents/triage.py`, `/triage`, `POST /intel/triage`): deterministic indicators, enrichment, evidence-checked technique inference, asset-inventory exposure, P1-P4 rubric, verified and repaired narrative; exports STIX 2.1, Sigma rules and an ATT&CK Navigator layer. `/iocs` and `POST /intel/iocs` for extraction alone.
- **Evaluation harness** (`eval/`): black-box QA benchmark (53 original items), mutation prompt-injection red team (21 cases incl. Bahasa Melayu and an adaptive fence escape), IOC benchmark (12 original advisories, 52 gold indicators), triage agent vs single prompt; summariser with Wilson intervals and McNemar tests.
- CI on Ubuntu and Windows; dataset-integrity tests and quality gates (`eval/gates.json`).
- Deployment evidence and documentation (`docs/deployment.md`, `docs/evaluation.md`, `docs/evidence/`).

### Fixed
- IOC extractor read phrased version strings ("version string is 4.2.0.1") as IPv4 addresses.

## Threat-intel foundations and UI (2026-11-22)
- Deterministic IOC extraction (`core/intel/ioc.py`) and offline ATT&CK / CISA KEV catalogues (`core/intel/sync.py`, `enrich.py`).
- Local API guard against cross-site reads/writes and DNS rebinding (`core/security.py`).
- Test suite no longer overwrites the user's model selection.
- Accessible midnight-navy UI redesign.

## Deployment fixes (2026-11-12/13)
- `setup.ps1` no longer aborts under PowerShell 5.1 when pip writes warnings to stderr.
- Missing CUDA 12 runtime is diagnosed and setup falls back to the CPU engine.
