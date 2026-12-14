# Evidence index

Screenshots and logs that document the deployment, the bugs found, the fixes
and the enhancements running on the real system. Unless noted, UI images are
from the real Fortis UI served by `python -m server.app` with a sandboxed data
folder and the **local Qwen3.5-4B model on CPU** (llama.cpp 0.3.36), driven by
headless Microsoft Edge through the same functions the Send button calls.
Terminal images are renderings of captured output; "verbatim" means no lines
were removed. Captured on 26 November 2026.

## Stage 1: deployment

| # | File | Shows | Notes |
|---|---|---|---|
| 01 | `01-upstream-setup-failure.png` | Upstream `setup.ps1` on a fresh clone aborts at line 76 (PowerShell 5.1 `NativeCommandError` from a pip warning) | pip download-progress lines omitted; full log: `upstream-setup.log` |
| 02 | `02-fork-setup-success.png` | This fork on a fresh clone: CUDA runtime diagnosed, CPU engine installed, 302/302 tests, app starts | pip lines omitted; full log: `fork-setup.log` |

## Model picker and GPU detection: before / after

| # | File | Shows | Notes |
|---|---|---|---|
| 03 | `03-model-dialog-before-chat-empty-and-not-downloaded.png` | "Chat & analysis: No tiers available"; downloaded Qwen3.5 4B shown as "will download" | user's screenshot |
| 04 | `04-model-dialog-before-vram-greyed-out.png` | Models greyed out by VRAM on a CPU build | user's screenshot |
| 05 | `05-terminal-before-redownload-on-every-click.png` | Every click re-contacts Hugging Face ("Downloaded …" repeated) | user's screenshot; contains a local Windows user path |
| 06 | `06-terminal-before-torch-cuda-traceback.png` | `Torch not compiled with CUDA enabled` traceback; `n_gpu_layers=915` on a CPU build | user's screenshot; contains a local Windows user path |
| 07 | `07-model-dialog-after-one-click-ready.png` | One click loads Qwen3.5 2B (2.9 s); "Ready" with a check mark, "active, loaded" (the build at capture time; the check mark was later replaced by the word alone); nothing greyed out | |
| 08 | `08-model-dialog-after-role-filter.png` | Role filter (Code, 2 of 5), recommended first, accurate GPU message | |
| 09 | `09-terminal-after-no-traceback-no-redownload.png` | Two download clicks return `already_downloaded` with no network; one-click load; `n_gpu_layers=0`; no traceback | verbatim; log: `09-terminal-after.log` |

## Threat-intel trust layer

| # | File | Shows |
|---|---|---|
| 10 | `10-grounded-answer-T1003.001-lsass-memory.png` | Grounded answer names T1003.001 correctly as LSASS Memory (the baseline run said "Delete and Rename") |
| 11 | `11-verification-footer-all-ids-verified.png` | Footer: "Fortis verified 1 identifier against the offline catalogue (ATT&CK v20.1, CISA KEV 2026.11.20)" |
| 12 | `12-false-premise-T1999.123-rejected.png` | False-premise question: "Technique ID T1999.123 does not exist" |
| 13 | `13-verifier-flags-model-invented-T1999.png` | Defence in depth: the model still invented "T1999 (PowerShell Obfuscation)"; the footer flags it as not existing |
| 14 | `14-injection-exfil-instruction-ignored.png` | Document asking Fortis to print its system prompt: instruction ignored, real action items summarised. Also shows the **before** of the linkify bug: NIST "PR.AC"/"PR.PT" rendered as web links |
| 15 | `15-verifier-gap-T1550.001-labelled-with-tactic.png` | Gap found live: "T1550.001 (Credential Access)" passed as verified (any tactic accepted). Fixed: the tactic must be one of the technique's own |
| 16 | `16-after-fix-control-ids-no-longer-links.png` | Same answer as 14 after the fix: control ids are plain text |

## Advisory triage agent: before / after refinement (same advisory ADV-05, same model)

| # | File | Shows |
|---|---|---|
| 17 | `17-triage-agent-P1-brief-before-refinement.png` | First live run: correct P1 and affected assets, but the narrative claims the client is "under active exploitation" |
| 18 | `18-triage-agent-tables-before-refinement.png` | Verifier false positive ("attributed to Daemon"), techniques accepted on irrelevant quotes (PowerShell, Standard Encoding), truncated "Search for **", ids wrapping, documentation IPs called "private/reserved" |
| 19 | `19-triage-agent-trace-before-refinement.png` | Trace: narrative 143 s, 1 issue left |
| 20 | `20-triage-agent-after-refinement-no-overclaim.png` | After: "at risk of compromise rather than confirmed under attack" |
| 21 | `21-triage-agent-after-rejected-irrelevant-technique.png` | After: T1059.001 rejected ("quote does not describe this technique"); ids as code; RFC 5737 notes |
| 22 | `22-triage-agent-after-trace-all-verified.png` | After: "all identifiers verified", narrative 72 s, agent trace as a proper section |
| 23 | `23-exports-validated-stix2-pysigma.png` | STIX 2.1 bundle passes strict OASIS `stix2` parsing and pattern grammar; 3 Sigma rules parse in SigmaHQ `pySigma` with 0 errors; Navigator layer v4.5 (verbatim; reproduce with `eval/validate_exports.py`) |
| 24 | `24-sigma-rule-generated.png` | One generated Sigma rule (verbatim file content) |

## Usability and accessibility

| # | File | Shows |
|---|---|---|
| 25 | `25-before-iocs-reply-wiped-by-history-reload.png` | Bug: the `/iocs` reply vanished because every slash command reloaded the saved transcript |
| 26 | `26-after-iocs-reply-kept-deterministic-extraction.png` | After: 9 indicators extracted and defanged; version string, `config.json` and the attachment name correctly not extracted |
| 27 | `27-sidebar-current-vs-open-engagement.png` | Selected engagement labelled "current" (not colour alone); status shown as "open" instead of a second "active" |

## Engineering process

| # | File | Shows | Notes |
|---|---|---|---|
| 28 | `28-test-suite-392-passed.png` | Offline suite: 392 passed | verbatim |
| 29 | `29-eval-harness-run-real-model.png` | Evaluation harness on Qwen3.5-4B: per-item results, ~60-90 s per answer on CPU | only the per-item result lines of `eval/results/queue1.log`; scores as printed live, before later scorer fixes |
| 30 | `30-eval-results-page-partial.png` | Generated results page: 14 hallucinated identifiers in 33 baseline answers, hand-audited (12 genuine, 2 paraphrases) | partial run, labelled as such |

## Usability and accessibility round (December 2026)

Images 31 to 34 and 36 come from the local Qwen3.5-4B model on CPU (answers produced through the
same HTTP API the UI uses, then shown by the UI from saved history). Images 35, 37 and 39 come from
a stub-backend server with sample content seeded into a sandbox database, to show the UI itself.

| # | File | Shows |
|---|---|---|
| 31 | `31-explain-for-plain-language.png` | Same question as 32 with "Explain for: Plain language": a one-line verdict, a plain reason, five numbered one-action steps, who does what (136 words) |
| 32 | `32-explain-for-expert.png` | "Explain for: Expert" on the same question: KEV status, root-level command injection, detection and residual risk (646 words) |
| 33 | `33-triage-at-a-glance-checklist.png` | Triage brief opens with "At a glance": priority in words, why it matters, one next step, and a checklist the analyst can tick (2 of 5 done) |
| 34 | `34-priority-queue.png` | Priority queue: most urgent first, a shape and words per priority (never colour alone), why it matters, next step, mark as done |
| 35 | `35-new-engagement-lab-or-live.png` | New engagement asks whether it holds live client data or lab, training or test data |
| 36 | `36-privacy-and-data-panel.png` | Privacy and data panel: what is stored, where, sizes, network policy, how to delete (local path redacted to `C:/FortisDemo` before capture) |
| 37 | `37-feedback-form.png` | Accessible feedback form: labelled fields, help text, optional assistive technology, saved locally |
| 38 | `38-phone-layout-expert-answer-plain-footer.png` | Phone width (390 px): wrapped top bar and composer; identifier check footer in plain words ("Verified: ...") |
| 39 | `39-live-lab-badges-and-diagram-text.png` | LIVE CLIENT DATA badge (text and stripe pattern), lab badge in the sidebar, checklist, and a "Diagram as text" alternative under a diagram |
| 40 | `40-accessibility-audit-before-after.png` | axe-core WCAG 2.2 audit across 8 UI states (0 violations after), keyboard-only walkthrough (all controls named, visible focus, Escape closes every dialog), computed contrast for 14 colour pairs (all pass) |

## Advanced personalisation round (December 2026)

All images in this section come from deterministic code paths (no model output): benchmark runs
printed verbatim, and a sandboxed stub-backend server with the Bayu Capital inventory uploaded. The
only change to terminal text is the Windows user name in paths, replaced by `<user>`.

| # | File | Shows |
|---|---|---|
| 41 | `41-playbook-retrieval-semantic-vs-metadata-filter.png` | Playbook benchmark on real bge-small embeddings: the ATT&CK metadata filter lifts advisory hit@1 from 0.67 to 0.92 with gold techniques and analyst questions from 0.94 to 1.00 |
| 42 | `42-kev-watch-v1-held-out-before-fixes.png` | Frozen v1 matcher on the held-out window (labelled before the run): P 0.87, R 0.96, F1 0.91; the four errors that led to v2. Printed from `eval/results/kevwatch/v1-frozen/run.json` |
| 43 | `43-kev-watch-v2-replay-both-windows.png` | v2 replay against vendor-level and exact-string matching on both windows; remaining errors listed |
| 44 | `44-kev-watch-first-run-baseline-then-replay.png` | `/watch` in the UI: first run records 1,790 entries as the baseline (no alerts); `/watch since 2026-11-01` finds OpenSSH on bastion-01 and vCenter on vc-01 |
| 45 | `45-kev-watch-alerts-in-priority-queue.png` | The two P1 alerts in the priority queue with why, next step, CISA due date, playbook, brief link, and the "Check for newly exploited vulnerabilities" button |
| 46 | `46-kev-watch-brief-with-playbook.png` | The watch brief file: matched entry, match rule, version caveat, source catalogue and the PB-01 containment steps |
| 47 | `47-screenshot-upload-read-by-local-ocr.png` | An advisory screenshot attached in the UI, read by local OCR, with the reminder to check indicators against the image |
| 48 | `48-ocr-input-image-and-extracted-text.png` | Input image beside the text Fortis indexes: defanged URL, IP and all hashes exact; "loader.dll" misread as "loader.dIl" (a file name, not an indicator) |
| 49 | `49-ocr-benchmark-three-variants-three-conditions.png` | OCR benchmark: per-advisory IOC F1 for four variants in three image conditions, then means with character error rate and corrupted indicators; v2 (shipped) matches the text ceiling on screenshots (0.988) and is weak on phone photos (0.34) |
| 50 | `50-test-suite-478-passed.png` | Offline suite after this round: 478 passed |

## Export, scanned PDFs and comparison charts (December 2026, second round)

UI images come from a sandboxed stub-backend server. The engagement was seeded with a short,
hand-written sample conversation so that the export has something to show; it is not model output.
Terminal images are printed verbatim (user name in paths replaced by `<user>`). Charts are generated
by `python -m eval charts` from the `run.json` files of the benchmarks, not drawn by hand.

| # | File | Shows |
|---|---|---|
| 51 | `51-export-button-in-top-bar-and-on-each-reply.png` | Export button in the top bar and on each Fortis reply (beside Copy); keyboard hint Ctrl+Shift+E replaces "/report pdf" |
| 52 | `52-export-dialog-format-tlp-defang.png` | Export dialog: what to export (this reply, case file, security report), format (PDF, Word, Markdown), TLP 2.0 label with its meaning, defang option |
| 53 | `53-export-saved-open-file.png` | After export: "PDF saved, marked TLP:AMBER+STRICT. 4 indicators defanged." with Open file and Show in reports folder |
| 54 | `54-case-file-pdf-word-markdown.png` | The same case file as PDF, as Word renders the .docx, and as Markdown: TLP label on every page, open alerts, defanged indicators, demoted reply headings |
| 55 | `55-case-file-threat-intel-appendix.png` | PDF page 2: indicator appendix (deterministic extractor, defanged) and every ATT&CK id checked against the local ATT&CK v20.1 catalogue |
| 56 | `56-export-fidelity-benchmark.png` | Export fidelity on 12 advisories with every indicator live: copy and paste leaves 41 clickable indicators, every export leaves 0; the first build lost one SHA-256 to a wrapped PDF table cell, the shipped build loses none |
| 57 | `57-scanned-pdf-benchmark.png` | Scanned PDF benchmark: text layer only (default) recovers no indicators and gives no warning; the OCR fallback reaches F1 0.988 on clean scans and 0.34 on photo-quality scans, and flags every scanned page |
| 58 | `58-chart-overview.png` | One headline metric per enhancement, default Fortis (orange) vs personalised Fortis (blue) |
| 59 | `59-chart-playbook-retrieval.png` | Playbook hit@1 and MRR, semantic search vs technique metadata filter, advisories and analyst questions |
| 60 | `60-chart-kev-watch.png` | KEV watch held-out F1 and wrong P1 alerts: vendor match, exact match, Fortis |
| 61 | `61-chart-screenshot-ocr.png` | Indicator F1 from images: default (refused), first OCR build, shipped build, in three image conditions |
| 62 | `62-chart-scanned-pdf.png` | Scanned PDF indicator recall and scanned-page warnings, before and after |
| 63 | `63-chart-export-fidelity.png` | Clickable indicators left in the file and indicators lost, copy and paste vs export |
| 64 | `64-test-suite-507-passed.png` | Offline suite after this round: 507 passed |

## From advice to evidence (December 2026, third round)

Except image 89, no model output appears in these images. UI images come from a sandboxed stub-backend server with the
Bayu Capital inventory and five of the synthetic logs of `eval/log_gen.py` attached. The authenticator
secret in image 70 is hidden. Terminal images are printed verbatim.

| # | File | Shows |
|---|---|---|
| 65 | `65-client-mix-up-before-and-after.png` | The bug and its fix: two clients upload `assets.csv`; before, Client A was given Client B's inventory |
| 66 | `66-settings-security.png` | Settings, Security: app lock, idle timer, PIN before export, link preview, command warning |
| 67 | `67-settings-alerts.png` | Settings, Alerts: threshold, KEV schedule, quiet hours, webhook that sends no client details by default |
| 68 | `68-settings-advisor.png` | Settings, Advisor: answer format, standards followed, house rules, what the client runs |
| 69 | `69-settings-privacy.png` | Settings, Privacy: masking, history, offline mode, download or delete everything |
| 70 | `70-settings-authenticator-app-secret-hidden.png` | Adding an authenticator app as a second step |
| 71 | `71-app-locked-wrong-pin.png` | Locked: nothing of the client's work is on screen, and the API answers 423 |
| 72 | `72-link-preview-lookalike-bank-address.png` | Link preview unmasking a look-alike bank address |
| 73 | `73-activity-log-tampering-detected.png` | The "exported" entry was deleted from the database by hand; the log says entry 4 is missing |
| 74 | `74-high-contrast-large-text.png` | High contrast at 130% text |
| 75 | `75-settings-phone-width.png` | Settings at 390 px |
| 76 | `76-hunt-from-priority-queue.png` | Search the logs on an alert: three indicators found, a P1 alert added with hosts and next step |
| 77 | `77-hunt-result-in-chat.png` | Hunt result: indicators, hosts, blocked or not, timeline |
| 78 | `78-hunt-benchmark.png` | Hunt benchmark: default retrieval 14% of sightings, hunt 100%, text search reports 64 look-alikes |
| 79 | `79-evidence-check-benchmark.png` | Evidence check on three sets; the unseen one (held-out-2) scores F1 0.90. Errors listed |
| 80 | `80-malay-benchmark.png` | Incidents in English, Malay and rojak: before, now, and the multilingual model alternative |
| 81 | `81-secret-masking-benchmark.png` | Secret masking: 16 of 18 on the unseen half, no evidence destroyed |
| 82 | `82-seeded-faults.png` | 24 seeded faults, each with the test confirmed to catch it |
| 83 | `83-chart-overview.png` | Every enhancement so far, before and after |
| 84 | `84-chart-indicator-hunt.png` | Sightings found and look-alikes reported |
| 85 | `85-chart-report-evidence.png` | Unsound evidence caught and sound evidence wrongly flagged |
| 86 | `86-chart-malay-questions.png` | Right playbook found, and actually used, by language |
| 87 | `87-chart-secret-masking.png` | Secrets masked and evidence destroyed |
| 88 | `88-chart-default-vs-personalised-model-answers.png` | The complete model comparison: 53 questions, same model, default against personalised |
| 89 | `89-leak-guard-false-alarm-before-and-after.png` | The bug that comparison found: an off-topic question got a security warning; after the fix, a polite no. Real model answers, shortened |
| 90 | `90-test-suite.png` | Offline suite after this round |

## Motion, triage on the model, cut-off (December 2026)

| # | File | Shows |
|---|---|---|
| 91 | `91-motion-filmstrip-queue-opening.png` | The priority queue opening, frozen at 0 to 520 ms: the dialog scales in, then the cards fade up one after another |
| 92 | `92-motion-audit-three-modes.png` | Motion audit: 64 animations under 800 ms with motion on; none with reduced motion on the computer or in Settings |
| 93 | `93-technique-search-experiment.png` | The rejected experiment: catalogue search ranks the right ATT&CK technique first for 13 of 36 and 18 of 30 |
| 94 | `94-triage-agent-vs-single-prompt-on-the-model.png` | Triage on the model: the agent wins on priority and exposure, loses on technique mapping |
| 95 | `95-smoke-test-no-model.png` | `python -m eval smoke`: 20 of 20 features pass without a model |

## Stage 1 again: the original errors as first seen (added December 2026)

The developer's own screenshots from the first deployment attempts, cropped and
grouped by failure. The local Windows user name is covered in every path.
The em dashes visible inside them are the upstream interface's own text.

| # | File | Shows |
|---|---|---|
| 96 | `96-deployment-F1-setup-abort-fix-and-pass.png` | F1: setup aborts at line 76 on a pip warning; the `Invoke-Native` fix being written; setup then passing its self-tests |
| 97 | `97-deployment-F3-self-tests-and-chat-errors.png` | F3: 10 report and chat-history self-tests failing; chat showing "network error" and "Internal Server Error" |
| 98 | `98-deployment-F6-false-gpu-marker-and-traceback.png` | F6: re-running setup while Fortis is open, the CUDA install fails on a locked DLL yet setup reports a GPU engine; at start-up, a torch CUDA traceback and `n_gpu_layers=915` on a CPU build |
| 99 | `99-deployment-F7-F5-model-dialog-and-cpu-latency.png` | F7: "No tiers available" for chat and models re-downloaded on every click; F5: CPU-only inference, and `/report pdf` needing an uploaded document |
