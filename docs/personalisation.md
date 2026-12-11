# Advanced personalisation: SOC playbooks, KEV watch agent, OCR, export

This document covers the third and fourth rounds of enhancements to this Fortis fork: what was built, why, what
else was considered, what it costs, how it was measured, and where it still fails. The earlier rounds
(trust layer, triage agent, usability and accessibility) are described in the [README](../README.md),
[evaluation.md](evaluation.md) and [accessibility.md](accessibility.md). The fifth round is in
[part 2](personalisation-2.md).

## 1. Gap review: what was still missing

Before this round, the fork reviewed its own feature list against the enhancement categories and the
minimum requirements of the brief. The gaps that mattered for a SOC analyst serving a Malaysian
client were:

| Gap | Why it mattered | Decision |
|---|---|---|
| Answers said *which control* applies, not *what to do next, in order* | Mid-incident, an analyst needs a sequence and the legal clocks (NACSA 6 hours, PDP Commissioner 72 hours). A small model gets both wrong from memory | Built: SOC playbook dataset with metadata-filtered retrieval (section 2) |
| Fortis only acted when an analyst pasted an advisory | "Attackers are exploiting something we run" appears first as a CISA KEV entry, often days before an advisory | Built: autonomous KEV watch agent (section 3) |
| Images were refused at upload | Threat intel arrives as screenshots and phone photos in chat groups; indicators were retyped by hand | Built: local OCR ingestion (section 4) |
| Retrieval was purely semantic | Advisory text is dominated by product names and versions, far from playbook wording | Built: ATT&CK metadata filter (section 2) |
| Full evaluation on the final pipeline | The earlier baseline run was partial (33 of 53) and predates later changes | Re-run in progress (section 10) |
| Sharing results meant typing `/report pdf`, waiting for the model, and pasting replies by hand | Copied text carries live malicious links and no handling label; nothing exported one reply or the conversation | Built: Export with TLP 2.0 and defanging (section 5) |
| Scanned PDFs were indexed as empty, without a warning | A silent gap: questions about the document were answered from nothing | Built: OCR fallback for scanned pages (section 6) |
| Deterministic results could regress unnoticed; comparisons lived only in tables | A reviewer needs to see default against personalised at a glance | Built: regression gates and comparison charts (section 7) |
| MISP, TAXII, NVD API integration | Common in commercial tools | Deliberately not built: section 9 |

## 2. SOC playbooks with metadata-filtered retrieval

**What.** `core/playbooks/soc_playbooks.json` is an original dataset of nine response playbooks
(exploited internet-facing device, ransomware, phishing with credential compromise, business email
compromise, web shell, password spraying, abused remote-access tool, data exfiltration and personal
data breach, information stealer). Each has the ATT&CK techniques it covers, when it applies, steps
by phase (detect, contain, eradicate, recover, report) and the Malaysian reporting duties that apply.

**Personalised to Malaysia, from verified sources.** The reporting duties were checked against the
law, not written from memory:

- Cyber Security Act 2024 (Act 854), in force 26 August 2024: an NCII entity notifies the NACSA Chief
  Executive and its sector lead immediately, with initial details within 6 hours through NC4 and a
  supplementary report within 14 days.
- PDPA 2010 as amended in 2024: notify the Personal Data Protection Commissioner within 72 hours
  (mandatory from 1 June 2025) where a breach causes or is likely to cause significant harm or is of
  significant scale; affected individuals without undue delay.
- Bank Negara Malaysia RMiT (revised September 2026): shown only for a financial-sector client. The
  exact reporting timeframe could not be verified from a primary source, so the playbook points to
  the document instead of quoting a number.

Sources are listed in the dataset (`reporting_sources`) and at the end of this document.

**How it is used.**

- *Triage:* the triage agent picks playbooks deterministically from the techniques it has verified
  (exact technique match scores 2, same parent technique 1). The brief gains a "Response playbook"
  section with contain, eradicate and recover steps and "Reporting duties (Malaysia)", filtered by
  the client's sector.
- *Chat* (corrected in [part 2](personalisation-2.md#4-incidents-in-malay-and-in-plain-language): the
  rule that recognises an incident missed most of them until then): for an incident-handling question, or any question naming ATT&CK ids, the best playbook is
  added to the prompt as context (`core/rag.py: playbook_context`). Questions that are not about an
  incident get nothing extra.
- *KEV watch alerts* (section 3) name a playbook when the affected asset is internet-facing or a
  remote-access tool.

**Metadata filtering.** Each playbook chunk carries one boolean metadata key per technique and per
parent technique (`t_T1190`, `t_T1505`, ...). When technique ids are known, Chroma is queried with a
`where` filter restricted to playbooks for those techniques, then ranked by match strength and
similarity. With no ids it falls back to semantic search.

**Measured** (`python -m eval playbook`, real bge-small embeddings, 28 gold items,
`eval/datasets/playbook_gold.jsonl`, evidence 41):

| Set | Condition | hit@1 | hit@2 | MRR |
|---|---|---|---|---|
| 12 advisories | semantic only | 0.67 | 1.00 | 0.83 |
| 12 advisories | filter on ids written in the advisory | 0.67 | 1.00 | 0.83 |
| 12 advisories | filter on the advisory's gold techniques | **0.92** | 1.00 | **0.96** |
| 16 analyst questions | semantic only | 0.94 | 1.00 | 0.97 |
| 16 analyst questions | filter on ids in the question | **1.00** | 1.00 | **1.00** |

Reading: the filter helps exactly when correct technique ids are available. Most advisories do not
name ids in their text, so the gain depends on the triage agent's technique inference; with perfect
techniques the top playbook is right 11 times in 12. The triage benchmark records the end-to-end
figure with the model's own inferred techniques (section 6). Filtering never made a result worse.

**Alternatives considered.** (a) Put all nine playbooks in every prompt: about 3,300 tokens, which
crowds out the client's documents in a 4B model's context and dilutes attention. (b) Let the model
choose a playbook: the same model that misnames identifiers would then pick the response procedure.
(c) The existing bge-reranker cross-encoder (RAG level "full"): better semantic ranking, but it still
ranks on product words, not on attack behaviour, and it is disabled on low-memory machines.

**Limitations.** Nine playbooks do not cover every incident type (for example insider threat, DDoS,
OT). Selection quality is bounded by technique inference. Playbooks are generic: they do not know
the client's actual tools (EDR, SIEM) beyond what the analyst adds. The BNM timeframe is a pointer,
not a number.

## 3. KEV watch agent (autonomous feed collection)

**What.** `core/agents/kev_watch.py` collects the CISA Known Exploited Vulnerabilities catalogue,
finds entries not seen before, matches them against every engagement's uploaded asset inventory and
raises one P1 alert per affected asset in the priority queue. Each alert has a brief (.md) with the
matched entries, the CISA due date, the match rule used and, where relevant, a playbook. It runs on
demand (`/watch`, the "Check for newly exploited vulnerabilities" button, `POST /intel/watch`) and,
if the user opts in with `FORTIS_KEV_WATCH_HOURS`, on a schedule.

**Design for an analyst who will otherwise switch it off.**

- The first run records a baseline. 1,790 existing KEV entries must not become 1,790 alerts.
- Matching is on product, never on vendor alone, using three rules: the KEV product names the
  asset's product ("NetScaler" in "NetScaler ADC"); the asset's product leads the KEV product field
  ("Windows Server" and "Microsoft Windows"); or, for "Multiple Products" entries, the vendor agrees
  and the description names the product.
- Several CVEs for the same asset in one run become one alert; an (engagement, CVE, asset) pair is
  never alerted twice.
- Priority follows the same rubric as triage (exploited and the client runs it: P1). The wording
  says whether the asset is internet-facing.
- Offline by default: the default source is the catalogue on disk. A download is opt-in, saved to
  the data folder (never the repository), parsed as untrusted data by the same builder as
  `core.intel.sync`, and then also grounds chat answers.

**Measured** (`python -m eval kevwatch`, `eval/datasets/kev_watch_gold.json`, evidence 42 and 43).
The vendored catalogue is replayed day by day against the Bayu Capital inventory in two windows,
labelled by hand. The held-out window was labelled from the vendor and product list *before* the
matcher was run on it; ambiguous pairs (Defender, Internet Explorer, DirectX, AD FS on a domain
controller) are listed and excluded rather than guessed.

| Window | Matcher | Precision | Recall | F1 | Daily alerts | Wrong alerts |
|---|---|---|---|---|---|---|
| Held-out, Jan to Aug 2026 (196 entries, 27 relevant pairs) | Vendor-level | 0.21 | 0.93 | 0.34 | 83 | 63 |
| | Exact product string (as used in triage) | 1.00 | 0.33 | 0.50 | 9 | 0 |
| | **Fortis v1 (frozen, unbiased)** | **0.87** | **0.96** | **0.91** | 25 | 4 |
| | Fortis v2 (after fixes) | 0.96 | 0.96 | 0.96 | 22 | 1 |
| Design, Sep to Nov 2026 (103 entries, 15 relevant pairs) | Vendor-level | 0.37 | 0.93 | 0.53 | 33 | 21 |
| | Exact product string | 1.00 | 0.20 | 0.33 | 3 | 0 |
| | Fortis v2 | 1.00 | 1.00 | 1.00 | 13 | 0 |

The honest headline is v1 on the held-out window, **F1 0.91**: the design-window 1.00 is optimistic
because the rules were written while reading it, and v2's held-out score is no longer unbiased
because its two fixes came from the held-out errors. Vendor matching would have sent the analyst 63
wrong P1 alerts in eight months; exact matching would have missed 18 of 27 real exposures, including
every Windows and Citrix NetScaler entry.

**Iteration (v1 to v2).** The held-out run found two rule defects: "Internet Key **Exchange**"
matched the Exchange server (fixed: the asset's product must lead the KEV product field), and a KEV
entry whose product field just repeats the vendor ("Microsoft | Microsoft") matched every Microsoft
asset (fixed: vendor words are dropped from the product field). Both are pinned by tests.

**Alternatives considered.** NVD API with CPE matching (precise version ranges, but needs an API key,
rate limits and network access, and CPE strings for SaaS and appliances are often missing); a
commercial feed (cost, licence, data leaves the machine); asking the model whether an entry is
relevant (slow over hundreds of entries, and the same model invents vendor and product names).

**Limitations.** No version-range evaluation: a match means "runs the product, confirm the version".
Product families that share a name are confused (classic Cisco IOS matched an IOS XE switch). A
component sold under a different name is missed (IKE Service Extensions on a Windows server). The
inventory is the ground truth, so unlisted software is invisible. The replay uses one client's
inventory.

## 4. Screenshot and photo ingestion with local OCR

**What.** Images (PNG, JPEG, BMP, WebP, TIFF, GIF) uploaded to an engagement are read by local OCR
(`core/ocr.py`) and then indexed and triaged like any document: `/triage <image name>` works. The text
carries a header telling the analyst and the model that characters can be misread and indicators must
be checked against the original; the chat says so too (evidence 47).

**Engine and model.** RapidOCR (Apache-2.0) runs PaddleOCR detection and recognition models through
onnxruntime on the CPU. The English PP-OCRv3 recogniser (8.6 MB) is fetched once by setup into the
models folder and pinned by SHA-256, so a tampered download is rejected; it is never downloaded at
upload time. Images are untrusted input: Pillow's decompression-bomb guard stays on, images over 40
megapixels are refused and large ones are scaled down.

**Measured** (`python -m eval ocr`, evidence 48 and 49). Each of the 12 gold advisories is rendered as
an image in three conditions and scored with the same deterministic IOC extractor and gold labels as
the text version (text F1 0.988 is the ceiling). "Corrupted" counts indicators that come out wrong
but plausible, the dangerous failure for a blocklist.

| Variant | Screenshot F1 | Dark console F1 | Phone photo F1 | Corrupted (all conditions) |
|---|---|---|---|---|
| v1: bundled recogniser, angle classifier on | 0.635 | 0.923 | 0.447 | 2 |
| v2a: classifier off | 0.698 | 0.923 | 0.439 | 2 |
| **v2: English recogniser, classifier off (shipped)** | **0.988** | **0.976** | 0.340 | 5 |
| v3: v2 plus defang-bracket repair (rejected) | 0.988 | 0.976 | 0.488 | 9 |

**Iteration.** The first version scored F1 0.64 on clean screenshots, which pointed to a bug rather
than an OCR limit. Two causes were found by inspecting the raw output: the 180-degree angle classifier
flipped upright lines, which then came back empty; and the bundled Chinese and English recogniser
drops narrow spaces in proportional fonts, so "from telemetry-mx[.]icu" became the wrong domain
"fromtelemetry-mx.icu". Upscaling photos was tried and made things worse (F1 0.34 to 0.11). A repair
for misread defang brackets raised photo recall but nearly doubled corrupted indicators, so it was
rejected: for a blocklist a wrong indicator is worse than a missed one.

**Limitations.** Phone photos of screens remain weak (F1 0.34) and produce corrupted indicators;
confidence scores do not separate the bad lines (0.89 to 0.96, like good ones), so Fortis warns
instead of guessing. Handwriting, non-Latin scripts and upside-down scans are not supported. The
benchmark images are rendered, not real photographs.

## 5. Export: PDF, Word and Markdown with TLP marking and defanging

**What.** An **Export** button in the top bar (Ctrl+Shift+E) and beside every reply replaces typing
`/report pdf`. The dialog asks two questions in plain words: what to export, and in which format.

| What | Contents | Model needed |
|---|---|---|
| Case file | Saved conversation, open priority-queue alerts, an appendix of every indicator found (deterministic extractor), and every CVE and ATT&CK id checked against the local CISA KEV and ATT&CK catalogues | No, about one second |
| This reply only | One answer (a triage brief, a KEV watch report) as its own document | No |
| Security report | The existing model-written report | Yes, several minutes |

Formats: PDF (reportlab), Word (python-docx) and Markdown. All three are rendered from one Markdown
source through one parser (markdown-it), so they cannot drift apart. After saving, the dialog offers
**Open file** and **Show in reports folder**, so the file is one click away.

**Why it is a security feature as well as a usability one.** Exported files leave the analyst's
machine: they are emailed to the client, attached to tickets and pasted into chat. Three controls
apply to every export:

- **Traffic Light Protocol 2.0** (FIRST). The label sits on the first line and in the header and
  footer of every page, in its colour on black at 12 point, as the standard asks. The default
  follows the engagement: live client data is TLP:AMBER+STRICT (the recipient's organisation only),
  a lab engagement is TLP:CLEAR. The analyst can change it; the meaning of the chosen label is
  shown under the selector.
- **Defanging.** URLs, domains, IPv4 addresses and email addresses are rewritten (`hxxps://`,
  `[.]`, `[@]`) outside code blocks, so nobody can click a malicious link in the file. Code blocks
  are left alone because they may be detection rules or commands.
- **Identifier check on export.** The case file lists every CVE with its KEV status, due date and
  ransomware use, and every ATT&CK id with its catalogue name, and marks ids that do not exist as
  "not an ATT&CK id, possibly invented". The verification that runs in chat therefore travels with
  the file to a reader who never saw the chat.

`/api/open-path`, which the Open file button uses, was also hardened: before, it passed any
existing path to the operating system, which runs programs as well as opening documents. It now
opens only document types inside the reports folder.

**Measured: export fidelity** (`python -m eval export`, `eval/export_bench.py`). The 12 gold
advisories, with every indicator refanged (the worst case: a model reply or a pasted log usually
carries indicators live), plus the case-file indicator appendix, were exported to each format and
read back the way a recipient's tooling would read them (text layer of the PDF, paragraphs and
table cells of the .docx, the .md as text). The same deterministic extractor then scored them
against the 52 gold indicators.

| Condition | Indicator recall | Broken (altered) | Live (clickable) |
|---|---|---|---|
| Before: Copy button, pasted into a document | 1.000 | 0 | 41 |
| Export, first build, PDF | 0.983 | 1 | 0 |
| Export, shipped, PDF | 1.000 | 0 | 0 |
| Export, shipped, Word | 1.000 | 0 | 0 |
| Export, shipped, Markdown | 1.000 | 0 | 0 |

**Iteration.** The first build gave every PDF table column the same width. In ADV-01 the SHA-256
in the indicator appendix wrapped across two lines of a cell, and the text read back from the PDF
held two fragments that no longer matched the hash: a silent failure, because a SIEM search on the
fragment finds nothing. Columns are now sized by their content and never narrower than their
longest word, and the benchmark is a CI gate (recall 1.0, live 0). Rendering the first real case
file also showed that `tidy()`, the plain-text house style, collapsed leading spaces and so
flattened every nested Markdown list in every reply and report; it now collapses only runs inside a
line.

**Alternatives considered.** Converting the chat HTML to PDF with a headless browser (faithful to
the screen, but a 100 MB browser dependency and no control over page headers or table widths);
pandoc (excellent output, but a system binary that setup would have to manage on Windows); keeping
`/report pdf` only (needs the model, minutes per file, and nothing exports a single reply).
**Trade-offs.** The PDF uses the DejaVu fonts that ship with matplotlib, which cover accented
Latin, Greek and Cyrillic but not Chinese or Tamil script: those characters render as boxes in the
PDF, while Word and Markdown keep them. Defanging changes the text: an analyst who wants live
indicators for a blocklist should use the STIX or Sigma exports, which are meant for machines.
**Limitations.** The case file includes the last 500 saved messages (the chat history cap); replies
that are not saved (`/iocs`, `/whoami`) are exported with the per-reply button instead. Mermaid
diagrams are exported as their source code, not as pictures.

## 6. Scanned PDFs

**What.** A PDF page with no text layer and an image on it (a signed incident letter, a faxed
police report, an advisory printed to an image) is now read by the same local OCR as screenshots.
When the page is a single unrotated image, the embedded scan is used at its own resolution, since
the OCR benchmark showed that resampling costs accuracy; otherwise the page is rendered at 200 dpi.
At most 40 scanned pages are read per document, and the indexed text opens with a note naming the
scanned pages and the low-confidence line count. Without the OCR engine, the note says the pages
were not read and why.

**Why.** Default Fortis returned an empty string for such pages and indexed the document as if it
had been read. Nothing told the analyst, so a question about the document was answered from
nothing: the worst kind of failure, because it is silent.

**Measured** (`python -m eval scanpdf`, `eval/scanned_pdf_bench.py`). Each gold advisory as a
one-page image-only PDF, in two qualities; "before" is the original extractor, copied into the
benchmark unchanged.

| Condition | Recall before | Recall after | F1 after | Corrupted after | Pages flagged as scanned | Seconds per page |
|---|---|---|---|---|---|---|
| Clean scan | 0.083 | 1.000 | 0.988 | 0 | 12 of 12 (before: 0) | 5.1 |
| Poor scan (photo quality) | 0.083 | 0.267 | 0.340 | 5 | 12 of 12 (before: 0) | 4.4 |

The 0.083 before is ADV-06 alone, which has no indicators and scores as a perfect empty match; no
indicator was recovered from any scanned advisory. Poor scans behave like phone photos in section 4
(same engine, same numbers), and the same warning applies. **Limitations:** about five seconds per
page on a CPU, so a 40-page scan takes several minutes at upload; handwriting and rotated scans are
not supported.

## 7. Harness engineering: regression gates and comparison charts

**Regression gates.** `eval/gates.json` now holds thresholds for every deterministic benchmark of
this round, and `desktop/tests/test_eval_harness.py` fails CI when one regresses: playbook
selection from the gold techniques (hit@1 at least 0.9), the KEV watch held-out window (F1 at least
0.9), and export fidelity (recall 1.0, no live indicators in any format). Thresholds may be raised,
never lowered without a written reason in the commit.

**Comparison charts** (`python -m eval charts`, `eval/charts.py`). One figure per enhancement,
default Fortis against the personalised build, generated from the `run.json` files of the
benchmarks, so re-running a benchmark and then the script updates the figure. The same numbers are
in tables in [evaluation/charts.md](evaluation/charts.md), the table view for readers who cannot
use colour. Design rules: one colour per entity in every chart (orange default, blue personalised,
aqua a second baseline or an earlier build), a colour set checked for colour-blind separation with
a validator, a value printed on every bar, and one axis per panel (two measures of different scale
are two panels, never a dual axis).

![Default vs personalised Fortis](evaluation/charts/00-overview.png)

The overview compares unlike metrics on one percent scale, so it shows direction and size of each
change, not a ranking of features. "Default" means the closest thing default Fortis did: semantic
search for playbooks, vendor-name matching for the KEV watcher (default Fortis had no watcher),
refusing images, reading only the PDF text layer, and copy and paste for sharing.

## 8. Coverage of the enhancement categories

| Category | What this fork now does |
|---|---|
| Harness engineering | Evaluation harness on the real API in a sandbox; deterministic scoring; resumable model matrix; regression gates in CI; comparison charts with table views |
| Knowledge evaluation | 53-item SOC QA set; 12 gold advisories; 28-item playbook gold set; labelled KEV replay windows; ATT&CK and KEV identifier verification |
| Threat intelligence integration | Local ATT&CK and CISA KEV catalogues, optional scheduled KEV download; STIX 2.1, Sigma and Navigator exports; KEV and ATT&CK check in every exported case file |
| AI agent engineering | Triage agent (tools for facts, model for language); autonomous KEV watch agent with baseline, de-duplication and schedule |
| RAG improvements | Hybrid retrieval with re-ranking; untrusted-document fencing; ATT&CK metadata filter for playbooks |
| Multimodal improvements | PDF, Office and CSV ingestion; OCR for screenshots, photos and scanned PDF pages; diagram text alternatives; deterministic IOC extraction |
| Analyst productivity | At a glance, priority queue, Explain for, playbooks with legal clocks, one-click Export of case file, reply or report as PDF, Word or Markdown |

## 9. Deliberately not built

| Option | Why not |
|---|---|
| MISP or OpenCTI connector | Needs a running server and credentials the target user does not have; Fortis exports STIX 2.1 bundles, which MISP and OpenCTI import, and since part 2 reads MISP events and STIX bundles saved as files |
| TAXII client | Same: files are the interoperable path, and Fortis stays usable on an air-gapped laptop |
| NVD API lookups | API key, rate limits and network calls per question; the vendored CISA KEV catalogue answers the question that drives priority (is it exploited?) |
| Vision-language model for images | Several GB of extra weights on a CPU laptop; OCR adds about 150 MB (mostly OpenCV), runs in seconds and is measurable with the existing gold labels |

## 10. Evaluation re-run on the final pipeline

`eval/run_matrix.sh` re-runs every model-based suite on the final pipeline, resumably: SOC Q&A on
Qwen3.5-4B (baseline and hardened, 53 items each), the injection red team (both configurations),
the triage agent against a single prompt (now including the end-to-end playbook hit rate), LLM IOC
extraction, a playbooks-only ablation and the 2B model. On a CPU-only laptop it takes several hours.
The earlier partial baseline is kept in `eval/results/_pilot/` and labelled as produced by an older
pipeline; it is not mixed with the new results. Results: [evaluation/results.md](evaluation/results.md).

## 11. Mapping to the brief's minimum requirements

| Requirement | Where it is met in this round |
|---|---|
| Engineering enhancement | KEV watch agent (scheduler, state, de-duplication, API, command, UI); OCR ingestion moved off the event loop; one Markdown source rendered to PDF, Word and Markdown; resumable evaluation matrix; regression gates; generated comparison charts |
| Security enhancement | Feeds and images parsed as untrusted input; SHA-256-pinned model download; offline by default; product-level matching that keeps false P1 alerts out of the queue; TLP 2.0 marking and defanging on every export; `/api/open-path` restricted to exported documents |
| Innovation enhancement | Technique-metadata retrieval of playbooks carrying Malaysian legal reporting clocks; an autonomous watcher evaluated by date-split replay with a held-out window; a case file that carries its own identifier verification to readers outside Fortis |
| Original dataset | 9 SOC playbooks; 28-item playbook gold set; labelled KEV replay set (2 windows, 42 relevant pairs, traps and ambiguous cases documented) |
| Additional evaluation metric | hit@1, hit@2 and MRR for retrieval; pair precision, recall and wrong-alert counts for the watcher; character error rate and corrupted-indicator counts for OCR; export fidelity (indicator recall, broken and live indicators after a round trip through each format) |

## Sources

- Baker McKenzie, Malaysia: Cyber Security Act 2024 and subsidiary regulations in force on 26 August 2024:
  https://insightplus.bakermckenzie.com/bm/data-technology/asia-pacific-malaysia-cyber-security-act-2024-and-subsidiary-regulations-in-force-on-26-august-2024
- CMS, Malaysia's new cyber security law takes effect: https://cms.law/en/int/legal-updates/malaysia-s-new-cyber-security-law-takes-effect
- CMS, New guidelines on mandatory breach notifications under Malaysia's PDPA 2010:
  https://cms.law/en/sgp/legal-updates/new-guidelines-on-mandatory-breach-notifications-under-malaysia-s-personal-data-protection-act-2010
- Bank Negara Malaysia, Risk Management in Technology (RMiT), September 2026: https://www.bnm.gov.my/documents/20124/938039/pd-rmit-sep26.pdf
- Chambers, Data Protection and Privacy 2026, Malaysia: https://chambers.com/practice-guides/guides/data-protection-privacy-2026/malaysia/trends-and-developments
- CISA Known Exploited Vulnerabilities catalogue: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- RapidOCR: https://github.com/RapidAI/RapidOCR
- FIRST, Traffic Light Protocol (TLP) version 2.0: https://www.first.org/tlp/
