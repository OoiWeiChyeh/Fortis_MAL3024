# Advanced personalisation: SOC playbooks, KEV watch agent, screenshot OCR

This document covers the third round of enhancements to this Fortis fork: what was built, why, what
else was considered, what it costs, how it was measured, and where it still fails. The earlier rounds
(trust layer, triage agent, usability and accessibility) are described in the [README](../README.md),
[evaluation.md](evaluation.md) and [accessibility.md](accessibility.md).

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
| Full evaluation on the final pipeline | The earlier baseline run was partial (33 of 53) and predates later changes | Re-run in progress (section 6) |
| MISP, TAXII, NVD API integration | Common in commercial tools | Deliberately not built: section 5 |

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
- *Chat:* for an incident-handling question, or any question naming ATT&CK ids, the best playbook is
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

## 5. Deliberately not built

| Option | Why not |
|---|---|
| MISP or OpenCTI connector | Needs a running server and credentials the target user does not have; Fortis already exports STIX 2.1 bundles, which MISP and OpenCTI import |
| TAXII client | Same: the STIX export is the interoperable path, and Fortis stays usable on an air-gapped laptop |
| NVD API lookups | API key, rate limits and network calls per question; the vendored CISA KEV catalogue answers the question that drives priority (is it exploited?) |
| Vision-language model for images | Several GB of extra weights on a CPU laptop; OCR adds about 150 MB (mostly OpenCV), runs in seconds and is measurable with the existing gold labels |

## 6. Evaluation re-run on the final pipeline

`eval/run_matrix.sh` re-runs every model-based suite on the final pipeline, resumably: SOC Q&A on
Qwen3.5-4B (baseline and hardened, 53 items each), the injection red team (both configurations),
the triage agent against a single prompt (now including the end-to-end playbook hit rate), LLM IOC
extraction, a playbooks-only ablation and the 2B model. On a CPU-only laptop it takes several hours.
The earlier partial baseline is kept in `eval/results/_pilot/` and labelled as produced by an older
pipeline; it is not mixed with the new results. Results: [evaluation/results.md](evaluation/results.md).

## 7. Mapping to the brief's minimum requirements

| Requirement | Where it is met in this round |
|---|---|
| Engineering enhancement | KEV watch agent (scheduler, state, de-duplication, API, command, UI); OCR ingestion moved off the event loop; resumable evaluation matrix |
| Security enhancement | Feeds and images parsed as untrusted input; SHA-256-pinned model download; offline by default; product-level matching that keeps false P1 alerts out of the queue |
| Innovation enhancement | Technique-metadata retrieval of playbooks carrying Malaysian legal reporting clocks; an autonomous watcher evaluated by date-split replay with a held-out window |
| Original dataset | 9 SOC playbooks; 28-item playbook gold set; labelled KEV replay set (2 windows, 42 relevant pairs, traps and ambiguous cases documented) |
| Additional evaluation metric | hit@1, hit@2 and MRR for retrieval; pair precision, recall and wrong-alert counts for the watcher; character error rate and corrupted-indicator counts for OCR |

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
