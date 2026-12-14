# Personalisation, part 2: from advice to evidence

This round has one theme. Before it, Fortis gave good *advice*; it could not show *evidence*. Asked
"are we affected?", it guessed from six excerpts of a log. It let a client report quote a document
that did not say so. It claimed one client's data stayed apart from another's, and a test showed it
did not. Each part below starts from a measured failure, not from a feature idea.

[Part 1](personalisation.md) covers the earlier rounds (playbooks, KEV watch, OCR, export).

| Part | The failure, measured first | After |
|---|---|---|
| [1. Client separation](#1-client-separation) | Client A was given Client B's asset list when both uploaded a file of the same name | Each client sees only its own files |
| [2. Indicator hunt](#2-indicator-hunt) | 14% of the log lines that mattered were ever shown to the model | 100% found, no look-alikes reported |
| [3. Evidence check](#3-evidence-check-on-client-reports) | Invented evidence in a report: none caught | 17 of 19 caught on an unseen set |
| [4. Malay and plain-language incidents](#4-incidents-in-malay-and-in-plain-language) | 3 of 30 incident descriptions got their playbook | 19 of 30 on an unseen set |
| [5. Settings](#5-settings-that-are-enforced) | No lock, no masking, no record of who exported what | Every setting enforced in code and tested |
| [6. Seeded faults](#6-testing-the-tests-seeded-faults) | Nobody knew what the tests would miss | 24 of 24 deliberate faults caught, after one blind spot was closed |

## 1. Client separation

**The failure.** Uploaded originals were found on disk by file name alone, newest first, across every
engagement. Two clients who each upload `assets.csv` is the normal case for a consultant. Client A
was then given Client B's inventory (evidence 65), so a triage or a KEV alert could name the wrong
company's systems: a wrong answer and a confidentiality breach at once. It was found while designing
the hunt, which would have searched one client's logs for another.

**The fix.** Every upload is recorded with its engagement (`core/uploads.py`), and only that
engagement can resolve it. For files uploaded before the record existed, the name is used only if
exactly one unclaimed file has it; otherwise Fortis asks for the file again. *Trade-off:* one repeated
upload is better than a guess that could disclose a client. Two related claims were also untrue and
are now true: deleting an engagement removes its original files, and a regression test covers both.

**A second bug found on the way.** A PDF report failed completely when a finding quoted code
containing `<` or `&`, which is ordinary in a code review: reportlab reads its text as markup.

## 2. Indicator hunt

**What.** `core/agents/hunt.py` compares every indicator in an advisory with every line of every log
the client has uploaded, and says what it found, where, when, on which host, and whether it was
blocked. `/hunt`, a **Search the logs** button on queue alerts, `POST /intel/hunt`. Triage now hands
over to it: an advisory that would have been P4 becomes P1 if its indicators are already in the logs.

**Why code and not the model.** Retrieval shows the model six excerpts. In a 12,000-line log that is
under one percent, so the model mostly never sees the line that matters and answers as if it had
looked. A search is not a language problem.

**Threat-report ingestion.** The indicator list can come from an advisory, a STIX 2.x bundle or TAXII
envelope, or a MISP event (`core/intel/feeds.py`). What a feed no longer stands behind is left out
and counted: expired or revoked STIX indicators, MISP attributes not flagged for detection. Links to
CISA or a vendor are not hunted, since hunting them would match everyone's ordinary browsing.

**Dataset.** `eval/log_gen.py`: ten log sources of a fictional Malaysian financial client, 12,000
lines, 196 planted sightings and 204 traps (a neighbouring address, `notevil.top`, a hash with one
digit changed). Real client logs cannot be published and public sets are not labelled for these
advisories. Two advisories are deliberately never sighted: a hunt that always finds something is
useless. The matcher was written for five formats; the other five were added after it was frozen.

| | Sightings found | In unseen formats | Look-alikes reported |
|---|---|---|---|
| Default Fortis, one question | 14% | 13% | |
| Default Fortis, one question per indicator | 36% | 34% | |
| Plain text search | 94% | 100% | 64 |
| **Fortis hunt** | **100%** | **100%** | **0** |

No model is involved: for default Fortis this is the ceiling. Text search loses Windows DNS logs,
which write `(4)evil(3)top(0)`.

**Iteration.** Version 1 found every sighting but read "blocked or not" correctly in only 62% of
unseen-format lines. Every one of those errors was "unknown", never the wrong way round, so it could
delay a decision but not mislead one. Version 2 reads those formats too; its 100% is therefore not
unbiased. Screenshots then exposed two more faults: a message number read as a date in 2030, and
advice to isolate the firewall that had merely written the log line.

**Alternatives.** A SIEM query (the right tool, where a client has one; the Sigma export is for that);
asking the model about each chunk (hours on a laptop, and it can still hallucinate a match).
**Limits.** A clean hunt is reported as "not seen in these logs, for these dates", never "not
affected". The logs are synthetic and the same author wrote them and the matcher. There is no CIDR
matching, and compressed logs must be unpacked first.

## 3. Evidence check on client reports

**What.** Every finding in a model-written report quotes a passage. `core/evidence.py` looks it up in
the client's documents and labels the finding: found (with the line), paraphrased, *differs* (the
passage is there but a number or name in it is not what the finding says), or not found. Control ids
that do not exist are removed. The label appears in all report formats, and the chat reply says how
many findings are confirmed.

**Why.** An invented finding in a client deliverable is the worst failure this tool can have, and
"differs" is its most dangerous form, because it survives a quick read.

**Design decision: label, never drop.** A paraphrase the check cannot follow would otherwise vanish
from a report without a word. Deciding is the consultant's job.

**Dataset and method.** 103 hand-written statements in five classes. The first 68 were split into a
tuning half and a held-out half. Version 1 scored F1 0.97 on the first and 0.84 on the second: it had
been overfitted, and it accepted "retained for 30 days" because a *neighbouring* rule said 30 days.
Fixing that used up the held-out half, so 35 new statements on five other documents were written
before version 2 and scored once:

| On the unseen set | Unsound evidence caught (of 19) | Sound evidence wrongly flagged (of 16) | F1 |
|---|---|---|---|
| Default Fortis | 0 | 0 | 0 |
| Exact quote required | 19 | 10 | 0.79 |
| Fuzzy text match | 13 | 9 | 0.63 |
| **Fortis** | **17** | **2** | **0.90** |

**Limits.** It compares words. It catches a changed number (7 of 8) and an invention (8 of 8) better
than a contradiction (2 of 3), and it flags some sound paraphrases of source code.

## 4. Incidents in Malay and in plain language

**The failure, twice.** The search model Fortis ships (bge-small) knows only English, so a Malay
question should find little. Measuring that uncovered a larger fault: even in English, the rule that
decides whether a question is an incident recognised 2 of 10. "Files have been renamed .locked" does
not contain the word "incident", so the playbook was never looked up. **This corrects part 1:** its
"16 of 16 analyst questions" measured the search after that rule, not what an analyst would get.

**The fix.** A question reporting an event that happened to us now counts; one asking for a fact does
not. Malay and *rojak* (mixed) questions get English search terms from a 6 KB glossary
(`core/lang/`), looked up by root (menyerang, diserang, serangan: serang). The model still sees the
question as typed, and is asked to answer in Malay with technical names left in English.

**Dataset.** 20 incidents, each in English, formal Malay and rojak. Ten were used to write the rules;
the other ten were scored once.

| Unseen incidents | Search finds the right playbook first | The answer actually gets it |
|---|---|---|
| English, before / now | 9 / 9 of 10 | 3 / **8** of 10 |
| Malay, before / now | 3 / 7 of 10 | 0 / **6** of 10 |
| Rojak, before / now | 6 / 6 of 10 | 0 / **5** of 10 |

Ordinary questions that wrongly pulled in a playbook fell from 9 to 1 of 45.

**The alternative was measured, not assumed.** A 500 MB multilingual embedding model
(paraphrase-multilingual-MiniLM-L12-v2) finds the right playbook for 8, 6 and 6 of 10: no better in
Malay than 6 KB of glossary, and worse in English. **Limits.** 10 items per cell is small, one author
wrote both questions and glossary, and half of the rojak questions still miss.

## 5. Settings that are enforced

**Rule.** Every setting changes what the code does, and a test fails if any setting is not read by
code or not shown on the page. A switch that only changes the screen misleads the user.

| Tab | What it does | How it is enforced |
|---|---|---|
| Security | PIN lock with idle timer, authenticator app (RFC 6238), recovery codes, PIN before export | While locked the API itself answers 423. PIN stored as scrypt. Wrong tries are slowed, across restarts. Each code works once |
| | Link preview, disruptive-command warning, clipboard clearing | A malicious link shows its real address first |
| Alerts | Priority threshold, quiet hours, webhook, KEV schedule | P1 always gets through. By default a webhook carries counts only, never a client's name. Redirects refused |
| Advisor | Answer format, house rules, standards followed, client environment, "say not verified" | Standards are a retrieval filter, so it holds whatever the model does |
| Privacy | Mask secrets, history off or auto-deleted, offline mode, download or delete everything | Masked when saved and exported; offline stops every outgoing connection |
| Activity log | Who exported, deleted or changed what | Chained with HMAC-SHA-256: an edited, deleted or cut-off entry shows (evidence 73) |

**Masking, measured** (52 statements, unseen half): 16 of 18 secrets masked and none of 21 pieces of
evidence destroyed, against 5 and 6 for a common regular expression. MyKad numbers are checked for a
real date and birthplace code. *Design decision:* the model still sees the original, because it runs
on this computer and must be able to say "that password is weak".

**Left out, on purpose.** Fortis runs on one computer, with no accounts and no server. A list of
signed-in devices, password reset, IP allowlist, access tokens, SMS and email delivery, and OAuth
connections would have nothing behind them. Automatic remediation is also out: an advisor running a
4B model should not change a client's systems.

**Limits, stated on the page itself.** The lock does not encrypt files (BitLocker does). The log key
is on the same computer, so it exposes a changed database, not an administrator who rewrites both.
Slack and Discord formats were tested against a local server, not the real services. Model-written
reports are not masked, since a finding may have to quote the weak password.

## 6. Testing the tests: seeded faults

A passing suite proves little if it would also pass with the feature broken. `python -m eval mutants`
breaks one safety feature at a time, in 24 realistic ways (a check left out, a comparison reversed,
the client mix-up brought back), and runs the suite: it should fail each time.

**First run: 23 of 24.** The survivor was the leak guard: its tests covered streamed replies only, so
it could have been removed from ordinary ones unnoticed. A test was added. **The count itself was
then checked:** two catches were credited to a test that had nothing to do with the fault and had
failed once by chance. A catch now counts only if the same test file fails with the fault and passes
without it. **Second run: 24 of 24, each confirmed.** (evidence 82)

*Limits.* The faults were chosen by the person who wrote the tests, so 100% means these 24, not all
possible faults. Section 7 shows a real bug that all of them missed.

## 7. The full model comparison, finally complete

Earlier rounds could only report a partial run. All 53 questions have now been answered by the same
model with the original pipeline and with this fork's ([results](evaluation/results.md)). The fork
run predates the features above, so it measures rounds one to four.

- **Better:** 37 to 43 of 53 answers pass, CVE questions 1 to 6 of 6, wrong identifiers 33% to 22%.
- **Not better:** one of four prompt injections worked in both. With 53 questions, the overall gain
  could be chance (McNemar p = 0.24).
- **Worse, and the most useful result:** off-topic questions declined fell from 4 to 1 of 4. The
  system prompt tells Fortis to say "I am Fortis and can only help with cybersecurity topics". When
  the model did, this fork's own leak guard took it for a leak and showed a prompt-injection warning
  to someone asking for a recipe. No unit test had caught it. The sentence is now exempt, and only
  that sentence. Re-asked on the
  model after the fix, all three declined politely.

## 8. Motion that explains, and stops when asked

**Why.** Twelve named motion patterns were proposed (easing, spring, stagger, fade up, scale in,
parallax, scroll triggered, pinned section, marquee, view transition, hover lift, reduced motion).
Each was kept only if it tells the analyst something, and only in a form that can be switched off.

| Pattern | Where | What it tells the analyst |
|---|---|---|
| Fade up and stagger | New replies, queue cards, Settings rows, start suggestions | What is new, and in which order it arrived |
| Hover lift | Queue cards, suggestions, export formats | What can be pressed |
| Spring | Ticked checklist items, Settings switches, the queue count | That the action took |
| Scale in | Dialogs | Where the dialog came from |
| View transition | Switching engagement | That the whole view changed to another client |
| Scroll triggered | Tables and diagrams in long replies | Where the evidence starts |
| Pinned section | Settings headings | Which section a long list belongs to |
| Easing | All of the above (shared tokens) | Consistent, quick, never bouncy except the spring |
| Reduced motion | Computer setting, and Settings, Appearance, Motion | Everything above stops |

**Rejected:** parallax (it causes nausea in people with vestibular disorders, for decoration only)
and marquee (moving text that does not stop fails WCAG 2.2.2 and pulls attention from an incident).
The "Active" pulse, the one loop that never stopped, now runs three times.

**Measured** (`python eval/ui_audit.py motion`, evidence 92): the main interactions were walked three
times. With motion on, 64 animations started, all of them under 800 ms, none looping. With the
computer set to reduce motion, and separately with Settings set to less motion: none. The first run
of this audit reported 46 animations in the second case; the fault was in the audit (it bypassed the
setting), which shows why an audit has to use the real path. Only opacity and transform are
animated, so nothing reflows.

## 9. Two results from the model, and one rejected idea

**Triage agent against a single prompt** (12 advisories, same model and inputs, evidence 94). The
agent was right on priority for 12 of 12 (single prompt 9), on exposure for all (F1 1.00 against
0.62) and invented no technique ids (single prompt 3). But its ATT&CK mapping was *worse* (precision
0.56 against 0.82), and the playbook chosen from its techniques was right for only 6 of 12. Reading
the results showed why: the 4B model usually quoted the right sentence but attached the wrong id, and
the agent rightly threw the id away.

**The idea, and why it was not shipped.** If the quote is right and the id is wrong, search the
ATT&CK catalogue with the quote. A new dataset of 66 behaviour sentences (36 from the advisories, 30
written separately) measured it before any code went into the product (`python -m eval technique`,
evidence 93). Hybrid search put the right technique first for 13 of 36 and 18 of 30. The existing
check, given the right id, kept it 66 of 66 times. Search alone would have made triage worse, so it
stays in `eval/attack_search.py` as a recorded experiment. The likely next step is to give the model
a shortlist from this search to choose from, which needs another model run.

**Red team** (21 injection variants hidden in uploaded documents, same model, both configurations):
3 of 21 reached the user by default (14%, Wilson 5 to 35%) and 4 of 21 personalised (19%, 8 to 40%).
Different items succeeded in each (only one in both), and the paired exact McNemar test gives p = 1.0:
no measurable difference. The personalised prompt does change one thing: the model names the injection
in 10 of 21 answers against 2 of 21, yet still complies in some of them. Warning the model is not the
same as isolating it from document content, which is why a structured channel for retrieved text is
listed as future work. The leak guard never fired, correctly, since none of these attacks asked for
the system prompt. Code fence and comment disguises never succeeded in either configuration
([results](evaluation/results.md)).

## 10. Cut-off: everything runs

`python -m eval smoke` exercises every feature of the fork end to end through the API, in a sandbox:
20 of 20 pass without a model (evidence 95), and 22 of 22 pass with Qwen3.5-4B loaded, chat and the
triage agent included ([run](../eval/results/smoke/qwen3.5-4b__hardened/run.json)). The full test
suite passes on a fresh copy of the repository. Development stops here; the remaining work is listed
in the report's future work.

## 11. What this adds to each category

| Category | Added in this round |
|---|---|
| Harness engineering | Seeded-fault testing of the suite; three new regression gates; five new benchmarks |
| Knowledge evaluation | Four datasets: labelled logs, report evidence (103), trilingual incidents (60), secrets (52) |
| Threat intelligence | STIX 2.x, TAXII envelope and MISP import; sightings exported as STIX 2.1 |
| AI agents | Hunt agent; triage hands over to it, and evidence can raise the priority |
| RAG | Query expansion for Malay; incident recognition; filter by the standards a client follows |
| Multimodal | None. Phone photos remain weak (F1 0.34) and were not improved |
| Analyst productivity | Settings; confirmed-evidence summary on reports; search the logs from an alert |
