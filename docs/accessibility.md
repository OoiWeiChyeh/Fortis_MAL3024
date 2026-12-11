# Usability and accessibility

How Fortis meets each usability and accessibility requirement, how that was
checked, and what is still open. Audit data: [evaluation/accessibility/](evaluation/accessibility/summary.md).
Screenshots: [evidence/](evidence/README.md) images 31 to 40.

## Usability

| Requirement | What Fortis does | Verified by |
|---|---|---|
| Plain language over jargon | **Explain for** setting (Plain language, Analyst, Expert) next to the message box. Plain language asks the model for everyday words, a one-line verdict, at most five numbered one-action steps and who does each one. Every reply, report, slash-command answer and triage brief passes through a deterministic house-style step (`core/textstyle.py`): no emoji, no em dashes, icons replaced by words. | Same question answered at two levels on the real model: 136 words and 5 steps (plain) against 646 words (expert), no em dashes or emoji in either (evidence 31, 32); `test_usability_accessibility.py` |
| Actionable alerts and prioritisation | Every triaged advisory opens with **At a glance**: priority in words ("P1: act today"), why it matters to this client, the single next step, then a short checklist. It is written by code from verified facts, so it cannot over-claim. The **Priority queue** lists triaged advisories across engagements, most urgent first, each with its reason and next step, and can be marked done or reopened. | Real triage of ADV-05 (evidence 33, 34); guidance checked for all 12 evaluation advisories (priority equals the analyst gold, names the affected systems, sentences under 40 words) |
| Guided, error-preventing flows | Deleting an engagement that holds live client data requires typing its name. A model download states size, source, where it is stored and that Fortis will switch to it, and cancelling says nothing changed. Closing an engagement and clearing chat ask first. Errors say what happened and what to do ("Check that a model is loaded: open Model"). | UI tests pin each confirmation; manual run |
| Role and environment clarity | Each engagement is **Live client data** or **Lab, training or test data**, chosen when it is created (existing engagements default to live, the safe assumption). The top bar always shows LIVE CLIENT DATA (striped border) or LAB (dashed border) in words; lab engagements carry a lab badge in the sidebar and in the queue. The selected engagement is labelled "current". | Evidence 35, 39; migration test on an old database |
| Adaptive depth for skill levels | Plain checklist first, analyst detail below it, and machine-readable exports (STIX 2.1, Sigma, ATT&CK Navigator) for specialists in the same brief. Analyst mode (General, GRC, Code, OSINT, CTI) and Explain for combine. | Evidence 31 to 33 |
| Frictionless authentication and privacy settings | Fortis is a single-user local app: it has no login to get wrong, and it only answers on this computer (loopback and origin checks, `core/security.py`). The **Privacy and data** panel shows in plain words everything stored, where, its size, the network policy (no telemetry; the only connection is a model download you choose) and how to delete it. | Evidence 36; `test_local_api_hardening.py` |
| Responsive layouts | Top bar and composer wrap at phone width; dialogs fit 92 % of the viewport; the sidebar becomes a drawer. | axe-core audit at 390 px; evidence 38 |

## Accessibility

| Requirement | What Fortis does | Verified by |
|---|---|---|
| WCAG compliance and screen reader support | One page-level heading; labelled landmarks; real lists and tables; every dialog labelled by its heading; chat is a log region announced politely; status messages in live regions; checklist progress announced ("2 of 5 steps done"). | **axe-core 4.10.2, WCAG 2.2 A/AA plus best practice: 0 violations in 20 states, including every Settings tab and phone width ([data](evaluation/accessibility/axe-settings.json))** (before this work: 1, a missing level-one heading at phone width) |
| Full keyboard navigation | Every control is a real button, link or form field; dialogs trap focus and close with Escape; model rows, queue actions and checklist boxes are reachable by Tab; focus is kept when a list re-renders. | Keyboard-only walkthrough (`eval/ui_audit.py keys`): 60 focus stops across 6 states, 0 without a name, 0 without a visible focus indicator, Escape closes every dialog |
| Text size and contrast choice | **Settings, Appearance**: text to 150% and a high-contrast theme. | Evidence 74 |
| Contrast and non-colour cues | Priorities carry a shape and words (diamond P1, triangle P2, circle P3, square P4); environments carry words and a border pattern; severities are words, not only colours; error messages start with "Error:". | Computed contrast for the 14 colour pairs axe-core cannot measure on gradients: all pass, lowest 5.6:1 for a shape (needs 3:1) and 7.1:1 for text (needs 4.5:1) |
| Alt text and media alternatives | Every rendered diagram is exposed as an image with a description and followed by **Diagram as text**, a list of its connections. Decorative icons are hidden from assistive technology. Fortis has no audio or video. | UI tests; evidence 39 |
| Accessible security checks | No CAPTCHA, puzzle or audio prompt. The app lock is off until a PIN is set; its idle time is the user's choice, or never (WCAG 2.2.1). Pasting a PIN or code is allowed. Long operations (model loading, triage, reports) announce progress and never time out on the user. | Review of all flows |
| Cognitive-friendly structure | Predictable layout; remediation broken into one-action checklist steps; plain summary before detail; motion only when the user allows it (`prefers-reduced-motion`); no flashing content. | UI tests; manual review |
| Inclusive testing and feedback | An accessible **Send feedback** form (category including accessibility, optional assistive technology field), stored locally. Testing with disabled users is not something automated checks can replace: the protocol below is ready to run. | Evidence 37; `test_feedback_is_validated_and_saved` |

## How the checks were run

```bash
python -m server.app --port 8798                 # sandboxed data folder recommended
python eval/ui_audit.py axe  --axe path/to/axe.min.js --out docs/evaluation/accessibility/axe-after.json
python eval/ui_audit.py keys --out docs/evaluation/accessibility/keyboard-after.json
python eval/contrast_check.py
```

axe-core (Deque, MPL-2.0) is downloaded separately and not shipped with
Fortis. The audit runs in headless Edge or Chrome through the DevTools
protocol, with no browser extension.

## Limits

- Automated checks find roughly a third to a half of accessibility problems.
  They cannot judge whether a screen-reader user can actually complete a
  task, whether the language is clear to a novice, or whether a layout is
  calming or overwhelming.
- Screen reader behaviour was reasoned from the markup and the accessibility
  tree, not observed with NVDA, JAWS or VoiceOver on real tasks.
- The plain-language level relies on the model following instructions; the
  house-style step guarantees punctuation, not reading level. The
  deterministic At a glance block is the guaranteed plain part.

## Inclusive test protocol (to run with participants)

Recruit at least five people: two screen-reader users (NVDA or JAWS on
Windows), one keyboard-only user, one person who uses 200 % zoom or high
contrast, and one non-specialist with no security background. Use a lab
engagement with the training documents. For each task record completion,
time, errors, and the participant's own words.

1. Create a lab engagement for a client called "Practice Co".
2. Attach `training/sample-lab-docs/firewall-config.txt` and ask what the biggest risk is.
3. Switch "Explain for" to plain language and ask the same question again. Ask the participant to explain the answer back in their own words.
4. Paste advisory `eval/datasets/advisories/ADV-05.md` after `/triage` and tick the first two checklist steps.
5. Open the priority queue, find the most urgent item, and mark it as done.
6. Find out where Fortis keeps your data and how to delete it.
7. Send feedback about anything that was difficult.

Afterwards, ask the System Usability Scale questions and, for screen-reader
users, which announcements were missing or too noisy. Log every issue in the
feedback form so it is kept with the engagement data.
