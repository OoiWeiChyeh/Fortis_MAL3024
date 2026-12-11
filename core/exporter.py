"""
One-click export of what an analyst sees in Fortis, as PDF, Word or Markdown.

Three things can be exported:

- ``conversation``: a SOC case file for the engagement. The saved chat, the
  open priority-queue alerts and an appendix of every indicator found in the
  conversation (extracted by core/intel/ioc.py, not by the model). It needs
  no model, so it works on any machine and takes about a second.
- ``message``: one Fortis reply, for example a triage brief or a KEV watch
  report, as a standalone document.
- ``report``: the model-written security report (core/routers/report.py);
  this module adds the Markdown renderer for it.

Two handling controls apply to every export, because these files leave the
analyst's machine:

- a Traffic Light Protocol 2.0 label (FIRST, https://www.first.org/tlp/) on
  the first line and in the header and footer of every page, in the label's
  colour on black at 12 point, as the standard asks. The default follows the
  engagement: live client data is TLP:AMBER+STRICT (the client's
  organisation only), a lab engagement is TLP:CLEAR.
- defanging: indicators in the text are rewritten to their safe form
  (hxxp://evil[.]example) so a reader cannot click a live malicious link.
  Code blocks are left as they are, since they may be rules or commands.

Rendering goes Markdown -> markdown-it tokens -> python-docx or reportlab,
so the three formats come from one source and cannot drift apart. The PDF
uses the DejaVu fonts that ship with matplotlib, which cover accented Latin,
Greek, Cyrillic and most symbols that Helvetica lacks, with Helvetica as the
fallback. Chinese and Tamil script are not in DejaVu and still render as
boxes in the PDF; the Word and Markdown exports keep them intact.
"""
from __future__ import annotations

import os
import re
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from urllib.parse import unquote

from markdown_it import MarkdownIt

from . import store
from .config import settings
from .textstyle import tidy

FORMATS = ("pdf", "docx", "md")
KINDS = ("conversation", "message", "report")
TLP_LEVELS = ("TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED")
TLP_MEANING = {
    "TLP:CLEAR": "Disclosure is not limited.",
    "TLP:GREEN": "Limited disclosure, recipients may share within their community but not publicly.",
    "TLP:AMBER": "Limited disclosure, recipients may share within their organisation and its clients on a need-to-know basis.",
    "TLP:AMBER+STRICT": "Limited disclosure, recipients may share only within their own organisation.",
    "TLP:RED": "For the eyes and ears of individual recipients only, no further disclosure.",
}
# FIRST TLP 2.0 colours (text on black for the label)
_TLP_COLOUR = {"TLP:CLEAR": "#FFFFFF", "TLP:GREEN": "#33FF00", "TLP:AMBER": "#FFC000",
               "TLP:AMBER+STRICT": "#FFC000", "TLP:RED": "#FF2B2B"}
MAX_TEXT = 400_000          # characters accepted for a single-reply export
# PDF table column widths: "content" sizes each column by its longest cell,
# so a 64-character SHA-256 fits on one line; "equal" was version 1, kept for
# eval/export_bench.py, which found it split hashes across lines.
PDF_COLUMNS = "content"
_FILE_BASE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_FENCE = re.compile(r"```.*?```", re.S)


def default_tlp(engagement: Optional[Dict]) -> str:
    from . import prefs
    return prefs.get("export_tlp") or ("TLP:CLEAR" if (engagement or {}).get("environment") == "lab" else "TLP:AMBER+STRICT")


# ---- defanging ----------------------------------------------------------------

def defang_text(text: str) -> Tuple[str, int]:
    """Rewrites URLs, domains, IPv4 addresses and email addresses outside code
    blocks to their defanged form. Returns (text, number of indicators)."""
    from .intel.ioc import defang, extract_iocs

    out, pos, total = [], 0, 0
    for m in list(_FENCE.finditer(text)) + [None]:
        end = m.start() if m else len(text)
        prose = text[pos:end]
        found = [i for i in extract_iocs(prose) if i.type in ("url", "domain", "ipv4", "email")]
        # longest first, so a URL is rewritten before the domain inside it
        for ioc in sorted({(i.value, i.type) for i in found}, key=lambda v: -len(v[0])):
            safe = defang(*ioc)
            if safe == ioc[0]:
                continue
            prose, n = re.subn(r"(?<![\w.@/-])" + re.escape(ioc[0]) + r"(?![\w-]|\.\w)", safe, prose)
            total += 1 if n else 0
        out.append(prose)
        if m:
            out.append(m.group(0))
            pos = m.end()
    return "".join(out), total


# ---- case file (conversation export) ------------------------------------------

def _md_cell(s: str) -> str:
    return (s or "").replace("|", "\\|").replace("\n", " ").strip()


_HEADING = re.compile(r"^(#{1,6})(?=\s)", re.M)


def _demote(text: str) -> str:
    """Pushes a reply's own headings below the case file's per-message
    heading (### Fortis), so the document outline stays correct for screen
    readers and the Word navigation pane. Code blocks are left alone."""
    out, pos = [], 0
    for m in list(_FENCE.finditer(text)) + [None]:
        end = m.start() if m else len(text)
        out.append(_HEADING.sub(lambda h: "#" * min(6, len(h.group(1)) + 3), text[pos:end]))
        if m:
            out.append(m.group(0))
            pos = m.end()
    return "".join(out)


def indicators(text: str) -> Tuple[Dict[str, List[str]], List[str], List[str]]:
    """(defanged network and file indicators by type, CVEs, ATT&CK ids) found
    in *text* outside code blocks, by the deterministic extractor."""
    from .intel.ioc import defang, extract_iocs

    iocs = extract_iocs(_FENCE.sub(" ", text)) if text else []
    by_type: Dict[str, List[str]] = {}
    for i in iocs:
        if i.type in ("cve", "attack_technique"):
            continue
        v = defang(i.value, i.type)
        if v not in by_type.setdefault(i.type, []):
            by_type[i.type].append(v)
    cves = sorted({i.value.upper() for i in iocs if i.type == "cve"})
    techs = sorted({i.value for i in iocs if i.type == "attack_technique"})
    return by_type, cves, techs


def indicator_appendix(by_type: Dict[str, List[str]]) -> List[str]:
    if not by_type:
        return []
    lines = ["## Appendix: indicators found in this conversation", "",
             "Extracted by Fortis's deterministic extractor, not by the model, and shown defanged. "
             "Confirm each one against its source before you block or share it.", "",
             "| Type | Indicator |", "|---|---|"]
    for typ in sorted(by_type):
        lines += [f"| {typ} | `{v}` |" for v in by_type[typ]]
    return lines + [""]


def case_file(engagement_id: str) -> str:
    """Markdown case file for one engagement: summary, open alerts, the saved
    conversation and two appendices. Built by code, no model call."""
    eng = store.get_engagement(engagement_id)
    if not eng:
        raise KeyError(engagement_id)
    turns = store.get_chat_history(engagement_id)
    alerts = [a for a in store.list_alerts(engagement_id) if a["status"] == "open"]
    by_type, cves, techs = indicators("\n\n".join(t["content"] for t in turns))

    lines = [
        f"# Case file: {eng['client_name']}, {eng['name']}",
        "",
        f"Engagement `{eng['id']}`, {'lab (synthetic data)' if eng.get('environment') == 'lab' else 'live client data'}. "
        f"Exported {datetime.now(timezone.utc).strftime('%d %B %Y, %H:%M')} UTC.",
        "",
        "## Summary",
        "",
        f"- Saved conversation: {len(turns)} message{'s' if len(turns) != 1 else ''}",
        f"- Open alerts: {len(alerts)}"
        + (" (" + ", ".join(f"{sum(a['priority'] == p for a in alerts)} {p}" for p in ('P1', 'P2', 'P3', 'P4')
                            if any(a['priority'] == p for a in alerts)) + ")" if alerts else ""),
        f"- Indicators found in the conversation: {sum(len(v) for v in by_type.values())}",
        f"- CVEs mentioned: {', '.join(cves) if cves else 'none'}",
        f"- ATT&CK techniques mentioned: {', '.join(techs) if techs else 'none'}",
        "",
    ]
    if alerts:
        lines += ["## Open alerts", "", "| Priority | Alert | Why it matters | Next step |", "|---|---|---|---|"]
        lines += [f"| {a['priority']} | {_md_cell(a['title'])} | {_md_cell(a['why'])} | {_md_cell(a['next_step'])} |"
                  for a in alerts]
        lines.append("")
    lines += ["## Conversation", ""]
    if not turns:
        lines += ["No saved messages for this engagement yet.", ""]
    for t in turns:
        who = "Analyst" if t["role"] == "user" else "Fortis"
        when = (t.get("created_at") or "")[:16].replace("T", " ")
        lines += [f"### {who}{', ' + when + ' UTC' if when else ''}", "", _demote(t["content"].strip()), ""]
    lines += indicator_appendix(by_type)
    if cves or techs:
        lines += intel_appendix(cves, techs)
    return "\n".join(lines)


def intel_appendix(cves: List[str], techs: List[str]) -> List[str]:
    """Checks every CVE and ATT&CK id in the conversation against the local
    CISA KEV and ATT&CK catalogues, so the reader of the file can see which
    identifiers are real, which are exploited in the wild, and which the
    model may have invented. Code, not the model, fills this table."""
    from .intel.enrich import catalogue_versions, lookup_kev, lookup_technique

    v = catalogue_versions()
    out = ["## Appendix: identifiers checked against threat intelligence", "",
           f"Checked on export against MITRE ATT&CK v{v.get('attack', '?')} and CISA KEV {v.get('kev', '?')}, "
           "both stored on this computer.", ""]
    if cves:
        out += ["| CVE | Known exploited (CISA KEV) | Vendor and product | Federal due date | Ransomware use |",
                "|---|---|---|---|---|"]
        for c in cves:
            k = lookup_kev(c)
            out.append(f"| {c} | yes, added {k['date_added']} | {_md_cell(k['vendor'] + ' ' + k['product'])} | "
                       f"{k['due_date']} | {k.get('ransomware', 'Unknown')} |" if k else
                       f"| {c} | not in KEV | | | |")
        out += ["", "Not in KEV does not mean safe: KEV lists only vulnerabilities with confirmed exploitation.", ""]
    if techs:
        out += ["| Technique | Name in ATT&CK | Status |", "|---|---|---|"]
        for t in techs:
            info = lookup_technique(t)
            status = info["status"] if info else "unknown"
            label = {"valid": "valid", "revoked": "revoked, do not use", "deprecated": "deprecated",
                     "unknown": "not an ATT&CK id, possibly invented"}[status]
            out.append(f"| {t} | {_md_cell(info['name']) if info else ''} | {label} |")
        out.append("")
    return out


def report_markdown(report) -> str:
    """Markdown rendering of a SecurityReport (core/reports/schema.py)."""
    from .reports.schema import SEVERITY_ORDER, severity_counts

    counts = severity_counts(report)
    lines = [f"# {report.title}", "", "Cybersecurity assessment report, "
             f"{datetime.now().strftime('%d %B %Y')}.", "",
             "## Executive summary", "", report.executive_summary, "",
             f"Overall risk rating: **{report.overall_risk_rating}**", "",
             "| Severity | Findings |", "|---|---|"]
    lines += [f"| {s} | {counts[s]} |" for s in SEVERITY_ORDER]
    lines += ["", "## Client context", "", report.client_context, "", "## Scope", "", report.scope, "",
              "## Findings", ""]
    order = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    for n, f in enumerate(sorted(report.findings, key=lambda f: order.get(f.severity, 9)), start=1):
        lines += [f"### {n}. {f.title}", "", f"- Severity: **{f.severity}**"]
        if f.framework:
            lines.append(f"- Framework: {f.framework}{' ' + f.control_id if f.control_id else ''}")
        if f.source_file:
            lines.append(f"- Source: {f.source_file}")
        lines += ["", f.description, "", f"Evidence: {f.evidence}", "",
                  *([f"Evidence check: {f.evidence_check}", ""] if f.evidence_check else []), f"Remediation: {f.remediation}", ""]
    if report.recommendations_summary:
        lines += ["## Recommendations", ""] + [f"{i}. {r}" for i, r in enumerate(report.recommendations_summary, 1)] + [""]
    if report.diagram:
        lines += ["## Architecture diagram", "", "```mermaid", report.diagram.strip(), "```", ""]
    return "\n".join(lines)


def render_report_md(report, output_path: str) -> str:
    """Report renderer for the 'md' format (registered by core/routers/report.py)."""
    with open(output_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(tidy(report_markdown(report)))
    return output_path


# ---- Markdown -> blocks -------------------------------------------------------
# A small intermediate form both writers share: a list of blocks, each with
# inline runs (text, bold, italic, code, link).

def _inline(tok) -> List[Dict]:
    runs, bold, ital, href = [], 0, 0, None
    for c in tok.children or []:
        t = c.type
        if t == "strong_open": bold += 1
        elif t == "strong_close": bold -= 1
        elif t == "em_open": ital += 1
        elif t == "em_close": ital -= 1
        elif t == "link_open": href = unquote(c.attrGet("href") or "")
        elif t == "link_close":
            if href and href.lower().startswith(("http://", "https://", "hxxp://", "hxxps://")) and runs and runs[-1]["text"] != href:
                runs.append({"text": f" ({href})", "b": False, "i": False, "code": False})
            href = None
        elif t in ("softbreak", "hardbreak"): runs.append({"text": "\n" if t == "hardbreak" else " ", "b": False, "i": False, "code": False})
        elif t == "code_inline": runs.append({"text": c.content, "b": bool(bold), "i": bool(ital), "code": True})
        elif t == "image": runs.append({"text": f"[image: {c.content or c.attrGet('alt') or ''}]", "b": False, "i": True, "code": False})
        elif t in ("text", "html_inline"): runs.append({"text": c.content, "b": bool(bold), "i": bool(ital), "code": False})
    return runs


def blocks(markdown: str) -> List[Dict]:
    """Flattens Markdown into heading / para / item / code / table / rule blocks."""
    md = MarkdownIt("commonmark").enable("table").enable("strikethrough")
    toks = md.parse(markdown or "")
    out, lists, i = [], [], 0          # lists: stack of [ordered, counter]
    quote = 0
    while i < len(toks):
        t = toks[i]
        if t.type == "heading_open":
            out.append({"kind": "heading", "level": int(t.tag[1]), "runs": _inline(toks[i + 1])})
            i += 3
            continue
        if t.type in ("bullet_list_open", "ordered_list_open"):
            lists.append([t.type.startswith("ordered"), int(t.attrGet("start") or 1) - 1])
        elif t.type in ("bullet_list_close", "ordered_list_close"):
            lists.pop()
        elif t.type == "list_item_open":
            lists[-1][1] += 1
            marker = f"{lists[-1][1]}." if lists[-1][0] else "\u2022"
            # the item's first paragraph carries the marker; later ones indent
            j = i + 1
            if j < len(toks) and toks[j].type == "paragraph_open":
                out.append({"kind": "item", "depth": len(lists), "marker": marker, "runs": _inline(toks[j + 1])})
                i = j + 3
                continue
        elif t.type == "blockquote_open":
            quote += 1
        elif t.type == "blockquote_close":
            quote -= 1
        elif t.type == "paragraph_open":
            kind = "item_cont" if lists else ("quote" if quote else "para")
            out.append({"kind": kind, "depth": len(lists), "runs": _inline(toks[i + 1])})
            i += 3
            continue
        elif t.type in ("fence", "code_block"):
            out.append({"kind": "code", "text": t.content.rstrip("\n"), "lang": (t.info or "").strip()})
        elif t.type == "html_block":
            out.append({"kind": "para", "depth": 0, "runs": [{"text": t.content.strip(), "b": False, "i": False, "code": False}]})
        elif t.type == "hr":
            out.append({"kind": "rule"})
        elif t.type == "table_open":
            rows, j, row = [], i + 1, None
            while toks[j].type != "table_close":
                if toks[j].type == "tr_open":
                    row = []
                elif toks[j].type == "tr_close":
                    rows.append(row)
                elif toks[j].type == "inline":
                    row.append(_inline(toks[j]))
                j += 1
            out.append({"kind": "table", "rows": rows})
            i = j + 1
            continue
        i += 1
    return out


def _plain(runs: List[Dict]) -> str:
    return "".join(r["text"] for r in runs)


# ---- writers ------------------------------------------------------------------

def _with_title(markdown: str, title: str) -> str:
    """Every export opens with one level-1 heading: the document's own if it
    has one (the case file), otherwise the export title (a single reply)."""
    return markdown if re.match(r"\s*# ", markdown) else f"# {title}\n\n{markdown}"


def _write_md(markdown: str, path: str, title: str, tlp: str) -> None:
    head = f"**{tlp}**: {TLP_MEANING[tlp]}\n\n"
    body = _with_title(markdown, title)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(head + body.rstrip() + "\n\n---\n\nExported from Fortis, a local AI security assistant. "
                 "AI-written content: check identifiers and figures before you rely on them.\n")


def _write_docx(markdown: str, path: str, title: str, tlp: str) -> None:
    from docx import Document
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Pt, RGBColor

    doc = Document()
    doc.core_properties.title = title
    doc.core_properties.subject = tlp
    doc.core_properties.author = "Fortis"
    doc.core_properties.keywords = tlp

    sec = doc.sections[0]
    def tlp_run(par, text):
        """TLP 2.0 label: its colour on black, bold, 12 point."""
        run = par.add_run(text)
        run.bold = True
        run.font.size = Pt(12)
        run.font.color.rgb = RGBColor.from_string(_TLP_COLOUR[tlp].lstrip("#"))
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear")
        shd.set(qn("w:fill"), "000000")
        run._r.get_or_add_rPr().append(shd)
        return run

    hp = sec.header.paragraphs[0]
    tlp_run(hp, tlp)
    hp.add_run(f"    {title}")
    fp = sec.footer.paragraphs[0]
    tlp_run(fp, tlp)
    fp.add_run("  Exported from Fortis. Page ")
    # PAGE field so Word numbers every page itself
    r = fp.add_run()
    for kind, text in (("begin", None), (None, "PAGE"), ("end", None)):
        if kind:
            el = OxmlElement("w:fldChar")
            el.set(qn("w:fldCharType"), kind)
        else:
            el = OxmlElement("w:instrText")
            el.set(qn("xml:space"), "preserve")
            el.text = text
        r._r.append(el)

    banner = doc.add_paragraph()
    br = banner.add_run(f"{tlp}: {TLP_MEANING[tlp]}")
    br.bold = True
    br.font.color.rgb = RGBColor.from_string(_TLP_COLOUR[tlp].lstrip("#"))
    shade = OxmlElement("w:shd")
    shade.set(qn("w:val"), "clear")
    shade.set(qn("w:fill"), "000000")
    banner._p.get_or_add_pPr().append(shade)

    def add_runs(par, runs):
        for run in runs:
            rr = par.add_run(run["text"])
            rr.bold = run["b"] or None
            rr.italic = run["i"] or None
            if run["code"]:
                rr.font.name = "Consolas"
                rr.font.size = Pt(9.5)

    bl = blocks(_with_title(markdown, title))
    for b in bl:
        k = b["kind"]
        if k == "heading":
            add_runs(doc.add_heading(level=min(b["level"], 4)), b["runs"])
        elif k == "item":
            style = "List Number" if b["marker"][0].isdigit() else "List Bullet"
            if b["depth"] > 1:
                style += f" {min(b['depth'], 3)}"
            add_runs(doc.add_paragraph(style=style), b["runs"])
        elif k == "item_cont":
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Pt(18 * b["depth"])
            add_runs(p, b["runs"])
        elif k == "quote":
            add_runs(doc.add_paragraph(style="Intense Quote"), b["runs"])
        elif k == "code":
            p = doc.add_paragraph()
            rr = p.add_run(b["text"])
            rr.font.name = "Consolas"
            rr.font.size = Pt(9)
            p.paragraph_format.left_indent = Pt(12)
        elif k == "rule":
            doc.add_paragraph("_" * 40)
        elif k == "table" and b["rows"]:
            cols = max(len(r) for r in b["rows"])
            table = doc.add_table(rows=0, cols=cols)
            table.style = "Light Grid Accent 1"
            table.alignment = WD_TABLE_ALIGNMENT.CENTER
            for ri, row in enumerate(b["rows"]):
                cells = table.add_row().cells
                for ci in range(cols):
                    par = cells[ci].paragraphs[0]
                    add_runs(par, row[ci] if ci < len(row) else [])
                    if ri == 0:
                        for rr in par.runs:
                            rr.bold = True
            # header row repeats on every page
            trpr = table.rows[0]._tr.get_or_add_trPr()
            hdr = OxmlElement("w:tblHeader")
            hdr.set(qn("w:val"), "true")
            trpr.append(hdr)
        else:
            add_runs(doc.add_paragraph(), b.get("runs", []))
    doc.add_paragraph()
    doc.add_paragraph("Exported from Fortis, a local AI security assistant. AI-written content: "
                      "check identifiers and figures before you rely on them.").runs[0].italic = True
    doc.save(path)


_FONTS: Optional[Tuple[str, str]] = None


def _pdf_fonts() -> Tuple[str, str]:
    """(body family, mono family). DejaVu covers far more scripts than the
    built-in Helvetica; fall back to the built-ins if it cannot be found."""
    global _FONTS
    if _FONTS:
        return _FONTS
    try:
        import matplotlib
        from reportlab.lib.fonts import addMapping
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont

        d = os.path.join(matplotlib.get_data_path(), "fonts", "ttf")
        for name, f in (("FSans", "DejaVuSans"), ("FSans-B", "DejaVuSans-Bold"), ("FSans-I", "DejaVuSans-Oblique"),
                        ("FSans-BI", "DejaVuSans-BoldOblique"), ("FMono", "DejaVuSansMono")):
            pdfmetrics.registerFont(TTFont(name, os.path.join(d, f + ".ttf")))
        addMapping("FSans", 0, 0, "FSans"); addMapping("FSans", 1, 0, "FSans-B")
        addMapping("FSans", 0, 1, "FSans-I"); addMapping("FSans", 1, 1, "FSans-BI")
        addMapping("FMono", 0, 0, "FMono"); addMapping("FMono", 1, 0, "FMono")
        addMapping("FMono", 0, 1, "FMono"); addMapping("FMono", 1, 1, "FMono")
        _FONTS = ("FSans", "FMono")
    except Exception:
        _FONTS = ("Helvetica", "Courier")
    return _FONTS


def _x(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _col_widths(rows: List[List[List[Dict]]], cols: int, width: float) -> List[float]:
    if PDF_COLUMNS == "equal":
        return [width / cols] * cols
    # longest cell per column (capped, so one long sentence cannot starve
    # the others), with a floor so a short column still fits its header
    need = [max((min(len(_plain(r[c])), 90) if c < len(r) else 0) for r in rows) + 3 for c in range(cols)]
    # and never narrower than the column's longest word, so a header such
    # as "Priority" is not broken mid-word (about 5 pt per character at 8.5 pt)
    word = [max((max((len(w) for w in _plain(r[c]).split()), default=0) if c < len(r) else 0) for r in rows) + 2
            for c in range(cols)]
    raw = [max(width * 0.08, min(width * 0.4, word[c] * 5.2), width * need[c] / sum(need)) for c in range(cols)]
    return [w * width / sum(raw) for w in raw]


def _write_pdf(markdown: str, path: str, title: str, tlp: str) -> None:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    body, mono = _pdf_fonts()
    ss = getSampleStyleSheet()
    base = ParagraphStyle("b", parent=ss["BodyText"], fontName=body, fontSize=10, leading=14)
    styles = {
        "para": base,
        "quote": ParagraphStyle("q", parent=base, leftIndent=14, textColor=colors.HexColor("#444444")),
        "code": ParagraphStyle("c", parent=base, fontName=mono, fontSize=8.5, leading=11, leftIndent=8,
                               backColor=colors.HexColor("#F3F4F6"), borderPadding=4, wordWrap="CJK"),
        "cell": ParagraphStyle("t", parent=base, fontSize=8.5, leading=11, wordWrap="CJK"),
        "small": ParagraphStyle("s", parent=base, fontSize=8, textColor=colors.HexColor("#555555")),
    }
    heads = {lvl: ParagraphStyle(f"h{lvl}", parent=ss[f"Heading{min(lvl, 4)}"], fontName=body,
                                 textColor=colors.HexColor("#0B3954")) for lvl in range(1, 7)}

    def mark(runs) -> str:
        parts = []
        for r in runs:
            t = _x(r["text"]).replace("\n", "<br/>")
            if r["code"]:
                t = f'<font face="{mono}" size="9">{t}</font>'
            if r["b"]:
                t = f"<b>{t}</b>"
            if r["i"]:
                t = f"<i>{t}</i>"
            parts.append(t)
        return "".join(parts)

    def page(canvas, doc_):
        canvas.saveState()
        w, h = A4
        # TLP 2.0: the label in the header and footer of every page, in its
        # colour on black, 12 point or larger
        bold = body + "-B" if body == "FSans" else "Helvetica-Bold"

        def label(y):
            canvas.setFont(bold, 12)
            tw = canvas.stringWidth(tlp, bold, 12)
            canvas.setFillColor(colors.black)
            canvas.rect(18 * mm - 3, y - 4, tw + 10, 17, stroke=0, fill=1)
            canvas.setFillColor(colors.HexColor(_TLP_COLOUR[tlp]))
            canvas.drawString(18 * mm + 2, y, tlp)
            return tw

        label(h - 14 * mm)
        tw = label(9 * mm)
        canvas.setFillColor(colors.HexColor("#555555"))
        canvas.setFont(body, 8)
        canvas.drawRightString(w - 18 * mm, h - 14 * mm, title[:90])
        canvas.drawString(18 * mm + tw + 14, 9 * mm + 2, f"Exported from Fortis on {datetime.now().strftime('%d %b %Y')}.")
        canvas.drawRightString(w - 18 * mm, 9 * mm + 2, f"Page {doc_.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(path, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=22 * mm, bottomMargin=18 * mm, title=title, author="Fortis",
                            subject=tlp, keywords=tlp)
    story = [Paragraph(f"<b>{_x(tlp)}</b>: {_x(TLP_MEANING[tlp])}", styles["small"]), Spacer(1, 6)]
    width = A4[0] - 36 * mm
    for b in blocks(_with_title(markdown, title)):
        k = b["kind"]
        if k == "heading":
            story.append(Paragraph(mark(b["runs"]), heads[b["level"]]))
        elif k in ("item", "item_cont"):
            st = ParagraphStyle("li", parent=base, leftIndent=14 * b["depth"], bulletIndent=14 * b["depth"] - 10)
            story.append(Paragraph(mark(b["runs"]), st, bulletText=b.get("marker") if k == "item" else None))
        elif k == "code":
            story.append(Paragraph(_x(b["text"]).replace(" ", "&nbsp;").replace("\n", "<br/>"), styles["code"]))
            story.append(Spacer(1, 4))
        elif k == "rule":
            story.append(Spacer(1, 4))
            story.append(Table([[""]], colWidths=[width], style=[("LINEABOVE", (0, 0), (-1, 0), 0.5, colors.grey)]))
        elif k == "table" and b["rows"]:
            cols = max(len(r) for r in b["rows"])
            data = [[Paragraph(mark(r[c]) if c < len(r) else "", styles["cell"]) for c in range(cols)] for r in b["rows"]]
            t = Table(data, colWidths=_col_widths(b["rows"], cols, width), repeatRows=1)
            t.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EEF4")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#B0B8C0")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]))
            story += [t, Spacer(1, 6)]
        else:
            story.append(Paragraph(mark(b.get("runs", [])), styles[k if k in styles else "para"]))
    story += [Spacer(1, 10), Paragraph("<i>Exported from Fortis, a local AI security assistant. AI-written content: "
                                       "check identifiers and figures before you rely on them.</i>", styles["small"])]
    doc.build(story, onFirstPage=page, onLaterPages=page)


_WRITERS = {"md": _write_md, "docx": _write_docx, "pdf": _write_pdf}


# ---- entry point ----------------------------------------------------------------

def export_markdown(markdown: str, fmt: str, *, title: str, tlp: str, defang: bool = True,
                    name_hint: str = "export") -> Dict:
    """Writes *markdown* as *fmt* into settings.report_dir and returns the
    download metadata. Raises ValueError on a bad format or TLP label."""
    fmt = (fmt or "").lower().lstrip(".")
    if fmt not in FORMATS:
        raise ValueError(f"format must be one of {list(FORMATS)}")
    tlp = (tlp or "").upper()
    if tlp not in TLP_LEVELS:
        raise ValueError(f"tlp must be one of {list(TLP_LEVELS)}")
    from . import prefs
    text, masked = tidy(markdown), []
    if prefs.get("mask_secrets"):
        from .redact import mask
        text, masked = mask(text)
    org = prefs.get("org_name")
    if org:
        title = f"{org}: {title}"
    defanged = 0
    if defang:
        text, defanged = defang_text(text)
    os.makedirs(settings.report_dir, exist_ok=True)
    base = _FILE_BASE_RE.sub("-", name_hint.lower())[:80].strip("-") or "export"
    filename = f"{base}_{datetime.now().strftime('%Y%m%d%H%M%S')}_{uuid.uuid4().hex[:6]}.{fmt}"
    path = os.path.join(settings.report_dir, filename)
    _WRITERS[fmt](text, path, tidy(title), tlp)
    return {"download_url": f"/report/download/{filename}", "filename": filename, "format": fmt,
            "path": os.path.abspath(path), "bytes": os.path.getsize(path), "tlp": tlp,
            "defanged_indicators": defanged, "masked_secrets": len(masked)}
