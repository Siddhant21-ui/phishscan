"""
PDF report - the version you attach to a ticket or hand to a manager.
It follows the 8-step triage method in triage.py and ends with an analyst
sign-off box, because a human must confirm the tool's verdict.

Uses the fpdf2 library. PDF's built-in fonts only support basic Latin
characters, so pdf_text() turns anything else into a visible code like \\u0430.
That's actually useful: a Cyrillic 'а' hiding in a domain becomes obvious.
"""

import os

from fpdf import FPDF

from phishscan import __version__
from phishscan.models import HIGH, INFO, LOW, MEDIUM, OK
from phishscan.report import (DISCLAIMER, evidence_summary_text, findings_for_step, indicator_rows,
                              overview_text)
from phishscan.scoring import LIKELY_SAFE, MALICIOUS, SUSPICIOUS
from phishscan.attack import ATTACK_VERSION, COVERAGE, tactics_in_order
from phishscan.triage import CHECK, ESCALATE, GUIDE_NAME, GUIDE_URL, NO, REPORTER_QUESTIONS, STEPS

# Colours as (red, green, blue) - the same scheme as the terminal output.
ACCENT = (0, 130, 160)
TEXT = (30, 30, 30)
GREY = (110, 110, 110)

SEVERITY_COLOURS = {
    HIGH: (200, 30, 30),
    MEDIUM: (200, 130, 0),
    LOW: (0, 130, 160),
    INFO: (110, 110, 110),
    OK: (30, 140, 60),
}

VERDICT_COLOURS = {
    MALICIOUS: (200, 30, 30),
    SUSPICIOUS: (200, 130, 0),
    LIKELY_SAFE: (30, 140, 60),
}

ESCALATION_COLOURS = {
    ESCALATE: (200, 30, 30),
    CHECK: (200, 130, 0),
    NO: (110, 110, 110),
}

# Fancy punctuation -> plain characters the built-in PDF fonts can draw.
PLAIN_PUNCTUATION = {"—": "-", "–": "-", "‘": "'", "’": "'", "“": '"', "”": '"', "•": "-", "…": "..."}

TAG_WIDTH = 22   # width (mm) of the left column holding HIGH / TODO / ESCALATE


def pdf_text(text):
    """Make text safe for the PDF's built-in font."""
    text = text or ""
    for fancy, plain in PLAIN_PUNCTUATION.items():
        text = text.replace(fancy, plain)

    safe = ""
    for character in text:
        code = ord(character)
        is_control = (code < 32 and character != "\n") or (127 <= code <= 159)
        if is_control or code > 255:
            safe += f"\\u{code:04x}"
        else:
            safe += character
    return safe


class ReportPDF(FPDF):
    """FPDF calls footer() automatically at the bottom of every page."""

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(*GREY)
        self.cell(0, 10, f"PhishScan v{__version__}  |  Page {self.page_no()}/{{nb}}", align="C")


# --------------------------------------------------------------- helpers

def write_wrapped(pdf, height, text):
    """Write text that wraps, then move to the start of the next line."""
    pdf.multi_cell(0, height, pdf_text(text), align="L", new_x="LMARGIN", new_y="NEXT")


def section_heading(pdf, title):
    # Don't leave a heading alone at the bottom of a page
    if pdf.get_y() > pdf.h - 45:
        pdf.add_page()
    pdf.ln(4)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(*ACCENT)
    pdf.cell(0, 8, pdf_text(title), new_x="LMARGIN", new_y="NEXT")
    pdf.set_draw_color(*ACCENT)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.ln(2)


def tagged_row(pdf, tag, tag_colour, title, evidence=""):
    """One row:  TAG   Title
                       evidence (small grey text)"""
    pdf.set_font("Helvetica", "B", 8)
    pdf.set_text_color(*tag_colour)
    pdf.cell(TAG_WIDTH, 6, tag)
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(*TEXT)
    write_wrapped(pdf, 6, title)
    if evidence:
        pdf.set_x(pdf.l_margin + TAG_WIDTH)
        pdf.set_font("Courier", "", 8)
        pdf.set_text_color(*GREY)
        write_wrapped(pdf, 4.5, evidence)
    pdf.ln(1)


def checkbox_row(pdf, text):
    """An empty box for the analyst to tick, then the text."""
    x = pdf.l_margin + TAG_WIDTH - 6
    pdf.set_draw_color(*GREY)
    pdf.rect(x, pdf.get_y() + 1.4, 3.2, 3.2)
    pdf.set_x(pdf.l_margin + TAG_WIDTH)
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(*GREY)
    write_wrapped(pdf, 6, text)


def yes_no_row(pdf, question):
    """Question ............ [ ] Yes  [ ] No"""
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(*TEXT)
    pdf.cell(130, 7, pdf_text(question))
    pdf.set_draw_color(*GREY)
    for label in ["Yes", "No"]:
        x = pdf.get_x()
        pdf.rect(x, pdf.get_y() + 1.9, 3.2, 3.2)
        pdf.set_x(x + 5)
        pdf.cell(14, 7, label)
    pdf.ln(7)


# ------------------------------------------------------------ the report

def save_pdf_report(result, path, framework="phin"):
    pdf = ReportPDF()
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.add_page()

    # --- title
    pdf.set_font("Helvetica", "B", 20)
    pdf.set_text_color(*ACCENT)
    title = "Phishing ATT&CK Report" if framework == "mitre" else "Phishing Triage Report"
    pdf.cell(0, 10, title, new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 8)
    pdf.set_text_color(*GREY)
    write_wrapped(pdf, 4.5, f"Generated {result['analysed_at']} by PhishScan v{__version__}")
    if framework == "mitre":
        write_wrapped(pdf, 4.5, "Framework: MITRE ATT&CK Enterprise " + ATTACK_VERSION
                      + " (https://attack.mitre.org/techniques/T1566/)")
    else:
        write_wrapped(pdf, 4.5, f"Framework: {GUIDE_NAME} ({GUIDE_URL})")
    pdf.ln(4)

    # --- case summary
    summary = [
        ("File", result["source"]),
        ("Subject", result["subject"]),
        ("From", result["from"]),
        ("Overview", overview_text(result)),
        ("Risk score", f"{result['risk_score']}/100"),
        ("Escalate", "YES" if result["escalate"] else "No automatic trigger - see Escalation checks"),
    ]
    for label, value in summary:
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(*TEXT)
        pdf.cell(28, 7, label)
        pdf.set_font("Helvetica", "", 10)
        write_wrapped(pdf, 7, value)

    # --- verdict banner
    pdf.ln(3)
    pdf.set_fill_color(*VERDICT_COLOURS[result["verdict"]])
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 12, f"  TOOL VERDICT: {result['verdict']}", fill=True, new_x="LMARGIN", new_y="NEXT")

    if framework == "mitre":
        attack_sections(pdf, result)
    else:
        phin_sections(pdf, result)
    closing_sections(pdf, result)

    # Create the folder if needed (e.g. -o reports/today/mail.pdf)
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    pdf.output(path)


def phin_sections(pdf, result):
    # --- before you start
    section_heading(pdf, "Before you start - ask the reporter")
    for question in REPORTER_QUESTIONS:
        yes_no_row(pdf, question)

    # --- steps 1 to 8
    for step in STEPS:
        section_heading(pdf, f"Step {step['number']} - {step['title']}")
        if step["number"] == 1:
            tagged_row(pdf, "INFO", GREY, overview_text(result))
        if step["number"] == 8:
            tagged_row(pdf, "INFO", GREY, evidence_summary_text(result))
        for finding in findings_for_step(result, step, include_ok=True):
            tagged_row(pdf, finding.severity, SEVERITY_COLOURS[finding.severity], finding.title, finding.evidence)
        for question in step["manual"]:
            checkbox_row(pdf, question)

    pdf_indicators(pdf, result)
    pdf_escalation(pdf, result)


def pdf_indicators(pdf, result):
    section_heading(pdf, "Indicators (look up in threat intel - do not click)")
    rows = indicator_rows(result)
    if not rows:
        tagged_row(pdf, "INFO", GREY, "No indicators found")
    for label, value in rows:
        pdf.set_font("Helvetica", "B", 8)
        pdf.set_text_color(*ACCENT)
        pdf.cell(TAG_WIDTH, 5.5, label.upper())
        pdf.set_font("Courier", "", 8)
        pdf.set_text_color(*TEXT)
        write_wrapped(pdf, 5.5, value)


def pdf_escalation(pdf, result):
    section_heading(pdf, "Escalation checks")
    for check in result["escalation"]:
        tagged_row(pdf, check["status"], ESCALATION_COLOURS[check["status"]], check["criterion"], check["note"])


def attack_sections(pdf, result):
    attack = result["attack"]

    # --- techniques, grouped by tactic in attack order
    if not attack["techniques"]:
        section_heading(pdf, "ATT&CK techniques")
        tagged_row(pdf, "INFO", GREY, "No ATT&CK techniques identified from this email's evidence")
    for tactic, techniques in tactics_in_order(attack):
        section_heading(pdf, "Tactic: " + tactic)
        for technique in techniques:
            evidence = technique["status"] + "\nEvidence: " + "; ".join(technique["evidence"])
            evidence += "\n" + technique["url"]
            tagged_row(pdf, technique["id"], ACCENT, technique["name"], evidence)

    pdf_indicators(pdf, result)

    # --- mitigations
    section_heading(pdf, "ATT&CK mitigations")
    for mitigation in attack["mitigations"]:
        tagged_row(pdf, mitigation["id"], ACCENT, mitigation["name"],
                   mitigation["advice"] + "\nFor: " + ", ".join(mitigation["for"]))

    # --- hunting
    if attack["hunting"]:
        section_heading(pdf, "Hunt for post-delivery activity")
        for item in attack["hunting"]:
            checkbox_row(pdf, item["tip"])

    pdf_escalation(pdf, result)

    # --- coverage
    section_heading(pdf, "PhishScan coverage of T1566 Phishing")
    for name, status, note in COVERAGE:
        colour = SEVERITY_COLOURS[OK] if status == "Covered" else GREY
        tagged_row(pdf, status.upper(), colour, name, note)


def closing_sections(pdf, result):
    # --- actions
    section_heading(pdf, "Recommended actions")
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(*TEXT)
    number = 0
    for action in result["actions"]:
        number += 1
        write_wrapped(pdf, 6, f"{number}. {action}")

    # --- disclaimer
    pdf.ln(4)
    pdf.set_font("Helvetica", "I", 8)
    pdf.set_text_color(*GREY)
    write_wrapped(pdf, 4.5, DISCLAIMER)

    # --- analyst sign-off (needs about 70 mm - keep the whole box on one page)
    if pdf.get_y() > pdf.h - 75:
        pdf.add_page()
    section_heading(pdf, "Analyst sign-off")
    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(*TEXT)
    pdf.cell(0, 9, "Analyst: ______________________________     Date: ________________",
             new_x="LMARGIN", new_y="NEXT")
    pdf.cell(28, 9, "Final verdict:")
    pdf.set_draw_color(*GREY)
    for label in ["Safe", "Suspicious", "Malicious"]:
        x = pdf.get_x()
        pdf.rect(x, pdf.get_y() + 2.9, 3.2, 3.2)
        pdf.set_x(x + 5)
        pdf.cell(26, 9, label)
    pdf.ln(9)
    pdf.cell(0, 9, "Notes:", new_x="LMARGIN", new_y="NEXT")
    for _ in range(3):
        pdf.ln(7)
        pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
