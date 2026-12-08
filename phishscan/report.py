"""
Terminal, Markdown and JSON reports. All of them follow the 8-step triage
method in triage.py.

Style rules - one consistent look, like nuclei:
  * plain text, with ONE accent colour (cyan) for structure
  * only the severity word is coloured: high = red, medium = yellow, low = cyan
  * passed checks (OK) are hidden unless you use -v / --verbose

Security note: everything we print comes from the attacker's email.
  * We print with rich's Text objects (not markup strings), so text like
    "[bold red]" inside an email can't change our output's styling.
  * We escape invisible control characters, so a header can't hide terminal
    escape codes or right-to-left tricks.
  * URLs, domains and IPs are defanged (hxxp://evil[.]com) so nobody clicks them.
"""

import json

from rich.table import Table
from rich.text import Text

from phishscan.models import HIGH, INFO, LOW, MEDIUM, OK, severity_rank
from phishscan.scoring import LIKELY_SAFE, MALICIOUS, SUSPICIOUS
from phishscan.triage import CHECK, ESCALATE, GUIDE_NAME, REPORTER_QUESTIONS, STEPS
from phishscan.utils.domains import defang

ACCENT = "cyan"

SEVERITY_STYLES = {
    HIGH: "bold red",
    MEDIUM: "yellow",
    LOW: "cyan",
    INFO: "dim",
    OK: "green",
}

VERDICT_STYLES = {
    MALICIOUS: "bold red",
    SUSPICIOUS: "bold yellow",
    LIKELY_SAFE: "bold green",
}

ESCALATION_STYLES = {
    ESCALATE: "bold red",
    CHECK: "yellow",
}

DISCLAIMER = ("SPF/DKIM/DMARC passing only proves WHERE mail came from, not that the sender is "
              "trustworthy. PhishScan is heuristic triage - an analyst must confirm the verdict.")

# Invisible characters that change text direction (used in filename tricks)
DIRECTION_CHARACTERS = "‪‫‬‭‮⁦⁧⁨⁩"


def make_safe(text):
    """Replace invisible/control characters with a visible code like \\u202e."""
    safe = ""
    for character in text or "":
        code = ord(character)
        is_control = (code < 32 and character != "\n") or (127 <= code <= 159)
        if is_control or character in DIRECTION_CHARACTERS:
            safe += f"\\u{code:04x}"
        else:
            safe += character
    return safe


def findings_for_step(result, step, include_ok=False):
    """The findings that belong to one triage step, worst first."""
    items = []
    for category in step["categories"]:
        for finding in result["findings"]:
            if finding.category == category:
                if include_ok or finding.severity != OK:
                    items.append(finding)
    items.sort(key=severity_rank, reverse=True)
    return items


def count_severities(findings):
    counts = {HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0, OK: 0}
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def overview_text(result):
    overview = result["overview"]
    return (f"{overview['recipients']} recipient(s), {overview['links']} link(s), "
            f"{overview['attachments']} attachment(s)")


def evidence_summary_text(result):
    counts = count_severities(result["findings"])
    return (f"{counts[HIGH]} high, {counts[MEDIUM]} medium, {counts[LOW]} low findings "
            f"-> risk score {result['risk_score']}/100. No single finding decides the verdict.")


def indicator_rows(result):
    """[(label, value), ...] with everything defanged, ready to display."""
    indicators = result["indicators"]
    rows = []
    for address in indicators["email_addresses"]:
        rows.append(("email", defang(address)))
    for domain in indicators["domains"]:
        rows.append(("domain", defang(domain)))
    for ip in indicators["ip_addresses"]:
        if ip == indicators["originating_ip"]:
            rows.append(("ip", defang(ip) + "  (originating IP)"))
        else:
            rows.append(("ip", defang(ip)))
    for url in indicators["urls"]:
        rows.append(("url", defang(url)))
    for attachment in indicators["attachments"]:
        rows.append(("sha256", f"{attachment['sha256']}  ({attachment['filename']})"))
    return rows


# ------------------------------------------------------------------ terminal

def log_info(console, message, value=None, value_style=""):
    """Print a nuclei-style log line:  [INF] message value"""
    line = Text("[")
    line.append("INF", style=ACCENT)
    line.append("] " + message)
    if value is not None:
        line.append(value, style=value_style)
    console.print(line)


def tag(label, style):
    """[label] with only the label coloured."""
    text = Text("[")
    text.append(label, style=style)
    text.append("]")
    return text


def details(title, evidence="", title_style=""):
    text = Text(make_safe(title), style=title_style)
    if evidence:
        text.append("\n" + make_safe(evidence), style="dim")
    return text


def print_section(console, title, table):
    console.print()
    console.print(Text(title, style="bold " + ACCENT))
    if table.row_count == 0:
        console.print(Text("  nothing to report", style="dim"))
    else:
        console.print(table)


def new_table():
    table = Table.grid(padding=(0, 1))
    table.add_column(no_wrap=True)   # the [tag]
    table.add_column()               # the text (this column wraps)
    return table


def print_terminal_report(result, console, verbose=False):
    log_info(console, "Target:  ", make_safe(result["source"]))
    log_info(console, "Subject: ", make_safe(result["subject"]))
    log_info(console, "From:    ", make_safe(result["from"]))
    log_info(console, "Method:  ", GUIDE_NAME)

    # Before you start - questions for the reporter
    table = new_table()
    for question in REPORTER_QUESTIONS:
        table.add_row(tag("todo", "dim"), Text(question, style="dim"))
    print_section(console, "Before you start - ask the reporter", table)

    # Steps 1 to 8
    for step in STEPS:
        table = new_table()
        if step["number"] == 1:
            table.add_row(tag("info", "dim"), Text(overview_text(result)))
        if step["number"] == 8:
            table.add_row(tag("info", "dim"), Text(evidence_summary_text(result)))

        for finding in findings_for_step(result, step, include_ok=verbose):
            severity = finding.severity
            table.add_row(tag(severity.lower(), SEVERITY_STYLES[severity]), details(finding.title, finding.evidence))

        for question in step["manual"]:
            table.add_row(tag("todo", "dim"), Text(question, style="dim"))

        print_section(console, f"Step {step['number']}/8 - {step['title']}", table)

    # Indicators to look up / block
    table = new_table()
    for label, value in indicator_rows(result):
        table.add_row(tag(label, ACCENT), Text(make_safe(value)))
    print_section(console, "Indicators (look up in threat intel, don't click)", table)

    # Escalation criteria (only the ones that need attention)
    table = new_table()
    for check in result["escalation"]:
        if check["status"] in ESCALATION_STYLES:
            table.add_row(tag(check["status"].lower(), ESCALATION_STYLES[check["status"]]),
                          details(check["criterion"], check["note"]))
    print_section(console, "Escalation checks", table)

    # Verdict and actions
    console.print()
    log_info(console, "Risk score: ", f"{result['risk_score']}/100")
    log_info(console, "Verdict:    ", result["verdict"], VERDICT_STYLES[result["verdict"]])
    if result["escalate"]:
        log_info(console, "Escalate:   ", "YES", "bold red")
    else:
        log_info(console, "Escalate:   ", "no automatic trigger - answer the [check] items above")
    log_info(console, "Actions:")
    number = 0
    for action in result["actions"]:
        number += 1
        console.print(Text(f"      {number}. {action}"))
    console.print()
    console.print(Text(DISCLAIMER, style="dim"))


# ------------------------------------------------------------------ markdown

def md_safe(text):
    """Make text safe to put inside a Markdown table or code span."""
    return make_safe(text).replace("`", "'").replace("|", "\\|")


def markdown_report(result):
    lines = []
    lines.append(f"# PhishScan triage report - {md_safe(result['source'])}")
    lines.append("")
    lines.append(f"_Method: {GUIDE_NAME}_")
    lines.append("")
    lines.append("| | |")
    lines.append("|---|---|")
    lines.append(f"| **Subject** | {md_safe(result['subject'])} |")
    lines.append(f"| **From** | {md_safe(result['from'])} |")
    lines.append(f"| **Analysed** | {result['analysed_at']} |")
    lines.append(f"| **Verdict** | **{result['verdict']}** |")
    lines.append(f"| **Risk score** | {result['risk_score']}/100 |")
    lines.append(f"| **Escalate** | {'YES' if result['escalate'] else 'No automatic trigger - see Escalation checks'} |")
    lines.append("")

    lines.append("## Before you start - ask the reporter")
    lines.append("")
    for question in REPORTER_QUESTIONS:
        lines.append(f"- [ ] {question}")
    lines.append("")

    for step in STEPS:
        lines.append(f"## Step {step['number']} - {step['title']}")
        lines.append("")
        if step["number"] == 1:
            lines.append(f"- {overview_text(result)}")
        if step["number"] == 8:
            lines.append(f"- {evidence_summary_text(result)}")
        for finding in findings_for_step(result, step, include_ok=True):
            entry = f"- **[{finding.severity}]** {md_safe(finding.title)}"
            if finding.evidence:
                entry += f"  \n  `{md_safe(finding.evidence)}`"
            lines.append(entry)
        for question in step["manual"]:
            lines.append(f"- [ ] {question}")
        lines.append("")

    lines.append("## Indicators")
    lines.append("")
    lines.append("| Type | Value |")
    lines.append("|---|---|")
    for label, value in indicator_rows(result):
        lines.append(f"| {label} | `{md_safe(value)}` |")
    lines.append("")

    lines.append("## Escalation checks")
    lines.append("")
    lines.append("| Criterion | Status | Note |")
    lines.append("|---|---|---|")
    for check in result["escalation"]:
        lines.append(f"| {check['criterion']} | **{check['status']}** | {md_safe(check['note'])} |")
    lines.append("")

    lines.append("## Recommended actions")
    lines.append("")
    number = 0
    for action in result["actions"]:
        number += 1
        lines.append(f"{number}. {action}")
    lines.append("")

    lines.append("## Analyst sign-off")
    lines.append("")
    lines.append("- Analyst: ____________________  Date: ____________")
    lines.append("- Final verdict: [ ] Safe  [ ] Suspicious  [ ] Malicious")
    lines.append("- Notes:")
    lines.append("")
    lines.append(f"> {DISCLAIMER}")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------- json

def json_report(result):
    data = dict(result)  # copy, so we don't change the original
    data["findings"] = [f.to_dict() for f in result["findings"]]
    return json.dumps(data, indent=2, ensure_ascii=False)
