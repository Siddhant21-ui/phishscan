"""
Station 6b - what did the mail provider's own spam filter decide?

Microsoft 365 (Exchange Online) writes its verdict into headers like:
    X-Forefront-Antispam-Report: ...SCL:5;SFV:SPM;CAT:SPM;...
    X-Microsoft-Antispam-Mailbox-Delivery: ...RF:JunkEmail;...
SpamAssassin (used by many universities and web hosts) writes:
    X-Spam-Flag: YES
    X-Spam-Status: Yes, score=7.1 ...

Trust note: like Authentication-Results, these are only trustworthy when YOUR
mail system added them. Treat them as strong evidence from your own mail
provider, but remember a sender could try to insert fake ones.
"""

import re

from phishscan.models import HIGH, INFO, LOW, MEDIUM, OK, Finding

CATEGORY = "filters"

# Microsoft's CAT (category) codes -> how worried we should be
MICROSOFT_CATEGORIES = {
    "PHSH": (HIGH, "phishing"),
    "HPHSH": (HIGH, "high-confidence phishing"),
    "HPHISH": (HIGH, "high-confidence phishing"),
    "MALW": (HIGH, "malware"),
    "SPOOF": (HIGH, "spoofing"),
    "UIMP": (HIGH, "user impersonation"),
    "DIMP": (HIGH, "domain impersonation"),
    "GIMP": (HIGH, "impersonation (mailbox intelligence)"),
    "HSPM": (MEDIUM, "high-confidence spam"),
    "SPM": (MEDIUM, "spam"),
    "BULK": (LOW, "bulk mail"),
}


def split_fields(value):
    """'SCL:5;SFV:SPM;CAT:SPM' -> {"SCL": "5", "SFV": "SPM", "CAT": "SPM"}"""
    fields = {}
    for part in value.split(";"):
        if ":" in part:
            key, field_value = part.split(":", 1)
            fields[key.strip().upper()] = field_value.strip()
    return fields


def worse(severity_a, severity_b):
    order = [OK, INFO, LOW, MEDIUM, HIGH]
    if order.index(severity_a) >= order.index(severity_b):
        return severity_a
    return severity_b


def microsoft_verdict(email):
    """Return a Finding for Microsoft's verdict, or None if there's no Microsoft header."""
    report = email.header("X-Forefront-Antispam-Report")
    delivery = email.header("X-Microsoft-Antispam-Mailbox-Delivery")
    if not report and not delivery:
        return None

    fields = split_fields(report)
    delivery_fields = split_fields(delivery)
    severity = OK
    facts = []
    labels = []

    category = fields.get("CAT", "")
    if category in MICROSOFT_CATEGORIES:
        category_severity, label = MICROSOFT_CATEGORIES[category]
        severity = worse(severity, category_severity)
        labels.append(label)
        facts.append(f"CAT:{category} ({label})")
    elif category:
        facts.append(f"CAT:{category}")

    # SCL = Spam Confidence Level: -1 allow-listed, 0-1 clean, 5-6 spam, 7-9 high-confidence spam
    scl_text = fields.get("SCL") or email.header("X-MS-Exchange-Organization-SCL")
    try:
        scl = int(scl_text)
    except ValueError:
        scl = None
    if scl is not None:
        facts.append(f"SCL:{scl}")
        if scl >= 7:
            severity = worse(severity, HIGH)
        elif scl >= 5:
            severity = worse(severity, MEDIUM)
        elif scl == -1:
            severity = worse(severity, INFO)
            labels.append("allow-listed, filtering was skipped")

    if fields.get("SFV") == "SPM":
        facts.append("SFV:SPM (spam filter verdict: spam)")
        severity = worse(severity, MEDIUM)

    if delivery_fields.get("RF") == "JunkEmail":
        facts.append("delivered to the Junk folder")

    if severity in (HIGH, MEDIUM):
        title = "Microsoft 365 flagged this email as " + (labels[0] if labels else "spam")
    elif severity == INFO:
        title = "Microsoft 365 skipped filtering (allow-listed sender)"
    else:
        title = "Microsoft 365 did not flag this email"
    return Finding(CATEGORY, title, severity, "; ".join(facts))


def spamassassin_verdict(email):
    flag = email.header("X-Spam-Flag")
    status = email.header("X-Spam-Status")
    if not flag and not status:
        return None
    score = re.search(r"score=(-?[\d.]+)", status)
    evidence = f"X-Spam-Status: {status[:80]}" if status else f"X-Spam-Flag: {flag}"
    if flag.upper().startswith("YES") or status.upper().startswith("YES"):
        return Finding(CATEGORY, "SpamAssassin flagged this email as spam", MEDIUM, evidence)
    if score:
        evidence = f"score={score.group(1)}"
    return Finding(CATEGORY, "SpamAssassin did not flag this email", OK, evidence)


def run(email, settings):
    findings = []
    for verdict in [microsoft_verdict(email), spamassassin_verdict(email)]:
        if verdict:
            findings.append(verdict)
    if not findings:
        findings.append(Finding(CATEGORY, "No mail-filter verdict headers found", INFO,
                                "The receiving mail system didn't record a spam verdict we recognise"))
    return findings
