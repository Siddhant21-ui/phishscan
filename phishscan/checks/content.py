"""
Station 7 - does the message FEEL like a scam?

On purpose, this is the weakest signal: words are the easiest thing for an
attacker to make convincing, and real security emails also say "unusual activity".
"""

import re

from phishscan.models import LOW, MEDIUM, OK, Finding

CATEGORY = "content"

URGENCY = "Urgency / pressure"
CREDENTIALS = "Requests credentials or personal data"

# Group name -> list of phrases to look for
PHRASES = {
    URGENCY: [
        "urgent", "immediately", "within 24 hours", "within 48 hours", "suspended", "will be closed",
        "final notice", "act now", "expires today", "last warning", "unusual activity",
        "account has been locked", "account has been limited", "account has been disabled",
    ],
    CREDENTIALS: [
        "password", "verify your identity", "verify your account", "confirm your identity",
        "confirm your account", "login details", "one-time password", "otp", "pin", "cvv",
        "card number", "bank details", "billing information", "update your payment",
    ],
    "Money / payment bait": [
        "gift card", "gift cards", "wire transfer", "bitcoin", "refund", "invoice",
        "payment failed", "payment declined", "unpaid", "overdue",
    ],
    "Generic greeting": [
        "dear customer", "dear user", "dear valued customer", "dear account holder",
        "dear client", "dear member", "dear sir/madam",
    ],
}


def find_phrases(text, phrases):
    """Return the phrases that appear in the text as whole words."""
    found = []
    for phrase in phrases:
        # \b means "word boundary", so "pin" won't match inside "shipping"
        if re.search(r"\b" + re.escape(phrase) + r"\b", text, re.IGNORECASE):
            found.append(phrase)
    return found


def run(email, settings):
    text = email.subject + "\n" + email.all_text()

    findings = []
    groups_hit = []
    for group, phrases in PHRASES.items():
        found = find_phrases(text, phrases)
        if found:
            groups_hit.append(group)
            quoted = ", ".join(f'"{p}"' for p in found)
            findings.append(Finding(CATEGORY, group, LOW, quoted))

    if not findings:
        return [Finding(CATEGORY, "No pressure or credential-request language", OK)]

    if URGENCY in groups_hit and CREDENTIALS in groups_hit:
        findings.append(Finding(CATEGORY, "Pressure combined with a credential request", MEDIUM,
                                "Classic phishing pattern: rush the reader, then ask for secrets"))
    return findings
