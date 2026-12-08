"""
Step 8 of the triage: put the evidence together and decide.

No single finding decides the verdict - we add up ALL the evidence.
These weights are OUR choice - there is no official industry scoring table,
every vendor uses its own. The reasoning is explained in the README.

The verdict names follow the triage guide: Malicious / Suspicious / Safe.
We say "LIKELY SAFE" because two things only a human can check
(asking the reporter, and the communication history) are still open.
"""

from phishscan.models import HIGH, INFO, LOW, MEDIUM, OK

POINTS = {
    OK: 0,
    INFO: 0,
    LOW: 5,
    MEDIUM: 15,
    HIGH: 30,
}

MALICIOUS_SCORE = 60    # e.g. two HIGH findings
SUSPICIOUS_SCORE = 30   # e.g. one HIGH, or two MEDIUM

MALICIOUS = "MALICIOUS"
SUSPICIOUS = "SUSPICIOUS"
LIKELY_SAFE = "LIKELY SAFE"

# What to do next, for each verdict (from the triage guide).
ACTIONS = {
    MALICIOUS: [
        "Follow your incident response process",
        "Remove the email from every inbox that received it",
        "Block the sender, domains, URLs and IPs listed under Indicators",
        "Quarantine similar messages (same sender, subject or links)",
        "Reset credentials for anyone who entered them, and alert affected users",
        "Document the incident",
    ],
    SUSPICIOUS: [
        "Do not release the email to the user yet",
        "Escalate to L2, or keep reviewing",
        "Check the Indicators in threat-intel / URL reputation tools or a sandbox",
        "Verify with the sender through a channel you already trust (not the email's links or numbers)",
    ],
    LIKELY_SAFE: [
        "Finish the manual checks (reporter questions and communication history)",
        "If they are clean: close the ticket and thank the user for reporting",
    ],
}


def calculate_score(findings):
    total = 0
    for finding in findings:
        total = total + POINTS[finding.severity]
    return min(total, 100)


def decide_verdict(score):
    if score >= MALICIOUS_SCORE:
        return MALICIOUS
    if score >= SUSPICIOUS_SCORE:
        return SUSPICIOUS
    return LIKELY_SAFE
