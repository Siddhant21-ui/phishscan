"""
The triage method our reports follow.

Based on Phin Security's guide "A Step-by-Step Guide to Analyze and Triage
Reported Phishing Emails":
https://www.phinsecurity.com/blog/a-step-by-step-guide-to-analyze-and-triage-reported-phishing-emails

Each step lists:
  * "categories" - which of our automatic checks fill in that step
  * "manual"     - questions only a human analyst can answer
"""

from phishscan.scoring import SUSPICIOUS

GUIDE_NAME = "Phin Security - Step-by-step phishing triage guide"
GUIDE_URL = "https://www.phinsecurity.com/blog/a-step-by-step-guide-to-analyze-and-triage-reported-phishing-emails"

# "Before you start" - context only the person who reported the email can give.
REPORTER_QUESTIONS = [
    "Did they click any link?",
    "Did they open or download an attachment?",
    "Did they reply to the email?",
    "Did they enter credentials on a website?",
    "Did they share any sensitive information?",
]

STEPS = [
    {
        "number": 1,
        "title": "Safely review the email",
        "categories": [],
        "manual": ["Links and attachments were NOT opened on a local machine"],
    },
    {
        "number": 2,
        "title": "Check the sender",
        "categories": ["sender"],
        "manual": ["Would this person normally contact this user from this address?"],
    },
    {
        "number": 3,
        "title": "Review the message content",
        "categories": ["content"],
        "manual": ["Is the request unusual for this sender, even if the technical checks look clean?"],
    },
    {
        "number": 4,
        "title": "Analyze URLs",
        "categories": ["links"],
        "manual": ["URLs checked in a reputation service or sandbox (never clicked)",
                   "Linked domains checked for being newly registered"],
    },
    {
        "number": 5,
        "title": "Analyze attachments",
        "categories": ["attachments"],
        "manual": ["Was the attachment expected?",
                   "SHA-256 hashes checked / file run in a sandbox"],
    },
    {
        "number": 6,
        "title": "Review email headers",
        "categories": ["auth", "route", "filters"],
        "manual": [],
    },
    {
        "number": 7,
        "title": "Review communication history",
        "categories": [],
        "manual": ["Have these parties emailed each other before?",
                   "Does the request fit their past conversations?",
                   "Has the sender's behaviour or timing suddenly changed?"],
    },
    {
        "number": 8,
        "title": "Put the evidence together",
        "categories": [],
        "manual": [],
    },
]

# Escalation statuses
ESCALATE = "ESCALATE"   # the tool found evidence - escalate
CHECK = "CHECK"         # the tool can't tell - a human must check
NO = "NO"               # nothing found


def has_finding(findings, title_start):
    """Is there a (non-OK) finding whose title starts with this text?"""
    for finding in findings:
        if finding.title.startswith(title_start) and finding.severity != "OK":
            return True
    return False


def escalation_checks(findings, recipient_count, verdict):
    """
    The guide's reasons for an L1 analyst to escalate.
    Returns a list of {"criterion", "status", "note"} dictionaries.
    """
    checks = []

    # 1. Did the user enter credentials? Only the reporter knows.
    credential_signs = (has_finding(findings, "Requests credentials")
                        or has_finding(findings, "Link text and destination")
                        or has_finding(findings, "Lookalike domain in link")
                        or has_finding(findings, "HTML attachment"))
    if credential_signs:
        note = "Credential-harvesting signs found - ask the reporter if they typed a password"
    else:
        note = "Ask the reporter"
    checks.append({"criterion": "A user entered credentials", "status": CHECK, "note": note})

    # 2. Could malware have run? Only if a risky attachment was opened.
    risky_attachment = (has_finding(findings, "Double extension")
                        or has_finding(findings, "Executable")
                        or has_finding(findings, "Macro-enabled")
                        or has_finding(findings, "HTML attachment")
                        or has_finding(findings, "Disk image")
                        or has_finding(findings, "Archive")
                        or has_finding(findings, "Filename uses right-to-left"))
    if risky_attachment:
        checks.append({"criterion": "Malware execution suspected", "status": CHECK,
                       "note": "Risky attachment found - ask the reporter if they opened it"})
    else:
        checks.append({"criterion": "Malware execution suspected", "status": NO,
                       "note": "No risky attachments"})

    # 3. Business email compromise: someone impersonated AND asks about money.
    impersonation = (has_finding(findings, "Reply-To mismatch")
                     or has_finding(findings, "Display name"))
    money_request = has_finding(findings, "Money / payment bait")
    if impersonation and money_request:
        checks.append({"criterion": "Business email compromise (BEC) indicators", "status": ESCALATE,
                       "note": "Impersonation combined with a payment request"})
    elif impersonation or money_request:
        checks.append({"criterion": "Business email compromise (BEC) indicators", "status": CHECK,
                       "note": "Partial signs - impersonation or payment request found"})
    else:
        checks.append({"criterion": "Business email compromise (BEC) indicators", "status": NO,
                       "note": "None found"})

    # 4. Did several people get it? We only see this copy's To/Cc.
    if recipient_count > 1:
        checks.append({"criterion": "Multiple users received the message", "status": ESCALATE,
                       "note": f"{recipient_count} recipients in To/Cc"})
    else:
        checks.append({"criterion": "Multiple users received the message", "status": CHECK,
                       "note": "Search other mailboxes - BCC'd copies don't show in this file"})

    # 5. Sensitive information exposed? Only the reporter knows.
    checks.append({"criterion": "Sensitive information may have been exposed", "status": CHECK,
                   "note": "Ask the reporter"})

    # 6. Can't decide? The guide says escalate rather than guess.
    if verdict == SUSPICIOUS:
        checks.append({"criterion": "Verdict can't be confidently decided", "status": ESCALATE,
                       "note": "Mixed indicators - verdict is SUSPICIOUS"})
    else:
        checks.append({"criterion": "Verdict can't be confidently decided", "status": NO,
                       "note": f"Verdict is {verdict}"})

    return checks


def should_escalate(checks):
    for check in checks:
        if check["status"] == ESCALATE:
            return True
    return False
