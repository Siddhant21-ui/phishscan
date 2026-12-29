"""
MITRE ATT&CK mapping.

MITRE ATT&CK is a public knowledge base of attacker behaviour. Each behaviour
is a "technique" with an ID (e.g. T1566.002 = Phishing: Spearphishing Link),
grouped into "tactics" (the attacker's goal at that stage, e.g. Initial Access).

This file turns PhishScan's findings into the ATT&CK techniques they are
evidence of, plus the ATT&CK mitigations for those techniques.

Mapped to ATT&CK Enterprise v20. Note: in recent versions MITRE moved
Impersonation and Email Spoofing under "Social Engineering" (T1684.001 and
T1684.002) and the tactic formerly called Defense Evasion appears as "Stealth".
"""

ATTACK_VERSION = "v20"

# Tactics in the order an attack usually unfolds (a simple "kill chain").
TACTIC_ORDER = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Stealth"]

TECHNIQUES = {
    "T1598":     {"name": "Phishing for Information", "tactic": "Reconnaissance"},
    "T1598.002": {"name": "Phishing for Information: Spearphishing Attachment", "tactic": "Reconnaissance"},
    "T1598.003": {"name": "Phishing for Information: Spearphishing Link", "tactic": "Reconnaissance"},
    "T1583.001": {"name": "Acquire Infrastructure: Domains", "tactic": "Resource Development"},
    "T1566":     {"name": "Phishing", "tactic": "Initial Access"},
    "T1566.001": {"name": "Phishing: Spearphishing Attachment", "tactic": "Initial Access"},
    "T1566.002": {"name": "Phishing: Spearphishing Link", "tactic": "Initial Access"},
    "T1204.001": {"name": "User Execution: Malicious Link", "tactic": "Execution"},
    "T1204.002": {"name": "User Execution: Malicious File", "tactic": "Execution"},
    "T1684.001": {"name": "Social Engineering: Impersonation", "tactic": "Stealth"},
    "T1684.002": {"name": "Social Engineering: Email Spoofing", "tactic": "Stealth"},
    "T1036.002": {"name": "Masquerading: Right-to-Left Override", "tactic": "Stealth"},
    "T1036.007": {"name": "Masquerading: Double File Extension", "tactic": "Stealth"},
    "T1027.006": {"name": "Obfuscated Files or Information: HTML Smuggling", "tactic": "Stealth"},
}

# User Execution needs the victim to click or open something. The email alone
# can't prove that happened, so these are marked "intended", not "observed".
INTENDED_ONLY = ["T1204.001", "T1204.002"]

MITIGATIONS = {
    "M1054": {"name": "Software Configuration",
              "advice": "Enforce SPF, DKIM and DMARC (with a reject/quarantine policy) so spoofed mail can be filtered."},
    "M1031": {"name": "Network Intrusion Prevention",
              "advice": "Use email scanning that blocks or rewrites malicious links and attachments before delivery."},
    "M1021": {"name": "Restrict Web-Based Content",
              "advice": "Block risky attachment types (.exe, .scr, .html, .iso...) and known-bad sites where business allows."},
    "M1049": {"name": "Antivirus/Antimalware",
              "advice": "Make sure endpoint protection can quarantine malicious attachments."},
    "M1017": {"name": "User Training",
              "advice": "Train users to recognise lures like this one and to report rather than click."},
    "M1047": {"name": "Audit",
              "advice": "Regularly audit email security settings and permissions for weaknesses."},
    "M1028": {"name": "Operating System Configuration",
              "advice": "Show full file extensions in the OS so double extensions are visible to users."},
    "M1048": {"name": "Application Isolation and Sandboxing",
              "advice": "Open untrusted HTML and attachments in a browser sandbox or isolated viewer."},
    "M1056": {"name": "Pre-compromise",
              "advice": "Monitor for, and consider registering, look-alike versions of your own domains."},
}

TECHNIQUE_MITIGATIONS = {
    "T1566": ["M1054", "M1031", "M1021", "M1049", "M1017", "M1047"],
    "T1566.001": ["M1054", "M1031", "M1021", "M1049", "M1017"],
    "T1566.002": ["M1054", "M1031", "M1021", "M1017"],
    "T1598": ["M1017"],
    "T1598.002": ["M1017"],
    "T1598.003": ["M1017"],
    "T1583.001": ["M1056"],
    "T1684.001": ["M1017"],
    "T1684.002": ["M1054"],
    "T1036.007": ["M1028"],
    "T1027.006": ["M1048"],
}

# Finding title (start of it) -> techniques it is evidence of.
RULES = [
    ("Lookalike sender domain", ["T1583.001", "T1684.001"]),
    ("Lookalike domain in link", ["T1583.001", "T1566.002"]),
    ("Random-looking sender domain", ["T1583.001"]),
    ("Random-looking domain in link", ["T1583.001"]),
    ("Sender domain uses a trust word", ["T1583.001"]),
    ("Internationalised (punycode) domain", ["T1583.001"]),
    ("Display name claims to be", ["T1684.001"]),
    ("Company-style name doesn't match the sender's domain", ["T1684.001"]),
    ("Display name contains a different email address", ["T1684.002"]),
    ("Reply-To mismatch", ["T1684.002"]),
    ("Japanese email from another country's domain", ["T1583.001"]),
    ("Sent from a default Microsoft 365 domain", ["T1684.001"]),
    ("Possible forged Authentication-Results header", ["T1684.002"]),
    ("DMARC fail", ["T1684.002"]),
    ("SPF fail", ["T1684.002"]),
    ("Link text and destination don't match", ["T1566.002", "T1204.001"]),
    ("Link points to a raw IP address", ["T1566.002", "T1204.001"]),
    ("Shortened link hides the destination", ["T1566.002"]),
    ("Link to a page on free cloud hosting", ["T1566.002", "T1204.001"]),
    ("Script/data link", ["T1566.002", "T1204.001"]),
    ("Double extension", ["T1566.001", "T1036.007", "T1204.002"]),
    ("Filename uses right-to-left trick", ["T1566.001", "T1036.002", "T1204.002"]),
    ("Executable or script attachment", ["T1566.001", "T1204.002"]),
    ("Macro-enabled Office document", ["T1566.001", "T1204.002"]),
    ("Disk image attachment", ["T1566.001", "T1204.002"]),
    ("Archive attachment", ["T1566.001"]),
    ("HTML attachment", ["T1566.001", "T1598.002", "T1027.006"]),
    ("Requests credentials or personal data", ["T1598"]),
    ("Microsoft 365 flagged this email as phishing", ["T1566"]),
    ("Microsoft 365 flagged this email as high-confidence phishing", ["T1566"]),
]

# What to hunt for AFTER delivery. PhishScan only sees the email, so these
# point the analyst at the detections in ATT&CK's T1566 detection strategy (DET0070).
HUNTING_TIPS = {
    "T1566.001": "If the attachment was opened: look for new processes, files or network connections "
                 "starting right after it (ATT&CK DET0070 / AN0188, AN0191).",
    "T1566.002": "Check proxy/DNS logs for anyone who visited the linked domains, and the identity "
                 "provider for unusual sign-ins or MFA prompts afterwards (DET0070 / AN0192).",
    "T1598": "Check whether any user submitted data, e.g. password resets or sign-ins from new "
             "locations for recipients of this email.",
}

# How much of T1566 PhishScan can see in a single .eml file (shown in the report).
COVERAGE = [
    ("T1566.001 Spearphishing Attachment", "Covered", "Risky types, double extensions, RTLO, HTML, SHA-256 hashes"),
    ("T1566.002 Spearphishing Link", "Covered", "Link text vs destination, IP links, shorteners, look-alikes"),
    ("T1566.003 Spearphishing via Service", "N/A", "Arrives via social media or other services, not as an .eml"),
    ("T1566.004 Spearphishing Voice", "Not yet", "Callback phishing ('call this number') is on the roadmap"),
    ("Email spoofing (T1684.002)", "Covered", "Reply-To, forged auth headers, DMARC/SPF results"),
    ("Thread hijacking", "Not yet", "Needs the earlier messages in the thread"),
]


def technique_url(technique_id):
    """'T1566.002' -> 'https://attack.mitre.org/techniques/T1566/002/'"""
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"


def add_evidence(found, technique_id, finding_title):
    if technique_id not in found:
        found[technique_id] = []
    if finding_title not in found[technique_id]:
        found[technique_id].append(finding_title)


def has_finding(findings, title_start):
    for finding in findings:
        if finding.title.startswith(title_start) and finding.severity not in ("OK", "INFO"):
            return True
    return False


def technique_sort_key(technique):
    """Sort by tactic order first (Reconnaissance ... Stealth), then by ID."""
    return (TACTIC_ORDER.index(technique["tactic"]), technique["id"])


def map_to_attack(findings):
    """
    Returns:
        {"version": "v20",
         "techniques": [{"id", "name", "tactic", "url", "status", "evidence": [...]}, ...],
         "mitigations": [{"id", "name", "advice", "for": [technique ids]}, ...],
         "hunting": [{"technique", "tip"}, ...]}
    """
    found = {}   # technique id -> list of finding titles that are evidence for it

    # 1. Simple rules: one finding -> one or more techniques
    for finding in findings:
        if finding.severity in ("OK", "INFO"):
            continue  # passed checks and neutral facts are not evidence of an attack
        for title_start, technique_ids in RULES:
            if finding.title.startswith(title_start):
                for technique_id in technique_ids:
                    add_evidence(found, technique_id, finding.title)

        # A double extension that is really a web page = HTML smuggling risk
        if finding.title == "Double extension" and (".html" in finding.evidence or ".htm:" in finding.evidence):
            add_evidence(found, "T1027.006", finding.title)

    # 2. Combinations: a credential request delivered through a bad link
    if has_finding(findings, "Requests credentials") and "T1566.002" in found:
        add_evidence(found, "T1598.003", "Requests credentials or personal data")
        for title in found["T1566.002"]:
            add_evidence(found, "T1598.003", title)

    # 3. Build the sorted technique list (by tactic order, then ID)
    techniques = []
    for technique_id, evidence in found.items():
        info = TECHNIQUES[technique_id]
        if technique_id in INTENDED_ONLY:
            status = "Intended - needs the user to click/open; not confirmed from the email alone"
        else:
            status = "Observed in this email"
        techniques.append({
            "id": technique_id,
            "name": info["name"],
            "tactic": info["tactic"],
            "url": technique_url(technique_id),
            "status": status,
            "evidence": evidence,
        })
    techniques.sort(key=technique_sort_key)

    # 4. Mitigations for the techniques we found
    mitigation_targets = {}
    for technique in techniques:
        for mitigation_id in TECHNIQUE_MITIGATIONS.get(technique["id"], []):
            if mitigation_id not in mitigation_targets:
                mitigation_targets[mitigation_id] = []
            mitigation_targets[mitigation_id].append(technique["id"])
    mitigations = []
    for mitigation_id in sorted(mitigation_targets):
        mitigations.append({
            "id": mitigation_id,
            "name": MITIGATIONS[mitigation_id]["name"],
            "advice": MITIGATIONS[mitigation_id]["advice"],
            "for": mitigation_targets[mitigation_id],
        })

    # 5. Post-delivery hunting tips
    hunting = []
    for technique_id, tip in HUNTING_TIPS.items():
        if technique_id in found or (technique_id == "T1598" and "T1598.003" in found):
            hunting.append({"technique": technique_id, "tip": tip})

    return {"version": ATTACK_VERSION, "techniques": techniques, "mitigations": mitigations, "hunting": hunting}


def tactics_in_order(attack):
    """[(tactic, [techniques...]), ...] for tactics that have at least one technique."""
    grouped = []
    for tactic in TACTIC_ORDER:
        items = [t for t in attack["techniques"] if t["tactic"] == tactic]
        if items:
            grouped.append((tactic, items))
    return grouped
