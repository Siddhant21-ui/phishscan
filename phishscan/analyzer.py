"""
Glue code: parse the email -> run every check -> collect indicators -> score
-> escalation checks.

The result is one plain dictionary that the report functions turn into text.
"""

import datetime
import os

from phishscan.attack import map_to_attack
from phishscan.checks import run_all
from phishscan.checks.links import SKIP_STARTS, starts_with_any
from phishscan.checks.route import find_originating_ip
from phishscan.models import DEFAULT_SETTINGS
from phishscan.parser import parse_bytes
from phishscan.scoring import ACTIONS, calculate_score, decide_verdict
from phishscan.triage import escalation_checks, should_escalate
from phishscan.utils.domains import FREE_MAIL_DOMAINS, host_of_url, is_ip, main_domain


def add_once(items, value):
    """Append value to the list only if it's not empty and not already there."""
    if value and value not in items:
        items.append(value)


def collect_indicators(email):
    """
    Indicators of compromise (IOCs): things to look up in threat-intel tools
    or to block. Stored raw here; the reports defang them.
    """
    originating_ip = find_originating_ip(email)
    addresses = []
    domains = []
    ip_addresses = []
    add_once(ip_addresses, originating_ip)

    for address in [email.sender, email.return_path] + email.reply_to:
        if address:
            add_once(addresses, address["address"].lower())
            # Never suggest blocking gmail.com etc. - the full address above is enough.
            if main_domain(address["domain"]) not in FREE_MAIL_DOMAINS:
                add_once(domains, main_domain(address["domain"]))

    urls = []
    for link in email.links:
        if not starts_with_any(link["href"], SKIP_STARTS):
            add_once(urls, link["href"])
            host = host_of_url(link["href"])
            if is_ip(host):
                add_once(ip_addresses, host)
            else:
                add_once(domains, main_domain(host))

    attachments = []
    for attachment in email.attachments:
        attachments.append({"filename": attachment["filename"], "sha256": attachment["sha256"]})

    return {
        "email_addresses": addresses,
        "domains": domains,
        "originating_ip": originating_ip,
        "ip_addresses": ip_addresses,
        "urls": urls,
        "attachments": attachments,
    }


def analyze_bytes(data, source="<input>", settings=None):
    if settings is None:
        settings = DEFAULT_SETTINGS

    email = parse_bytes(data)
    findings = run_all(email, settings)
    indicators = collect_indicators(email)
    score = calculate_score(findings)
    verdict = decide_verdict(score)
    escalation = escalation_checks(findings, len(email.recipients), verdict)

    return {
        "source": source,
        "analysed_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "subject": email.subject,
        "from": email.sender["display"] if email.sender else "(none)",
        "overview": {
            "recipients": len(email.recipients),
            "links": len(indicators["urls"]),
            "attachments": len(email.attachments),
        },
        "verdict": verdict,
        "risk_score": score,
        "escalate": should_escalate(escalation),
        "escalation": escalation,
        "findings": findings,           # list of Finding objects
        "indicators": indicators,
        "attack": map_to_attack(findings),   # MITRE ATT&CK techniques + mitigations
        "actions": ACTIONS[verdict],
    }


def analyze_file(path, settings=None):
    with open(path, "rb") as f:
        data = f.read()
    return analyze_bytes(data, source=os.path.basename(path), settings=settings)
