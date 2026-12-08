"""Station 1 - who does the email CLAIM to be from, and do the claims agree?"""

import re

from phishscan.models import HIGH, LOW, MEDIUM, OK, Finding
from phishscan.utils import lookalike
from phishscan.utils.domains import FREE_MAIL_DOMAINS, main_domain, same_org

CATEGORY = "sender"

# Finds an email address written inside some text
EMAIL_PATTERN = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def run(email, settings):
    sender = email.sender
    if sender is None or sender["domain"] == "":
        return [Finding(CATEGORY, "Missing or unreadable From address", HIGH)]

    findings = []
    problems_found = False
    sender_domain = sender["domain"]
    sent_from_free_mail = main_domain(sender_domain) in FREE_MAIL_DOMAINS

    # 1. Display name hiding a different email address:
    #    "service@paypal.com" <attacker@evil.com>
    for hidden_address in EMAIL_PATTERN.findall(sender["name"]):
        hidden_domain = hidden_address.split("@")[1]
        if not same_org(hidden_domain, sender_domain):
            findings.append(Finding(CATEGORY, "Display name contains a different email address", HIGH,
                                    f"Shows '{hidden_address}' but was really sent from {sender['address']}"))
            problems_found = True

    # 2. Display name claims a brand, but the domain doesn't belong to that brand.
    display_name = sender["name"].lower()
    for brand, official_domains in lookalike.BRANDS.items():
        brand_mentioned = re.search(r"\b" + brand + r"\b", display_name)
        if brand_mentioned and main_domain(sender_domain) not in official_domains:
            if sent_from_free_mail:
                severity = HIGH
                where = "a free webmail account"
            else:
                severity = MEDIUM
                where = main_domain(sender_domain)
            findings.append(Finding(CATEGORY, f"Display name claims to be {brand.title()}", severity,
                                    f"'{sender['name']}' but sent from {where} ({sender['address']})"))
            problems_found = True
            break  # one brand complaint is enough

    # 3. Lookalike sending domain (paypa1.com, rnicrosoft.com...)
    problem = lookalike.check_host(sender_domain)
    if problem:
        findings.append(Finding(CATEGORY, "Lookalike sender domain", HIGH, f"{problem['host']} {problem['reason']}"))
        problems_found = True

    # 4. Reply-To sending your answer somewhere else.
    for reply in email.reply_to:
        if reply["domain"] and not same_org(reply["domain"], sender_domain):
            reply_is_free_mail = main_domain(reply["domain"]) in FREE_MAIL_DOMAINS
            # A company sender whose replies go to a Gmail account is a big red flag.
            if reply_is_free_mail and not sent_from_free_mail:
                severity = HIGH
            else:
                severity = MEDIUM
            findings.append(Finding(CATEGORY, "Reply-To mismatch", severity,
                                    f"Replies go to {reply['address']}, not {sender_domain}"))
            problems_found = True

    # 5. Return-Path (where bounces go) is different. A weak signal on its own,
    #    because mailing services like Mailchimp do this legitimately.
    return_path = email.return_path
    if return_path and return_path["domain"] and not same_org(return_path["domain"], sender_domain):
        findings.append(Finding(CATEGORY, "Return-Path differs from From", LOW,
                                f"Bounces go to {return_path['domain']} (normal for some mailing services)"))
        problems_found = True

    if not problems_found:
        findings.append(Finding(CATEGORY, "Sender identity is consistent", OK, "From, Reply-To and Return-Path agree"))
    return findings
