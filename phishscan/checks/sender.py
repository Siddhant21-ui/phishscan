"""Station 1 - who does the email CLAIM to be from, and do the claims agree?"""

import re
import unicodedata

from phishscan.models import HIGH, LOW, MEDIUM, OK, Finding
from phishscan.utils import lookalike
from phishscan.utils.domains import FREE_MAIL_DOMAINS, main_domain, same_org
from phishscan.utils.japanese import claimed_company, foreign_country_ending
from phishscan.utils.randomness import looks_random

CATEGORY = "sender"

# Finds an email address written inside some text
EMAIL_PATTERN = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")

# Words that make a display name sound like a company department.
COMPANY_WORDS = [
    "support", "team", "security", "service", "services", "billing", "account", "accounts",
    "customer", "helpdesk", "desk", "notification", "notifications", "alert", "alerts", "care",
    "center", "centre", "payment", "payments", "delivery", "department", "admin",
    "administrator", "verification", "rewards", "bank",
]

# Words that don't name anybody, so they can't be compared with the domain.
GENERIC_WORDS = COMPANY_WORDS + [
    "from", "your", "mail", "email", "online", "info", "news", "newsletter", "reply", "noreply",
    "group", "official", "user", "hello", "contact", "sales", "store", "shop", "weekly", "daily",
    "update", "updates", "member", "members", "important", "message", "messages", "notice",
    "system", "office", "international", "global", "code", "check", "paid", "receipt", "invoice",
    "first", "free",
]

# Words attackers put in a domain to make it feel safe (secure-login.com).
TRUST_WORDS = ["secure", "security", "login", "signin", "logon", "verify", "verification", "account", "update"]


def plain_words(text):
    """'Café Support' -> ['cafe', 'support']  (small letters, accents removed)"""
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()
    return re.findall(r"[a-z0-9]+", text)


def unmatched_company_name(display_name, domain):
    """
    "Moonpay Support Team" sent from imprentayvinilos.com -> "moonpay"

    If the name sounds like a company department, at least one of its naming
    words should appear in the domain. Returns those words when none of them
    does, or "" when everything looks fine. No brand list is needed.
    """
    # An email address inside the name is a different trick (check 1).
    words = plain_words(re.sub(r"\S*@\S*", " ", display_name))
    if not any(word in COMPANY_WORDS for word in words):
        return ""

    naming_words = []
    for word in words:
        if len(word) >= 4 and not word.isdigit() and word not in GENERIC_WORDS:
            naming_words.append(word)

    joined_domain = domain.lower().replace("-", "").replace(".", "")
    for word in naming_words:
        if word in joined_domain:
            return ""
    return " ".join(naming_words)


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
    brand_problem = False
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
            brand_problem = True
            break  # one brand complaint is enough

    # 2a. Company names written the way Japanese phishing writes them.
    company = claimed_company(sender["name"], sender_domain)
    if company and not brand_problem:
        findings.append(Finding(CATEGORY, f"Display name claims to be {company}", MEDIUM,
                                f"'{sender['name']}' but sent from {main_domain(sender_domain)}"))
        problems_found = True
        brand_problem = True

    # 2b. The same idea for companies that are NOT in our brand list.
    if not brand_problem:
        company = unmatched_company_name(sender["name"], sender_domain)
        if company:
            findings.append(Finding(CATEGORY, "Company-style name doesn't match the sender's domain", MEDIUM,
                                    f"'{sender['name']}' but '{company}' doesn't appear in {sender_domain}"))
            problems_found = True

    # 3. Lookalike sending domain (paypa1.com, rnicrosoft.com...)
    problem = lookalike.check_host(sender_domain)
    if problem:
        findings.append(Finding(CATEGORY, "Lookalike sender domain", HIGH, f"{problem['host']} {problem['reason']}"))
        problems_found = True

    # 3b. Two weak clues about the domain itself. LOW: they only matter next to others.
    reason = looks_random(sender_domain)
    if reason:
        findings.append(Finding(CATEGORY, "Random-looking sender domain", LOW, f"{sender_domain}: {reason}"))
        problems_found = True

    if not problem and not lookalike.is_official_domain(main_domain(sender_domain)):
        domain_name = main_domain(sender_domain).split(".")[0]
        for word in TRUST_WORDS:
            if word in domain_name:
                findings.append(Finding(CATEGORY, "Sender domain uses a trust word", LOW,
                                        f"{sender_domain} contains '{word}'"))
                problems_found = True
                break

    # 3c. A real Microsoft domain, but anybody can sign up for one. Companies normally
    #     send from their own domain instead.
    if main_domain(sender_domain) == lookalike.MICROSOFT_TENANT_DOMAIN:
        findings.append(Finding(CATEGORY, "Sent from a default Microsoft 365 domain", MEDIUM,
                                f"{sender_domain} is a starter domain anyone can get, not a company's own domain"))
        problems_found = True

    # 3d. A Japanese email from, for example, a Chinese domain.
    ending = foreign_country_ending(sender["name"] + " " + email.subject, sender_domain)
    if ending:
        findings.append(Finding(CATEGORY, "Japanese email from another country's domain", MEDIUM,
                                f"Written in Japanese but sent from {sender_domain} (.{ending})"))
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
