"""Station 5 - where do the links REALLY go?"""

import re

from phishscan.checks.auth import verified_sender_domain
from phishscan.models import HIGH, INFO, LOW, MEDIUM, OK, Finding
from phishscan.utils import lookalike
from phishscan.utils.domains import URL_SHORTENERS, defang, free_hosting_service, host_of_url, is_ip, main_domain, same_org
from phishscan.utils.randomness import looks_random

CATEGORY = "links"

# Links that run code instead of opening a web page
DANGEROUS_STARTS = ["javascript:", "data:", "vbscript:", "file:"]
# Links we don't need to check
SKIP_STARTS = ["mailto:", "tel:", "#"]

# Finds a domain inside the visible link text, e.g. "https://www.paypal.com/signin"
DOMAIN_IN_TEXT = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:]\S*)?$", re.IGNORECASE)


def starts_with_any(text, starts):
    text = text.lower()
    for start in starts:
        if text.startswith(start):
            return True
    return False


def domain_shown_in_text(text):
    match = DOMAIN_IN_TEXT.search(text.strip())
    if match:
        return match.group(1).lower()
    return ""


def run(email, settings):
    links = []
    for link in email.links:
        if not starts_with_any(link["href"], SKIP_STARTS):
            links.append(link)

    if not links:
        return [Finding(CATEGORY, "No links found", OK)]

    domains = []
    for link in links:
        domain = main_domain(host_of_url(link["href"]))
        if domain and domain not in domains:
            domains.append(domain)
    findings = [Finding(CATEGORY, "Links found", INFO,
                        f"{len(links)} link(s) to {len(domains)} domain(s): {defang(', '.join(domains))}")]
    problems_found = False
    verified_sender = verified_sender_domain(email, settings)   # "" unless DMARC passed

    for link in links:
        href = link["href"]
        safe_href = defang(href)

        if starts_with_any(href, DANGEROUS_STARTS):
            findings.append(Finding(CATEGORY, "Script/data link", HIGH, href[:80]))
            problems_found = True
            continue

        host = host_of_url(href)
        if not host:
            continue

        # The classic trick: the text SAYS paypal.com, the link GOES elsewhere.
        if link["source"] == "html":
            shown_domain = domain_shown_in_text(link["text"])
            if shown_domain and not same_org(shown_domain, host):
                if verified_sender and same_org(host, verified_sender):
                    # Newsletters send every click through the SENDER's own tracker first
                    # (e.g. e2.udemymail.com/ls/click). The link goes back to the domain
                    # that passed DMARC, so it's much weaker evidence.
                    # KNOWN WEAKNESS: an attacker can pass DMARC for their own domain and
                    # route links through it too. Only domain age/reputation (online) can
                    # tell those apart.
                    findings.append(Finding(CATEGORY, "Link goes through the sender's own click tracker", LOW,
                                            f"Shows '{defang(link['text'])}' but goes to {safe_href} - "
                                            f"the DMARC-verified sender's domain ({defang(verified_sender)})"))
                else:
                    findings.append(Finding(CATEGORY, "Link text and destination don't match", HIGH,
                                            f"Shows '{defang(link['text'])}' but goes to {safe_href}"))
                problems_found = True

        if is_ip(host):
            findings.append(Finding(CATEGORY, "Link points to a raw IP address", HIGH, safe_href))
            problems_found = True

        if main_domain(host) in URL_SHORTENERS:
            findings.append(Finding(CATEGORY, "Shortened link hides the destination", MEDIUM, safe_href))
            problems_found = True

        if "xn--" in host:
            findings.append(Finding(CATEGORY, "Internationalised (punycode) domain", MEDIUM,
                                    f"{defang(host)} - may contain look-alike foreign letters"))
            problems_found = True

        problem = lookalike.check_host(host)
        if problem:
            findings.append(Finding(CATEGORY, "Lookalike domain in link", HIGH,
                                    f"{defang(problem['host'])} {problem['reason']}"))
            problems_found = True

    # A page on a free cloud service. Also reported once per email.
    for link in links:
        host = host_of_url(link["href"])
        service = free_hosting_service(host)
        if service:
            findings.append(Finding(CATEGORY, "Link to a page on free cloud hosting", MEDIUM,
                                    f"{defang(host)} - anyone can publish a page on {defang(service)}"))
            problems_found = True
            break

    # A weak clue, reported once however many random-looking domains there are.
    for domain in domains:
        reason = looks_random(domain)
        if reason:
            findings.append(Finding(CATEGORY, "Random-looking domain in link", LOW, f"{defang(domain)}: {reason}"))
            problems_found = True
            break

    if not problems_found:
        findings.append(Finding(CATEGORY, "No suspicious links", OK))
    return findings
