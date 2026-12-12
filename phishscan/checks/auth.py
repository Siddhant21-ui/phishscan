"""
Station 2 - are the stamps genuine? (SPF / DKIM / DMARC)

We READ the verdicts that your mail server wrote into the
"Authentication-Results" header. We don't re-check them ourselves - that needs
DNS lookups (planned for v1.1).

THE TRAP: anyone can write a fake "Authentication-Results: dmarc=pass" header
into their email. Only the one added by YOUR receiving server can be trusted.
Mail servers add their headers at the TOP, so by default we trust the topmost
one. The --trusted-authserv-id option pins it to an exact server name.
"""

import re

from phishscan.models import HIGH, INFO, LOW, MEDIUM, OK, Finding
from phishscan.utils.domains import domain_of, same_org

CATEGORY = "auth"

# Results that deserve something other than LOW. Anything not listed counts as LOW.
SPECIAL_SEVERITIES = {
    "spf": {"pass": OK, "fail": MEDIUM},
    "dkim": {"pass": OK, "fail": MEDIUM},
    "dmarc": {"pass": OK, "fail": HIGH},
}

# Plain-English explanations for some results.
EXPLANATIONS = {
    "spf softfail": "Sending server is probably not allowed to send for this domain",
    "spf none": "Domain publishes no SPF record",
    "dkim none": "Message was not signed",
    "dmarc none": "Domain publishes no DMARC policy",
    "dmarc fail": "Domain owner's policy says this message is NOT really from them",
}


def remove_comments(text):
    """'spf=pass (google.com: domain of...) smtp.mailfrom=x' -> 'spf=pass  smtp.mailfrom=x'"""
    while "(" in text and ")" in text:
        new_text = re.sub(r"\([^()]*\)", " ", text)
        if new_text == text:
            break
        text = new_text
    return text


def parse_auth_header(value):
    """
    Turns one Authentication-Results header into:
        server name, list of results
    where each result is a dict like:
        {"method": "spf", "result": "pass", "details": {"smtp.mailfrom": "x@y.com"}}
    """
    text = " ".join(remove_comments(value).split())
    pieces = [piece.strip() for piece in text.split(";")]

    # Google starts with the server name ("mx.google.com; spf=..."),
    # Microsoft skips it and starts straight with "spf=...".
    server = ""
    if pieces and pieces[0] and "=" not in pieces[0]:
        server = pieces[0].split()[0]
        pieces = pieces[1:]

    results = []
    for piece in pieces:
        match = re.match(r"([\w-]+)\s*=\s*([A-Za-z]+)(.*)", piece)
        if not match:
            continue
        details = {}
        for key, val in re.findall(r"([\w.-]+)\s*=\s*([^\s;]+)", match.group(3)):
            details[key.lower()] = val
        results.append({"method": match.group(1).lower(), "result": match.group(2).lower(), "details": details})
    return server, results


def signing_domain(dkim_result):
    """The domain that made a DKIM signature (header.d=..., or header.i=@...)."""
    details = dkim_result["details"]
    if "header.d" in details:
        return details["header.d"].lower()
    return domain_of(details.get("header.i", ""))


def describe(method, result):
    """Build the evidence text, e.g. 'Domain publishes no DMARC policy; header.from=x.com'"""
    keys_to_show = {"spf": ["smtp.mailfrom"], "dkim": ["header.d", "header.i"], "dmarc": ["header.from"]}
    parts = []
    explanation = EXPLANATIONS.get(method + " " + result["result"])
    if explanation:
        parts.append(explanation)
    for key in keys_to_show[method]:
        if key in result["details"]:
            parts.append(f"{key}={result['details'][key]}")
    return "; ".join(parts)


def pick_trusted_header(all_headers, settings):
    """
    Index of the Authentication-Results header we trust:
    the topmost one, or the one written by --trusted-authserv-id.
    None if the pinned server wrote no header.
    """
    trusted_server = settings.get("trusted_server")
    if not trusted_server:
        return 0
    for i, (server, results) in enumerate(all_headers):
        if server.lower() == trusted_server.lower():
            return i
    return None


def verified_sender_domain(email, settings):
    """
    The From domain IF the trusted header says DMARC passed for it, else "".

    DMARC pass means: the domain in From really sent this email.
    (It does NOT mean the domain is trustworthy - an attacker can pass
    DMARC for a domain they registered yesterday.)
    """
    if not email.auth_results or not email.sender or not email.sender["domain"]:
        return ""
    all_headers = [parse_auth_header(h) for h in email.auth_results]
    index = pick_trusted_header(all_headers, settings)
    if index is None:
        return ""
    server, results = all_headers[index]
    for r in results:
        if r["method"] == "dmarc" and r["result"] == "pass":
            checked_domain = r["details"].get("header.from", email.sender["domain"])
            if same_org(checked_domain, email.sender["domain"]):
                return email.sender["domain"]
    return ""


def run(email, settings):
    if not email.auth_results:
        return [Finding(CATEGORY, "No Authentication-Results header", MEDIUM,
                        "Can't see SPF/DKIM/DMARC verdicts - was the email exported with full headers?")]

    all_headers = [parse_auth_header(h) for h in email.auth_results]

    # Step 1: decide which header to trust.
    trusted_server = settings.get("trusted_server")
    trusted_index = pick_trusted_header(all_headers, settings)
    if trusted_server:
        if trusted_index is None:
            seen = ", ".join(server or "(no name)" for server, results in all_headers)
            return [Finding(CATEGORY, "No verdict from your mail server", MEDIUM,
                            f"Expected '{trusted_server}', found: {seen}")]

    server, results = all_headers[trusted_index]
    how = "pinned with --trusted-authserv-id" if trusted_server else "topmost header"
    findings = [Finding(CATEGORY, "Verdict source", INFO, f"{server or 'unnamed server'} ({how})")]

    # Step 2: report SPF, DKIM and DMARC.
    dmarc_passed = False
    for method in ["spf", "dkim", "dmarc"]:
        matching = [r for r in results if r["method"] == method]
        if not matching:
            findings.append(Finding(CATEGORY, f"{method.upper()} not evaluated", LOW,
                                    "The receiving server recorded no result"))
            continue

        # An email can have several DKIM signatures; one passing is enough.
        chosen = matching[0]
        for r in matching:
            if r["result"] == "pass":
                chosen = r
                break

        severity = SPECIAL_SEVERITIES[method].get(chosen["result"], LOW)
        findings.append(Finding(CATEGORY, f"{method.upper()} {chosen['result']}", severity, describe(method, chosen)))
        if method == "dmarc" and chosen["result"] == "pass":
            dmarc_passed = True

    # Step 3: DKIM alignment. A valid signature from some OTHER domain
    # says nothing about whether the From domain is genuine.
    signers = []
    for r in results:
        if r["method"] == "dkim" and r["result"] == "pass" and signing_domain(r):
            signers.append(signing_domain(r))
    if signers and email.sender and email.sender["domain"]:
        aligned = False
        for signer in signers:
            if same_org(signer, email.sender["domain"]):
                aligned = True
        if not aligned:
            findings.append(Finding(CATEGORY, "DKIM signed by a different domain", LOW,
                                    f"Signed by {', '.join(signers)}; From is {email.sender['domain']}"))

    # Step 4: the other (untrusted) headers - watch for forgeries.
    other_headers = []
    for i, header in enumerate(all_headers):
        if i != trusted_index:
            other_headers.append(header)

    if other_headers:
        forger = None
        for other_server, other_results in other_headers:
            for r in other_results:
                if r["method"] == "dmarc" and r["result"] == "pass":
                    forger = other_server or "(no name)"
        if forger and not dmarc_passed:
            findings.append(Finding(CATEGORY, "Possible forged Authentication-Results header", MEDIUM,
                                    f"A lower header from '{forger}' claims dmarc=pass; your server did not"))
        else:
            findings.append(Finding(CATEGORY, f"Ignored {len(other_headers)} other Authentication-Results header(s)",
                                    INFO, "Only the receiving server's verdict is trusted"))
    return findings
