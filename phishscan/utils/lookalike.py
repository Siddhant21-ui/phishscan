"""
Lookalike-domain detection. Shared by checks/sender.py AND checks/links.py
(the "spice rack" both stations use).

It catches three tricks:
  1. A brand name on a domain the brand doesn't own   paypal-secure-login.com
  2. Look-alike characters                           paypa1.com, rnicrosoft.com
  3. A letter or two different                       amazom.com, netfiix.com
"""

import difflib
import re

from phishscan.utils.domains import clean_host, is_ip, main_domain

# Brand keyword -> the domains that brand really owns.
# Add your own (your bank, your college...) to make the tool smarter.
BRANDS = {
    "paypal": ["paypal.com", "paypal.me"],
    "microsoft": ["microsoft.com", "microsoftonline.com", "office.com", "live.com", "outlook.com"],
    "outlook": ["outlook.com", "office.com", "microsoft.com", "live.com"],
    "apple": ["apple.com", "icloud.com"],
    "icloud": ["icloud.com", "apple.com"],
    "google": ["google.com", "gmail.com", "youtube.com", "googlemail.com"],
    "amazon": ["amazon.com", "amazon.in", "amazon.co.uk", "amazon.de"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "fb.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com"],
    "linkedin": ["linkedin.com", "lnkd.in"],
    "dropbox": ["dropbox.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "adobe": ["adobe.com"],
    "github": ["github.com"],
    "flipkart": ["flipkart.com"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "hdfcbank": ["hdfcbank.com"],
    "icicibank": ["icicibank.com"],
    "axisbank": ["axisbank.com"],
    "onlinesbi": ["onlinesbi.sbi", "sbi.co.in"],
    "dhl": ["dhl.com"],
    "fedex": ["fedex.com"],
}

# Fake character -> the real character it imitates.
# Two-letter fakes ("rn" looks like "m") come first so they're replaced first.
# The last group are Cyrillic/Greek letters that look identical to English ones.
LOOKALIKE_CHARACTERS = {
    "rn": "m", "vv": "w",
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ο": "o", "α": "a",
}

# How similar two words must be (0.0 = nothing alike, 1.0 = identical)
# before we call it a typo-squat. 0.8 catches "amazom" vs "amazon".
SIMILARITY_LIMIT = 0.8

# The free starter domain of every Microsoft 365 customer (attackers sign up too).
MICROSOFT_TENANT_DOMAIN = "onmicrosoft.com"


def is_official_domain(domain):
    for official_list in BRANDS.values():
        if domain in official_list:
            return True
    return False


def decode_punycode(label):
    """
    Domains with non-English letters are stored as 'xn--...' (punycode).
    'xn--pypal-4ve' decodes to 'pаypal' - with a Cyrillic 'а'!
    """
    if label.startswith("xn--"):
        try:
            return label.encode("ascii").decode("idna")
        except (UnicodeError, ValueError):
            return label
    return label


def replace_lookalikes(word):
    """'paypa1' -> 'paypal',  'rnicrosoft' -> 'microsoft'"""
    word = decode_punycode(word.lower())
    for fake, real in LOOKALIKE_CHARACTERS.items():
        word = word.replace(fake, real)
    return word


def check_host(host):
    """
    Returns a dictionary describing the problem, e.g.
        {"brand": "paypal", "host": "paypa1.com", "reason": "..."}
    or None if the host looks fine.
    """
    host = clean_host(host)
    if host == "" or is_ip(host):
        return None
    if is_official_domain(main_domain(host)):
        return None

    # "yourcompany.onmicrosoft.com" is REAL: Microsoft gives one to every Microsoft 365
    # customer. So "onmicrosoft" is no imitation - only judge the part before it.
    if main_domain(host) == MICROSOFT_TENANT_DOMAIN:
        host = host[:-len(MICROSOFT_TENANT_DOMAIN)].rstrip(".")
        if host == "":
            return None

    # Split the host into words: "login.paypa1-secure.com" ->
    # ["login", "paypa1-secure", "com", "login", "paypa1", "secure", "com"]
    words = host.split(".") + re.split(r"[.\-_]", host)

    for word in words:
        real_text = decode_punycode(word)
        cleaned = replace_lookalikes(word)

        for brand in BRANDS:
            # Trick 1: the exact brand name, on a domain the brand doesn't own
            if real_text == brand:
                reason = f"uses the name '{brand}' but is not an official {brand} domain"
                return {"brand": brand, "host": host, "reason": reason}

            # Trick 2: becomes the brand once look-alike characters are swapped
            if cleaned == brand:
                reason = f"'{real_text}' imitates '{brand}' with look-alike characters"
                return {"brand": brand, "host": host, "reason": reason}

            # Trick 3: very similar spelling. Only for longer brand names -
            # short ones like "adobe" vs "adore" would cause false alarms.
            if len(brand) >= 6 and len(cleaned) >= 5:
                similarity = difflib.SequenceMatcher(None, cleaned, brand).ratio()
                if similarity >= SIMILARITY_LIMIT:
                    reason = f"'{real_text}' is spelled almost like '{brand}'"
                    return {"brand": brand, "host": host, "reason": reason}

            # Trick 4: very similar to one of the brand's REAL domain names,
            # e.g. "microsoftonlines" vs Microsoft's real "microsoftonline".
            # (A real example from the MITRE ATT&CK T1566 page.)
            for official_domain in BRANDS[brand]:
                official_name = official_domain.split(".")[0]
                if len(official_name) >= 8 and cleaned != official_name:
                    similarity = difflib.SequenceMatcher(None, cleaned, official_name).ratio()
                    if similarity >= 0.9:
                        reason = f"'{real_text}' is spelled almost like the real domain '{official_domain}'"
                        return {"brand": brand, "host": host, "reason": reason}

    return None
