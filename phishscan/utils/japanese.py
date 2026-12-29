"""
Clues for Japanese-language phishing.

The benchmark showed why PhishScan missed most of it: attackers used their own
.cn domains (so SPF, DKIM and DMARC all passed) and wrote the company's name in
Japanese letters, which the other name checks can't read.
"""

import re
import unicodedata

from phishscan.utils.domains import main_domain

# Name as it appears in the From header -> (readable name, domains it really owns).
# Not complete: add companies you get mail from.
JAPANESE_COMPANIES = {
    "ヨドバシ": ("Yodobashi", ["yodobashi.com"]),
    "ビューカード": ("View Card", ["viewsnet.jp", "viewcard.co.jp"]),
    "えきねっと": ("Eki-net", ["eki-net.com"]),
    "eki-net": ("Eki-net", ["eki-net.com"]),
    "ポケットカード": ("Pocket Card", ["pocketcard.co.jp"]),
    "ジャックス": ("Jaccs", ["jaccs.co.jp"]),
    "マスターカード": ("Mastercard", ["mastercard.co.jp", "mastercard.com"]),
    "mastercard": ("Mastercard", ["mastercard.co.jp", "mastercard.com"]),
    "visajapan": ("Visa", ["visa.co.jp", "visa.com"]),
    "anaカード": ("ANA", ["ana.co.jp"]),
    "ana card": ("ANA", ["ana.co.jp"]),
    "etc利用照会": ("ETC toll service", ["etc-meisai.jp"]),
    "etcマイレージ": ("ETC mileage service", ["smile-etc.jp"]),
    "国税電子申告": ("e-Tax (tax agency)", ["nta.go.jp"]),
    "e-tax": ("e-Tax (tax agency)", ["nta.go.jp"]),
    "佐川急便": ("Sagawa Express", ["sagawa-exp.co.jp"]),
    "日本郵便": ("Japan Post", ["japanpost.jp"]),
    "東京ガス": ("Tokyo Gas", ["tokyo-gas.co.jp"]),
    "tokyogas": ("Tokyo Gas", ["tokyo-gas.co.jp"]),
    "trip.com": ("Trip.com", ["trip.com"]),
}

# Hiragana and katakana are only used in Japanese. (Kanji are shared with Chinese.)
KANA = re.compile(r"[\u3041-\u3096\u30a1-\u30fa]")

# Two-letter endings that companies everywhere use, so they say nothing about a country.
WORLDWIDE_ENDINGS = ["io", "co", "me", "tv", "ai", "to", "cc", "ly", "gg", "fm", "app", "eu"]


def claimed_company(display_name, sender_domain):
    """'ヨドバシ・ドット・コム' from ztwenqo.cn -> 'Yodobashi', or "" if nothing is wrong."""
    # NFKC turns full-width and half-width letters into the normal ones.
    name = unicodedata.normalize("NFKC", display_name).lower()
    for written_name, (company, official_domains) in JAPANESE_COMPANIES.items():
        if written_name in name:
            if main_domain(sender_domain) in official_domains:
                return ""
            return company
    return ""


def foreign_country_ending(text, sender_domain):
    """Japanese text sent from another country's domain, e.g. "cn". Otherwise ""."""
    ending = sender_domain.split(".")[-1]
    if len(ending) != 2 or ending == "jp" or ending in WORLDWIDE_ENDINGS:
        return ""
    if len(KANA.findall(unicodedata.normalize("NFKC", text))) < 3:
        return ""
    return ending
