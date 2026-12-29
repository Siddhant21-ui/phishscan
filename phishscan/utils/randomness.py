"""
Does a domain name look randomly generated? (zcabskst9.cn)

Companies pick names people can say. Attackers registering throwaway domains
don't care, so their names have few vowels, long runs of consonants, or digits
scattered between the letters.

The limits below were not guessed. They were compared on two groups:
    about 7,900 popular websites (Chrome's top-sites list)  -> 0.7% look random
    about 5,000 domains that sent Phishing Pot emails       -> 21.6% look random
It is still a WEAK clue: smallpdf.com and chatgpt.com look random too.
"""

import re

from phishscan.utils.domains import is_ip, main_domain

MIN_LETTERS = 7           # shorter names are often honest abbreviations (hdfc, bfmtv)
MIN_VOWEL_SHARE = 0.20    # normal words are roughly 40% vowels
MAX_CONSONANT_RUN = 5     # 6 or more in a row is almost impossible to say
MAX_DIGIT_GROUPS = 1      # "rule34video" has one group, "a7x2kq9f" has several

# Real words are removed first, so "hdfcbank" is judged as "hdfc". Longest first.
COMMON_WORDS = [
    "services", "business", "delivery", "service", "account", "support", "digital", "express",
    "center", "centre", "secure", "update", "verify", "health", "sports", "travel", "online",
    "school", "credit", "market", "global", "media", "cloud", "group", "store", "games", "video",
    "music", "world", "house", "hotel", "login", "books", "cards", "bank", "mail", "news", "shop",
    "tech", "home", "club", "city", "live", "play", "link", "site", "host", "data", "post", "web",
    "net", "pay",
]


def looks_random(host):
    """Returns a short reason like "only 1 of 8 letters is a vowel", or ""."""
    if is_ip(host):
        return ""
    label = main_domain(host).split(".")[0]
    if label.startswith("xn--") or not label.isascii():
        return ""   # not English letters, so counting English vowels means nothing

    for word in COMMON_WORDS:
        label = label.replace(word, " ")
    piece = max(re.split(r"[ -]+", label), key=len)   # judge the longest leftover piece

    letters = re.sub(r"[^a-z]", "", piece)
    if len(letters) < MIN_LETTERS:
        return ""

    vowels = len(re.findall(r"[aeiouy]", letters))
    if vowels / len(letters) < MIN_VOWEL_SHARE:
        return f"only {vowels} of {len(letters)} letters in '{piece}' are vowels"

    for run in re.findall(r"[^aeiouy\d]+", piece):
        if len(run) > MAX_CONSONANT_RUN:
            return f"'{run}' is {len(run)} consonants in a row"

    digit_groups = re.findall(r"(?<=[a-z])\d+(?=[a-z])", piece)
    if len(digit_groups) > MAX_DIGIT_GROUPS:
        return f"digits are scattered between the letters of '{piece}'"
    return ""
