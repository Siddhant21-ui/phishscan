"""Small helper functions for hostnames, email addresses and URLs."""

import ipaddress
from urllib.parse import urlsplit

# Some countries use two-part endings like "co.uk" or "co.in".
# Without this list, "mail.example.co.uk" would wrongly look like it belongs
# to someone called "co.uk".
TWO_PART_ENDINGS = [
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "co.in", "org.in", "net.in", "gov.in", "ac.in", "edu.in",
    "com.au", "net.au", "org.au", "co.nz", "co.jp", "go.jp", "or.jp", "ne.jp", "com.br",
    "com.sg", "com.cn", "com.mx", "co.za",
]

FREE_MAIL_DOMAINS = [
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "ymail.com",
    "outlook.com", "hotmail.com", "live.com", "msn.com", "aol.com",
    "icloud.com", "me.com", "proton.me", "protonmail.com", "zoho.com",
    "yandex.com", "yandex.ru", "mail.com", "gmx.com", "gmx.de",
    "rediffmail.com", "mail.ru",
]

URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id",
    "v.gd", "lnkd.in",
]

# Cloud services where anybody can put a web page online for free, in minutes.
# The page sits on a trusted name (Google, Microsoft...), so blocklists let it through.
FREE_HOSTING = [
    "run.app", "web.app", "firebaseapp.com", "appspot.com", "cloudfunctions.net",
    "storage.googleapis.com", "web.core.windows.net", "azurewebsites.net",
    "pages.dev", "workers.dev", "r2.dev", "vercel.app", "netlify.app", "github.io",
    "herokuapp.com", "weebly.com", "wixsite.com", "000webhostapp.com", "glitch.me",
    "digitaloceanspaces.com", "backblazeb2.com", "ipfs.io",
]


def free_hosting_service(host):
    """'my-page.web.app' -> 'web.app', or "" for a normal website."""
    host = clean_host(host)
    for service in FREE_HOSTING:
        if host == service or host.endswith("." + service):
            return service
    return ""


def clean_host(host):
    """'Mail.Example.COM.' -> 'mail.example.com'"""
    if not host:
        return ""
    return host.strip().lower().rstrip(".").strip("[]")


def is_ip(host):
    """True for things like '203.0.113.45' or '2001:db8::1'."""
    try:
        ipaddress.ip_address(clean_host(host))
        return True
    except ValueError:
        return False


def main_domain(host):
    """
    The part of a hostname that an organisation actually owns.
        'login.mail.paypal.com' -> 'paypal.com'
        'mail.example.co.uk'    -> 'example.co.uk'
    """
    host = clean_host(host)
    if host == "" or is_ip(host):
        return host

    parts = host.split(".")
    if len(parts) <= 2:
        return host

    last_two = parts[-2] + "." + parts[-1]
    if last_two in TWO_PART_ENDINGS:
        return parts[-3] + "." + last_two
    return last_two


def same_org(host_a, host_b):
    """Do two hostnames belong to the same organisation?"""
    return main_domain(host_a) == main_domain(host_b)


def domain_of(email_address):
    """'alice@Mail.Example.com' -> 'mail.example.com'"""
    if not email_address or "@" not in email_address:
        return ""
    return clean_host(email_address.split("@")[-1])


def host_of_url(url):
    """'https://www.paypal.com/signin' -> 'www.paypal.com'"""
    url = url.strip()
    if "://" not in url:
        url = "http://" + url   # urlsplit needs a scheme to find the host
    try:
        return clean_host(urlsplit(url).hostname)
    except ValueError:
        return ""


def defang(text):
    """
    Make URLs unclickable in reports so nobody opens them by accident:
        http://evil.com/login -> hxxp://evil[.]com/login
    """
    text = text.replace("http://", "hxxp://").replace("https://", "hxxps://")
    return text.replace(".", "[.]")
