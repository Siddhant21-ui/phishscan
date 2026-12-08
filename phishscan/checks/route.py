"""
Station 3 - what route did the email travel?

Every mail server adds a "Received" header ON TOP of the previous ones, so the
BOTTOM header is the hop closest to the real sender. We read from the bottom
up and report the first external (non-private) IP: the originating IP.

Careful: headers below your own server can be faked too. Treat the
originating IP as a strong hint, not proof.
"""

import ipaddress
import re

from phishscan.models import INFO, LOW, Finding

CATEGORY = "route"

IPV4_PATTERN = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
# IPv6 inside [square] or (round) brackets. Gmail uses [..], Microsoft uses (..):
#   from mail-wr1-x42a.google.com (2a00:1450:4864:20::42a) by ...
IPV6_PATTERN = re.compile(r"[\[(](?:IPv6:)?([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})[\])]")

# Private / internal network ranges (home Wi-Fi, office LAN, localhost...).
# Listed by hand on purpose: the documentation IPs used in our sample emails
# (203.0.113.x, 198.51.100.x) should count as external.
INTERNAL_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


def is_internal(ip):
    for network in INTERNAL_RANGES:
        if ip in network:
            return True
    return False


def ips_of_sending_server(header):
    """
    A Received header reads like:
        from mail.evil.com ([203.0.113.45]) by mx.google.com ...
    The IP of the SENDING server is in the 'from ...' part, before ' by '.
    """
    if not header.lower().startswith("from"):
        return []
    from_part = re.split(r"\sby\s", header, maxsplit=1, flags=re.IGNORECASE)[0]

    ips = []
    for candidate in IPV4_PATTERN.findall(from_part) + IPV6_PATTERN.findall(from_part):
        try:
            ips.append(ipaddress.ip_address(candidate))
        except ValueError:
            pass  # looked like an IP but wasn't (e.g. 999.1.1.1)
    return ips


def find_originating_ip(email):
    """Read the Received headers from the bottom up; return the first external IP (or "")."""
    for header in reversed(email.received):  # bottom (closest to sender) first
        for ip in ips_of_sending_server(header):
            if not is_internal(ip):
                return str(ip)
    return ""


def run(email, settings):
    hops = email.received
    if not hops:
        return [Finding(CATEGORY, "No Received headers", LOW,
                        "Delivered mail normally has at least one - headers may have been stripped")]

    findings = [Finding(CATEGORY, "Hops recorded", INFO, f"{len(hops)} Received header(s)")]

    originating_ip = find_originating_ip(email)
    if originating_ip:
        findings.append(Finding(CATEGORY, "Originating IP", INFO,
                                f"{originating_ip} - check its owner and reputation (e.g. AbuseIPDB)"))
    else:
        findings.append(Finding(CATEGORY, "No external originating IP found", INFO,
                                "Only internal hops - the sender may be inside your organisation"))
    return findings
