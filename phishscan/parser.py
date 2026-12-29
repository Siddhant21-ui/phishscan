"""
Opens the .eml file and lays everything out on the table.

No judging happens here. This file only pulls facts out of the email so that
every check can read them. (Customs officer, step zero: open the parcel.)
"""

import hashlib
import re
from email import message_from_bytes, policy
from email.header import decode_header, make_header
from email.utils import getaddresses
from html.parser import HTMLParser

from phishscan.utils.domains import domain_of


class ParsedEmail:
    """A tidy container for everything we pulled out of the email."""

    def __init__(self):
        self.subject = ""
        self.headers = []         # every header as (name, value), top first
        self.sender = None        # the From address (a dict, see make_address)
        self.reply_to = []        # list of address dicts
        self.return_path = None   # an address dict
        self.recipients = []      # To + Cc address dicts
        self.auth_results = []    # Authentication-Results headers, top first
        self.received = []        # Received headers, top first
        self.body_text = ""       # the plain-text body
        self.body_html = ""       # the HTML body (raw)
        self.html_text = ""       # the visible text of the HTML body
        self.links = []           # list of {"text", "href", "source"}
        self.attachments = []     # list of {"filename", "content_type", "size", "sha256"}

    def all_text(self):
        return self.body_text + "\n" + self.html_text

    def header(self, name):
        """The first header with this name (any capitalisation), or ""."""
        for header_name, value in self.headers:
            if header_name.lower() == name.lower():
                return value
        return ""


# ------------------------------------------------------------ small helpers

def make_address(name, address):
    return {
        "name": name,
        "address": address,
        "domain": domain_of(address),
        "display": f'"{name}" <{address}>' if name else f"<{address}>",
    }


def decode_text(value):
    """
    Headers can be encoded like  =?utf-8?b?UGF5UGFs?=  - this turns them back
    into readable text ("PayPal").
    """
    if value is None:
        return ""
    try:
        return str(make_header(decode_header(str(value))))
    except Exception:
        return str(value)


def unfold(value):
    """Long headers wrap onto several lines. Join them back into one line."""
    return " ".join(str(value).split())


def read_addresses(msg, header_name):
    """Read all addresses from a header like From, To or Reply-To."""
    raw_values = msg.get_all(header_name) or []
    addresses = []
    for name, address in getaddresses([str(v) for v in raw_values]):
        if name or address:
            addresses.append(make_address(decode_text(name).strip(), address.strip()))
    return addresses


def read_first_address(msg, header_name):
    addresses = read_addresses(msg, header_name)
    if addresses:
        return addresses[0]
    return None


# The address inside the LAST <...> of a header:  Some Name <user@example.com>
ANGLE_ADDRESS = re.compile(r"<\s*([^<>\s]+@[^<>\s@]+)\s*>\s*$")


def read_sender(msg):
    """
    Read the From header, even when it breaks the rules.

    Python's address reader gives up on messy headers such as
        Microsoft account team ,_<no-reply@evil.com>     (a comma without quotes)
        Name <user@name@evil.com>                        (two @ signs)
    but mail apps still show them, so phishing emails use them. When Python
    doesn't find exactly one address, we read the part between < and > ourselves.
    """
    addresses = read_addresses(msg, "From")
    if len(addresses) == 1 and addresses[0]["domain"]:
        return addresses[0]     # a normal, tidy header

    raw = unfold(msg.get("From") or "")
    match = ANGLE_ADDRESS.search(raw)
    if match and raw.count("<") == 1:
        name = decode_text(raw[:match.start()].strip()).strip(' "')
        return make_address(name, match.group(1))

    for address in addresses:
        if address["domain"]:
            return address
    return read_first_address(msg, "From")


def read_part_text(part):
    """Decode one text part of the email (base64 / quoted-printable -> text)."""
    payload = part.get_payload(decode=True)
    if payload is None:
        return str(part.get_payload() or "")
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:  # the email named a charset Python doesn't know
        return payload.decode("utf-8", errors="replace")


# --------------------------------------------------------- HTML link reader

class LinkReader(HTMLParser):
    """
    Reads HTML and remembers every <a href="...">visible text</a>.
    Python's HTMLParser calls these methods for us as it walks the HTML.
    """

    def __init__(self):
        super().__init__()
        self.links = []
        self.all_text = []
        self.current_href = None    # set while we are inside an <a> tag
        self.current_text = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            attributes = dict(attrs)
            self.current_href = attributes.get("href") or ""
            self.current_text = []

    def handle_data(self, data):
        self.all_text.append(data)
        if self.current_href is not None:
            self.current_text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self.current_href is not None:
            visible_text = " ".join("".join(self.current_text).split())
            if self.current_href:
                self.links.append({"text": visible_text, "href": self.current_href.strip(), "source": "html"})
            self.current_href = None


# Finds URLs written directly in plain text, e.g. "Log in: http://evil.com/x"
URL_PATTERN = re.compile(r"(?:https?://|www\.)[^\s<>\"'()\[\]]+", re.IGNORECASE)


# --------------------------------------------------------------- main entry

def parse_bytes(data):
    # compat32 is the most forgiving mode - phishing emails are often messy.
    msg = message_from_bytes(data, policy=policy.compat32)

    email = ParsedEmail()
    # unfold() also removes the \r left behind by Windows (CRLF) line endings
    email.subject = unfold(decode_text(msg.get("Subject")))
    for name, value in msg.items():
        email.headers.append((name, unfold(value)))
    email.sender = read_sender(msg)
    email.reply_to = read_addresses(msg, "Reply-To")
    email.return_path = read_first_address(msg, "Return-Path")
    email.recipients = read_addresses(msg, "To") + read_addresses(msg, "Cc")

    for value in msg.get_all("Authentication-Results") or []:
        email.auth_results.append(unfold(value))
    for value in msg.get_all("Received") or []:
        email.received.append(unfold(value))

    # An email is a tree of "parts" (text, html, attachments...). Walk through them.
    text_parts = []
    html_parts = []
    for part in msg.walk():
        if part.is_multipart():
            continue  # just a container, the real content is inside

        content_type = part.get_content_type()
        filename = part.get_filename()

        if filename or part.get_content_disposition() == "attachment":
            payload = part.get_payload(decode=True) or b""
            email.attachments.append({
                "filename": decode_text(filename) or "(unnamed)",
                "content_type": content_type,
                "size": len(payload),
                # A fingerprint of the file. Look it up on VirusTotal without opening the file.
                "sha256": hashlib.sha256(payload).hexdigest(),
            })
        elif content_type == "text/plain":
            text_parts.append(read_part_text(part))
        elif content_type == "text/html":
            html_parts.append(read_part_text(part))

    email.body_text = "\n".join(text_parts)
    email.body_html = "\n".join(html_parts)

    # Links from the HTML body (text shown to the reader + real destination)
    if email.body_html:
        reader = LinkReader()
        reader.feed(email.body_html)
        email.html_text = " ".join(" ".join(reader.all_text).split())
        email.links.extend(reader.links)

    # Links typed directly into the plain-text body (skip ones we already have)
    known_hrefs = [link["href"] for link in email.links]
    for url in URL_PATTERN.findall(email.body_text):
        url = url.rstrip(".,;:!?")
        if url not in known_hrefs:
            email.links.append({"text": url, "href": url, "source": "text"})
            known_hrefs.append(url)

    return email


def parse_file(path):
    with open(path, "rb") as f:
        return parse_bytes(f.read())
