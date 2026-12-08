"""
Tests for PhishScan. Run them with:   pytest

Each test builds a tiny fake email (or uses a sample file), runs one part of
the tool, and checks the answer with `assert`.
"""

import os

from phishscan.analyzer import analyze_file
from phishscan.checks import attachments, auth, content, links, sender
from phishscan.models import DEFAULT_SETTINGS, HIGH, MEDIUM
from phishscan.parser import parse_bytes
from phishscan.report import make_safe
from phishscan.utils import lookalike
from phishscan.utils.domains import defang, main_domain

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")


def make_email(headers, body="Hello"):
    """Build a minimal raw email from a header block and a body."""
    return parse_bytes((headers.strip() + "\n\n" + body).encode("utf-8"))


def titles(findings):
    return [f.title for f in findings]


# --------------------------------------------------------------- helpers

def test_main_domain():
    assert main_domain("login.mail.paypal.com") == "paypal.com"
    assert main_domain("mail.example.co.uk") == "example.co.uk"


def test_defang():
    assert defang("http://evil.com/x") == "hxxp://evil[.]com/x"


def test_lookalike_catches_tricks():
    assert lookalike.check_host("paypa1.com") is not None            # 1 -> l
    assert lookalike.check_host("rnicrosoft.com") is not None        # rn -> m
    assert lookalike.check_host("paypal-secure-login.com") is not None
    assert lookalike.check_host("amazom.com") is not None            # typo


def test_lookalike_leaves_real_domains_alone():
    assert lookalike.check_host("www.paypal.com") is None
    assert lookalike.check_host("example.org") is None
    assert lookalike.check_host("203.0.113.5") is None


def test_make_safe_escapes_control_characters():
    assert make_safe("invoice‮fdp.exe") == "invoice\\u202efdp.exe"
    assert make_safe("\x1b[31mred") == "\\u001b[31mred"


# ---------------------------------------------------------------- sender

def test_reply_to_to_free_mail_is_high():
    email = make_email("""
From: Billing <billing@company.com>
Reply-To: billing.team@gmail.com
""")
    findings = sender.run(email, DEFAULT_SETTINGS)
    mismatch = [f for f in findings if f.title == "Reply-To mismatch"]
    assert mismatch and mismatch[0].severity == HIGH


def test_brand_display_name_from_free_mail():
    email = make_email('From: "PayPal Support" <paypal.help@gmail.com>')
    findings = sender.run(email, DEFAULT_SETTINGS)
    assert "Display name claims to be Paypal" in titles(findings)


def test_consistent_sender_is_ok():
    email = make_email("From: Alice <alice@example.org>\nReturn-Path: <alice@example.org>")
    assert "Sender identity is consistent" in titles(sender.run(email, DEFAULT_SETTINGS))


# ------------------------------------------------------------------ auth

def test_auth_reads_google_header():
    email = make_email("""
Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=a@x.com; dkim=pass header.i=@x.com; dmarc=fail header.from=x.com
From: a@x.com
""")
    findings = auth.run(email, DEFAULT_SETTINGS)
    assert "SPF pass" in titles(findings)
    dmarc = [f for f in findings if f.title == "DMARC fail"]
    assert dmarc and dmarc[0].severity == HIGH


def test_auth_spots_forged_lower_header():
    email = make_email("""
Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=a@evil.com; dmarc=none header.from=evil.com
Authentication-Results: paypal.com; dmarc=pass header.from=paypal.com
From: a@evil.com
""")
    assert "Possible forged Authentication-Results header" in titles(auth.run(email, DEFAULT_SETTINGS))


def test_auth_trusted_server_not_found():
    email = make_email("Authentication-Results: mx.attacker.com; dmarc=pass\nFrom: a@x.com")
    findings = auth.run(email, {"trusted_server": "mx.google.com"})
    assert titles(findings) == ["No verdict from your mail server"]


def test_auth_handles_microsoft_style_header():
    email = make_email("""
Authentication-Results: spf=pass (sender IP is 1.2.3.4) smtp.mailfrom=x.com; dkim=pass (signature was verified) header.d=x.com;dmarc=pass action=none header.from=x.com
From: a@x.com
""")
    findings = auth.run(email, DEFAULT_SETTINGS)
    assert "DMARC pass" in titles(findings)


# ----------------------------------------------------------------- links

def test_link_text_mismatch_and_raw_ip():
    email = make_email(
        "From: a@x.com\nContent-Type: text/html",
        '<a href="http://203.0.113.9/login">https://www.paypal.com</a>',
    )
    found = titles(links.run(email, DEFAULT_SETTINGS))
    assert "Link text and destination don't match" in found
    assert "Link points to a raw IP address" in found


def test_honest_link_is_fine():
    email = make_email(
        "From: a@x.com\nContent-Type: text/html",
        '<a href="https://www.paypal.com/signin">paypal.com</a>',
    )
    assert "No suspicious links" in titles(links.run(email, DEFAULT_SETTINGS))


# ----------------------------------------------------------- attachments

def test_double_extension_is_high():
    email = make_email("""
From: a@x.com
Content-Type: multipart/mixed; boundary="B"
""", """--B
Content-Type: text/plain

hi
--B
Content-Type: text/html
Content-Disposition: attachment; filename="invoice.pdf.html"

<html></html>
--B--
""")
    findings = attachments.run(email, DEFAULT_SETTINGS)
    assert findings[0].title == "Double extension"
    assert findings[0].severity == HIGH


# --------------------------------------------------------------- content

def test_pressure_plus_credentials():
    email = make_email("From: a@x.com\nSubject: Urgent", "Please verify your identity immediately.")
    combo = [f for f in content.run(email, DEFAULT_SETTINGS) if f.severity == MEDIUM]
    assert combo


def test_pin_does_not_match_shipping():
    email = make_email("From: a@x.com", "Free shipping on your order.")
    assert titles(content.run(email, DEFAULT_SETTINGS)) == ["No pressure or credential-request language"]


# ------------------------------------------------------ whole-tool tests

def test_sample_phishing_lookalike():
    result = analyze_file(os.path.join(SAMPLES, "phishing_lookalike.eml"))
    assert result["verdict"] == "MALICIOUS"


def test_sample_malicious_attachment():
    result = analyze_file(os.path.join(SAMPLES, "malicious_attachment.eml"))
    assert result["verdict"] == "MALICIOUS"


def test_sample_legit_email():
    result = analyze_file(os.path.join(SAMPLES, "legit_github_notification.eml"))
    assert result["verdict"] == "LIKELY SAFE"
    assert result["risk_score"] == 0


# ------------------------------------------------------------------- pdf

def test_pdf_report_is_created(tmp_path):
    from phishscan.pdf_report import pdf_text, save_pdf_report

    result = analyze_file(os.path.join(SAMPLES, "phishing_lookalike.eml"))
    path = os.path.join(tmp_path, "reports", "report.pdf")
    save_pdf_report(result, path)
    with open(path, "rb") as f:
        assert f.read(5) == b"%PDF-"


def test_pdf_text_shows_hidden_cyrillic():
    # The second letter is a Cyrillic 'а', not an English 'a'
    assert pdf_text_safe("pаypal") == "p\\u0430ypal"


def pdf_text_safe(text):
    from phishscan.pdf_report import pdf_text
    return pdf_text(text)


# ------------------------------------------------- triage method / IOCs

def test_indicators_are_collected():
    result = analyze_file(os.path.join(SAMPLES, "phishing_lookalike.eml"))
    indicators = result["indicators"]
    assert indicators["originating_ip"] == "198.51.100.77"
    assert "paypa1-secure.com" in indicators["domains"]
    assert "http://203.0.113.45/paypal/login" in indicators["urls"]


def test_attachment_hash_is_collected():
    result = analyze_file(os.path.join(SAMPLES, "malicious_attachment.eml"))
    attachment = result["indicators"]["attachments"][0]
    assert attachment["filename"] == "Invoice_INV-2026-1203.pdf.html"
    assert len(attachment["sha256"]) == 64


def test_bec_signs_trigger_escalation():
    # "Microsoft" display name from Gmail + "payment failed" = BEC indicators
    result = analyze_file(os.path.join(SAMPLES, "malicious_attachment.eml"))
    assert result["escalate"] is True
    statuses = {c["criterion"]: c["status"] for c in result["escalation"]}
    assert statuses["Business email compromise (BEC) indicators"] == "ESCALATE"


def test_multiple_recipients_trigger_escalation():
    from phishscan.analyzer import analyze_bytes
    raw = b"From: a@x.com\nTo: one@corp.com, two@corp.com\nSubject: hi\n\nhello"
    statuses = {c["criterion"]: c["status"] for c in analyze_bytes(raw)["escalation"]}
    assert statuses["Multiple users received the message"] == "ESCALATE"


def test_free_mail_domains_are_not_suggested_for_blocking():
    indicators = analyze_file(os.path.join(SAMPLES, "phishing_lookalike.eml"))["indicators"]
    assert "gmail.com" not in indicators["domains"]
    assert "paypal.recovery.team@gmail.com" in indicators["email_addresses"]
    assert "203.0.113.45" in indicators["ip_addresses"]


# --------------------- regression tests from a real Outlook email (Dec 2026)
# These reproduce bugs found by running PhishScan on a real university
# phishing-exercise email. The real file stays private (samples/real/ is
# git-ignored); these tests use made-up values in the same format.

from phishscan.checks import filters, route


def test_subject_with_windows_line_endings():
    raw = b"From: a@x.com\r\nSubject: Congratulations! You're Selected for\r\n Summer Internship\r\n\r\nhi"
    assert parse_bytes(raw).subject == "Congratulations! You're Selected for Summer Internship"


def test_ipv6_in_round_brackets_microsoft_style():
    email = make_email("""
Received: from mx.corp.example (2603:1096:c01:279::9) by mx2.corp.example
Received: from mail-wr1-x42a.google.com (2a00:1450:4864:20::42a) by mx.corp.example
Received: from 228592203248 named unknown by gmailapi.google.com with HTTPREST
From: a@x.com
""")
    assert route.find_originating_ip(email) == "2a00:1450:4864:20::42a"


def test_microsoft_spam_verdict_is_read():
    email = make_email("""
X-Forefront-Antispam-Report: CIP:2a00:1450::1;CTRY:;LANG:en;SCL:5;SFV:SPM;CAT:SPM;DIR:INB;
X-Microsoft-Antispam-Mailbox-Delivery: ucf:0;dest:J;RF:JunkEmail;
From: a@x.com
""")
    finding = filters.run(email, DEFAULT_SETTINGS)[0]
    assert finding.severity == MEDIUM
    assert "Junk" in finding.evidence


def test_microsoft_phishing_category_is_high():
    email = make_email("X-Forefront-Antispam-Report: SCL:9;SFV:SPM;CAT:PHSH;\nFrom: a@x.com")
    assert filters.run(email, DEFAULT_SETTINGS)[0].severity == HIGH
