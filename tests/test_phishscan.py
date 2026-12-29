"""
Tests for PhishScan. Run them with:   pytest

Each test builds a tiny fake email (or uses a sample file), runs one part of
the tool, and checks the answer with `assert`.
"""

import os
from email.header import Header

from phishscan.analyzer import analyze_file
from phishscan.checks import attachments, auth, content, links, sender
from phishscan.models import DEFAULT_SETTINGS, HIGH, LOW, MEDIUM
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


TRACKER_BODY = '<a href="https://e2.newsmail.example/ls/click?u=abc">https://news.microsoft.com/ignite</a>'


def test_click_tracker_on_dmarc_verified_sender_is_only_low():
    # Real false positive from the legit benchmark: a newsletter whose links
    # go through the sender's own click tracker.
    email = make_email("""
Authentication-Results: mx.google.com; dmarc=pass header.from=newsmail.example
From: Newsletter <no-reply@e.newsmail.example>
Content-Type: text/html
""", TRACKER_BODY)
    findings = links.run(email, DEFAULT_SETTINGS)
    assert "Link text and destination don't match" not in titles(findings)
    tracker = [f for f in findings if f.title == "Link goes through the sender's own click tracker"]
    assert tracker and tracker[0].severity == LOW


def test_click_tracker_exception_needs_dmarc_pass():
    # Same email, but DMARC failed: the exception must NOT apply.
    email = make_email("""
Authentication-Results: mx.google.com; dmarc=fail header.from=newsmail.example
From: Newsletter <no-reply@e.newsmail.example>
Content-Type: text/html
""", TRACKER_BODY)
    assert "Link text and destination don't match" in titles(links.run(email, DEFAULT_SETTINGS))


def test_click_tracker_exception_ignores_forged_lower_header():
    # Only the TOPMOST header is trusted; a forged "dmarc=pass" lower down doesn't count.
    email = make_email("""
Authentication-Results: mx.google.com; dmarc=fail header.from=newsmail.example
Authentication-Results: fake.server; dmarc=pass header.from=newsmail.example
From: Newsletter <no-reply@e.newsmail.example>
Content-Type: text/html
""", TRACKER_BODY)
    assert "Link text and destination don't match" in titles(links.run(email, DEFAULT_SETTINGS))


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


# ---------------------------------------------------------- MITRE ATT&CK
# Technique IDs follow ATT&CK Enterprise v20, where Impersonation and Email
# Spoofing live under Social Engineering (T1684.001 / T1684.002).

def attack_ids(sample):
    result = analyze_file(os.path.join(SAMPLES, sample))
    return [t["id"] for t in result["attack"]["techniques"]]


def test_attack_mapping_for_link_phishing():
    ids = attack_ids("phishing_lookalike.eml")
    for expected in ["T1566.002", "T1583.001", "T1684.001", "T1684.002", "T1598.003", "T1204.001"]:
        assert expected in ids


def test_attack_mapping_for_attachment_phishing():
    ids = attack_ids("malicious_attachment.eml")
    for expected in ["T1566.001", "T1036.007", "T1027.006", "T1204.002", "T1684.001"]:
        assert expected in ids


def test_legit_email_maps_to_no_techniques():
    assert attack_ids("legit_github_notification.eml") == []


def test_user_execution_is_marked_intended_not_observed():
    result = analyze_file(os.path.join(SAMPLES, "phishing_lookalike.eml"))
    for technique in result["attack"]["techniques"]:
        if technique["id"] == "T1204.001":
            assert technique["status"].startswith("Intended")


def test_attack_mitigations_include_dmarc_advice():
    result = analyze_file(os.path.join(SAMPLES, "phishing_lookalike.eml"))
    assert "M1054" in [m["id"] for m in result["attack"]["mitigations"]]


def test_techniques_are_in_attack_order():
    from phishscan.attack import TACTIC_ORDER
    result = analyze_file(os.path.join(SAMPLES, "phishing_lookalike.eml"))
    positions = [TACTIC_ORDER.index(t["tactic"]) for t in result["attack"]["techniques"]]
    assert positions == sorted(positions)


def test_lookalike_of_real_domain_name():
    # Example from the ATT&CK T1566 page: a spoofed Microsoft-style domain
    assert lookalike.check_host("microsoftonlines.com") is not None
    assert lookalike.check_host("login.microsoftonline.com") is None


def test_mitre_framework_reports(tmp_path):
    from phishscan.pdf_report import save_pdf_report
    from phishscan.report import markdown_report

    result = analyze_file(os.path.join(SAMPLES, "phishing_lookalike.eml"))
    text = markdown_report(result, framework="mitre")
    assert "T1566.002" in text and "M1054" in text
    path = os.path.join(tmp_path, "attack.pdf")
    save_pdf_report(result, path, framework="mitre")
    with open(path, "rb") as f:
        assert f.read(5) == b"%PDF-"


# ------------------------------------------------------- interactive mode
# We simulate a person typing by replacing input() with a list of answers.

import shutil


def fake_typing(monkeypatch, answers):
    answers = list(answers)
    monkeypatch.setattr("builtins.input", lambda *args: answers.pop(0))


def test_wizard_runs_full_menu(tmp_path, monkeypatch):
    from phishscan.cli import main

    shutil.copy(os.path.join(SAMPLES, "phishing_lookalike.eml"), tmp_path)
    monkeypatch.chdir(tmp_path)
    # 1 = the only .eml found, 2 = MITRE ATT&CK, 2 = terminal + PDF, "" = accept suggested name
    fake_typing(monkeypatch, ["1", "2", "2", ""])
    assert main([]) == 0
    assert os.path.isfile(os.path.join("reports", "phishing_lookalike_mitre.pdf"))


def test_wizard_rejects_invalid_menu_number(tmp_path, monkeypatch):
    from phishscan.cli import main

    shutil.copy(os.path.join(SAMPLES, "legit_github_notification.eml"), tmp_path)
    monkeypatch.chdir(tmp_path)
    # "9" and "abc" are not valid, so the menu asks again; then 1, 1, 1 (terminal only)
    fake_typing(monkeypatch, ["9", "abc", "1", "1", "1"])
    assert main([]) == 0


def test_find_eml_files_skips_virtualenv(tmp_path, monkeypatch):
    from phishscan.interactive import find_eml_files

    os.makedirs(tmp_path / ".venv")
    (tmp_path / ".venv" / "hidden.eml").write_text("x")
    (tmp_path / "mail.eml").write_text("x")
    monkeypatch.chdir(tmp_path)
    assert find_eml_files() == ["mail.eml"]


def test_scripts_get_default_framework_without_a_question(capsys):
    # pytest is not an interactive terminal, so no menu should appear
    from phishscan.cli import main

    assert main(["analyze", os.path.join(SAMPLES, "phishing_lookalike.eml"), "--no-banner", "-f", "json"]) == 0
    assert '"verdict": "MALICIOUS"' in capsys.readouterr().out


def test_save_prompt_understands_yes_no_and_missing_extension():
    # Bug found by a real user: typing "yes" saved a Markdown file called "yes"
    from phishscan.interactive import pick_file_name

    suggested = "reports/mail_mitre.pdf"
    assert pick_file_name("", suggested, ".pdf") == suggested
    assert pick_file_name("yes", suggested, ".pdf") == suggested
    assert pick_file_name("Y", suggested, ".pdf") == suggested
    assert pick_file_name("no", suggested, ".pdf") is None
    assert pick_file_name("case42", suggested, ".pdf") == "case42.pdf"
    assert pick_file_name("case42.pdf", suggested, ".pdf") == "case42.pdf"


# -------------------------------------------------------------- benchmark

import pyzipper


def make_corpus(tmp_path, names):
    folder = tmp_path / "corpus"
    folder.mkdir()
    for name in names:
        shutil.copy(os.path.join(SAMPLES, name), folder)
    return folder


def make_encrypted_zip(tmp_path, names, password):
    path = tmp_path / "corpus.zip"
    with pyzipper.AESZipFile(path, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(password.encode())
        for name in names:
            z.write(os.path.join(SAMPLES, name), arcname=name)
    return str(path)


PHISH_SAMPLES = ["phishing_lookalike.eml", "malicious_attachment.eml"]


def test_benchmark_detection_rate_from_folder(tmp_path):
    from phishscan.benchmark import run_benchmark

    folder = make_corpus(tmp_path, PHISH_SAMPLES)
    summary, results = run_benchmark(str(folder), "phishing")
    assert summary["total"] == 2 and summary["flagged"] == 2 and summary["rate"] == 1.0


def test_benchmark_false_positive_rate(tmp_path):
    from phishscan.benchmark import run_benchmark

    folder = make_corpus(tmp_path, ["legit_github_notification.eml"])
    summary, results = run_benchmark(str(folder), "legit")
    assert summary["flagged"] == 0 and summary["rate"] == 0.0 and results[0]["correct"]


def test_benchmark_reports_wrong_answers(tmp_path):
    # A legit email inside a "phishing" collection must show up as missed
    from phishscan.benchmark import run_benchmark

    folder = make_corpus(tmp_path, PHISH_SAMPLES + ["legit_github_notification.eml"])
    summary, results = run_benchmark(str(folder), "phishing")
    assert summary["wrong"] == 1
    missed = [r for r in results if not r["correct"]]
    assert missed[0]["name"] == "legit_github_notification.eml"


def test_benchmark_reads_encrypted_zip_without_extracting(tmp_path):
    from phishscan.benchmark import run_benchmark

    zip_path = make_encrypted_zip(tmp_path, PHISH_SAMPLES, "infected")
    files_before = sorted(os.listdir(tmp_path))
    summary, results = run_benchmark(zip_path, "phishing", password="infected")
    assert summary["flagged"] == 2
    assert sorted(os.listdir(tmp_path)) == files_before   # nothing was written to disk


def test_benchmark_wrong_password_gives_clear_error(tmp_path):
    import pytest
    from phishscan.benchmark import BenchmarkError, run_benchmark

    zip_path = make_encrypted_zip(tmp_path, PHISH_SAMPLES, "infected")
    with pytest.raises(BenchmarkError):
        run_benchmark(zip_path, "phishing", password="wrong")


def test_benchmark_command_and_csv(tmp_path, capsys):
    from phishscan.cli import main

    zip_path = make_encrypted_zip(tmp_path, PHISH_SAMPLES, "infected")
    csv_path = os.path.join(tmp_path, "results.csv")
    assert main(["benchmark", zip_path, "--password", "infected", "--label", "phishing",
                 "--no-banner", "--csv", csv_path]) == 0
    assert "Detection rate" in capsys.readouterr().out
    with open(csv_path, encoding="utf-8") as f:
        assert len(f.readlines()) == 3   # header + 2 emails


def test_benchmark_limit_takes_the_same_random_sample_every_run(tmp_path):
    from phishscan.benchmark import run_benchmark

    folder = make_corpus(tmp_path, PHISH_SAMPLES + ["legit_github_notification.eml"])
    first, first_results = run_benchmark(str(folder), "phishing", limit=2)
    second, second_results = run_benchmark(str(folder), "phishing", limit=2)
    assert first["found"] == 3 and first["total"] == 2
    assert [r["name"] for r in first_results] == [r["name"] for r in second_results]


def test_benchmark_skips_emails_that_are_too_big(tmp_path, monkeypatch):
    import phishscan.benchmark as benchmark

    monkeypatch.setattr(benchmark, "MAX_EMAIL_SIZE", 10)   # pretend every email is "huge"
    zip_path = make_encrypted_zip(tmp_path, PHISH_SAMPLES, "infected")
    summary, results = benchmark.run_benchmark(zip_path, "phishing", password="infected")
    assert summary["errors"] == 2 and summary["analysed"] == 0
    assert "larger than 25 MB" in results[0]["error"]


# ------------------------------------------------- messy From headers (Phishing Pot)

def test_from_with_unquoted_comma_is_still_read():
    email = make_email("From: Microsoft account team ,_<no-reply@access-accsecurity.com>")
    assert email.sender["domain"] == "access-accsecurity.com"
    assert email.sender["name"].startswith("Microsoft account team")


def test_from_with_two_at_signs_is_still_read():
    email = make_email("From: LolaJack <lola@pot@gij.uk>")
    assert email.sender["domain"] == "gij.uk"


def test_from_with_no_address_is_still_reported_as_unreadable():
    email = make_email('From: "Facebook" <>')
    assert "Missing or unreadable From address" in titles(sender.run(email, DEFAULT_SETTINGS))


# ------------------------------------------------------- benchmark --ignore-filters

def test_benchmark_can_ignore_other_spam_filters(tmp_path):
    from phishscan.benchmark import run_benchmark

    raw = "From: Ann <ann@example.org>\nX-Forefront-Antispam-Report: SCL:9;CAT:HPHISH;SFV:SPM;\n\nHello"
    (tmp_path / "flagged.eml").write_text(raw)
    normal = run_benchmark(str(tmp_path), "phishing")[1][0]
    own = run_benchmark(str(tmp_path), "phishing", ignore_filters=True)[1][0]
    assert any("Microsoft 365" in reason for reason in normal["reasons"])
    assert not any("Microsoft 365" in reason for reason in own["reasons"])
    assert own["score"] < normal["score"]


# ------------------------------------- experiment 2: display name vs sender domain

NAME_MISMATCH = "Company-style name doesn't match the sender's domain"


def sender_titles(from_header):
    return titles(sender.run(make_email("From: " + from_header), DEFAULT_SETTINGS))


def test_unknown_company_name_from_unrelated_domain_is_flagged():
    # The real email the click-tracker rule cost us (Phishing Pot sample-324)
    assert NAME_MISMATCH in sender_titles("Moonpay Support Team <no-reply.kz@imprentayvinilos.com>")


def test_company_name_that_matches_its_domain_is_fine():
    assert NAME_MISMATCH not in sender_titles("Moonpay Support Team <help@mail.moonpay.com>")
    assert NAME_MISMATCH not in sender_titles("HDFC Bank Alerts <alerts@hdfcbank.net>")


def test_people_and_nameless_departments_are_not_flagged():
    assert NAME_MISMATCH not in sender_titles("Scott Duffy <no-reply@e.udemymail.com>")
    assert NAME_MISMATCH not in sender_titles("Support Team <help@example.org>")


def test_known_brand_is_reported_only_once():
    found = sender_titles("PayPal Support Team <a@unrelated.example>")
    assert "Display name claims to be Paypal" in found
    assert NAME_MISMATCH not in found


# ------------------------------- experiment 3: random-looking domains, trust words

def test_random_looking_domains_are_spotted():
    from phishscan.utils.randomness import looks_random

    assert looks_random("teretmoneyfic.zcabskst9.cn")
    assert looks_random("gojjvyaogmvjsg.com")
    assert looks_random("zcabskst-secure-login.com")   # adding real words doesn't hide it


def test_normal_domains_do_not_look_random():
    from phishscan.utils.randomness import looks_random

    for domain in ["hdfcbank.com", "e2.udemymail.com", "imprentayvinilos.com", "paypal.com", "203.0.113.5"]:
        assert looks_random(domain) == ""


def test_random_domain_and_trust_word_are_only_weak_clues():
    email = make_email("From: Ann <ann@zcabskst-secure.cn>", "See https://zcabskst9.cn/x and https://qwrtplkj.cn/y")
    found = sender.run(email, DEFAULT_SETTINGS) + links.run(email, DEFAULT_SETTINGS)
    weak = [f for f in found if "andom-looking" in f.title or "trust word" in f.title]
    assert [f.severity for f in weak] == [LOW, LOW, LOW]   # links are reported once


def test_official_domain_with_a_trust_word_is_fine():
    assert "Sender domain uses a trust word" not in sender_titles("Microsoft <a@microsoftonline.com>")


# ------------------------------------------- onmicrosoft.com is a real Microsoft domain

def test_onmicrosoft_is_not_called_a_lookalike():
    assert lookalike.check_host("contoso.onmicrosoft.com") is None
    assert lookalike.check_host("onmicrosoft.com") is None
    assert lookalike.check_host("0nmicr0s0ft.com") is not None          # this one IS fake
    assert lookalike.check_host("paypa1.onmicrosoft.com") is not None   # brand in the free part


def test_onmicrosoft_sender_is_a_medium_clue():
    findings = sender.run(make_email("From: Ann <ann@contoso.onmicrosoft.com>"), DEFAULT_SETTINGS)
    assert [f.severity for f in findings if "default Microsoft 365" in f.title] == [MEDIUM]
    assert "Lookalike sender domain" not in titles(findings)


# ------------------------------------------------- experiment 4: free cloud hosting

HOSTING = "Link to a page on free cloud hosting"


def test_link_to_free_hosting_is_one_medium_clue():
    email = make_email("From: Ann <ann@example.org>",
                       "https://pay-now.web.app/x and https://storage.googleapis.com/bucket/a.html")
    found = [f for f in links.run(email, DEFAULT_SETTINGS) if f.title == HOSTING]
    assert [f.severity for f in found] == [MEDIUM]   # reported once, not once per link


def test_normal_google_links_are_not_free_hosting():
    email = make_email("From: Ann <ann@example.org>", "https://www.google.com/x https://fonts.googleapis.com/y")
    assert HOSTING not in titles(links.run(email, DEFAULT_SETTINGS))


# ------------------------------------------------ experiment 5: Japanese phishing

FOREIGN = "Japanese email from another country's domain"


def japanese_headers(name, address, subject):
    """Real mail apps encode non-English header text as =?utf-8?b?...?="""
    def encode(text):
        return Header(text, "utf-8").encode()
    return f"From: {encode(name)} <{address}>\nSubject: {encode(subject)}"


def japanese_titles(name, address, subject):
    return titles(sender.run(make_email(japanese_headers(name, address, subject)), DEFAULT_SETTINGS))


def test_japanese_company_name_from_chinese_domain_is_suspicious():
    # Shape of the missed emails: real company name, throwaway .cn domain, passing DMARC
    from phishscan.analyzer import analyze_bytes

    raw = (japanese_headers("ヨドバシ・ドット・コム", "info.abc@service.example.cn", "「お客様情報」変更依頼受付のご連絡")
           + "\nAuthentication-Results: mx.example; spf=pass; dkim=pass header.d=service.example.cn; dmarc=pass\n\nHello")
    result = analyze_bytes(raw.encode("utf-8"))
    assert "Display name claims to be Yodobashi" in titles(result["findings"])
    assert FOREIGN in titles(result["findings"])
    assert result["verdict"] == "SUSPICIOUS"


def test_real_japanese_companies_are_fine():
    ok = ["Sender identity is consistent"]
    assert japanese_titles("ヨドバシ・ドット・コム", "info@mail.yodobashi.com", "ご注文ありがとうございます") == ok
    assert japanese_titles("e-Tax(国税電子申告・納税システム)", "info@e-tax.nta.go.jp", "メッセージのお知らせ") == ok


def test_language_clue_needs_japanese_text_and_a_foreign_country():
    assert FOREIGN in japanese_titles("Ann", "a@shop.cn", "お荷物のお知らせ")
    assert FOREIGN not in japanese_titles("Ann", "a@shop.com", "お荷物のお知らせ")   # .com is used everywhere
    assert FOREIGN not in japanese_titles("Ann", "a@shop.cn", "订单通知")              # Chinese from China is normal
    assert FOREIGN not in japanese_titles("Ann", "a@shop.cn", "Your order")


def test_known_brand_and_japanese_name_are_not_counted_twice():
    found = japanese_titles("Apple e-Tax", "a@service.example.cn", "Hello")
    assert len([t for t in found if t.startswith("Display name claims")]) == 1
