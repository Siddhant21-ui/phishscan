# 📧 PhishScan

**Offline phishing triage for raw `.eml` files.** Give it a reported email and it walks through a SOC analyst's 8-step triage method: sender, content, URLs, attachments, headers. It collects the indicators (IOCs), checks the escalation criteria, and produces a terminal report or a PDF triage report with an analyst sign-off box.

![PhishScan demo](docs/demo.svg)

> In the demo, **SPF and DKIM both pass and the email is still phishing.** Authentication only proves *where* an email came from, not that the sender can be trusted. Like a bouncer checking IDs, it confirms identity, not intent. PhishScan looks at everything else too.

---

## Features (v1.0, fully offline)

| Check | What it catches |
|---|---|
| **Sender identity** | Reply-To / Return-Path mismatches, brand names in the display name ("PayPal Support" sending from Gmail), email addresses hidden in display names, lookalike sender domains |
| **Authentication** | SPF / DKIM / DMARC results from the **trusted** `Authentication-Results` header only, DKIM alignment, and **forged** lower headers |
| **Delivery path** | Reads the `Received` chain bottom-up to find the originating IP |
| **Links** | Link text vs real destination (`paypal.com` → `203.0.113.45`), raw-IP links, URL shorteners, punycode and lookalike domains. URLs are **defanged** in the report |
| **Attachments** | Double extensions (`invoice.pdf.html`), executables, macro documents, HTML and ISO attachments, right-to-left filename tricks |
| **Content** | Urgency, credential requests, payment bait, generic greetings |

No API keys, no internet access, nothing to set up.

---

## Install

```bash
git clone https://github.com/<your-username>/phishscan.git
cd phishscan
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .
```

## Usage

```bash
phishscan analyze suspicious.eml                    # report in the terminal
phishscan analyze suspicious.eml -v                 # also show checks that passed
phishscan analyze suspicious.eml -o report.pdf      # also save a PDF report
phishscan analyze suspicious.eml -o report.md       # ...or Markdown
phishscan analyze suspicious.eml -f json > out.json # JSON (for scripts / SIEMs)
phishscan analyze suspicious.eml --trusted-authserv-id mx.google.com
phishscan analyze suspicious.eml --no-banner        # quiet startup
```

The banner and status messages go to **stderr** and the report goes to **stdout**, so redirecting output (`> out.json`) always gives a clean file.

Try the included samples:

```bash
phishscan analyze samples/phishing_lookalike.eml          # MALICIOUS (100)
phishscan analyze samples/malicious_attachment.eml        # MALICIOUS (70)
phishscan analyze samples/legit_github_notification.eml   # LIKELY SAFE (0)
```

See [`docs/example_report.pdf`](docs/example_report.pdf) for a saved PDF report.

### Getting a `.eml` file
- **Gmail:** open the email → ⋮ → *Show original* → *Download original*
- **Outlook (web):** open the email → ⋯ → *Download* (or *View* → *View message source*)
- **Thunderbird:** *File* → *Save As* → *File*

---

## Triage method

Reports follow the step-by-step method from Phin Security's guide, [*A Step-by-Step Guide to Analyze and Triage Reported Phishing Emails*](https://www.phinsecurity.com/blog/a-step-by-step-guide-to-analyze-and-triage-reported-phishing-emails):

| Section | Filled in by |
|---|---|
| Before you start: ask the reporter | Analyst (Yes/No checklist) |
| 1. Safely review the email | PhishScan (overview) + analyst checkbox |
| 2. Check the sender | `checks/sender.py` |
| 3. Review the message content | `checks/content.py` |
| 4. Analyze URLs | `checks/links.py` + analyst (reputation lookups) |
| 5. Analyze attachments | `checks/attachments.py` + SHA-256 hashes for lookups |
| 6. Review email headers | `checks/auth.py`, `checks/route.py` |
| 7. Review communication history | Analyst checklist |
| 8. Put the evidence together | `scoring.py` → Malicious / Suspicious / Likely safe |
| Escalation checks | `triage.py`: credentials entered, malware, BEC, multiple recipients, data exposure, unclear verdict |
| Indicators | Addresses, domains, IPs, URLs and file hashes, defanged. Free-mail domains like gmail.com are never suggested for blocking. |
| Recommended actions + analyst sign-off | Per verdict, plus a box for the analyst's final call |

## How it works

```
phishscan/
├── cli.py              → the `phishscan analyze` command
├── parser.py           → opens the .eml and lays everything out on the table
├── analyzer.py         → glue: parse → run checks → score
├── checks/             → one "inspection station" per topic
│   ├── sender.py
│   ├── auth.py
│   ├── route.py
│   ├── links.py
│   ├── attachments.py
│   └── content.py
├── utils/
│   ├── domains.py      → hostname / URL helpers
│   └── lookalike.py    → shared by sender.py AND links.py
├── models.py           → the Finding "plate" every check returns
├── scoring.py          → step 8: risk score + verdict + actions
├── triage.py           → the 8-step method, reporter questions, escalation checks
├── banner.py           → the startup banner
├── report.py           → terminal / Markdown / JSON report
└── pdf_report.py       → PDF report (fpdf2)
```

Every check returns a list of `Finding` objects with the same four fields:

```python
Finding(category="sender", title="Reply-To mismatch", severity="HIGH",
        evidence="Replies go to recovery@gmail.com, not paypa1-secure.com")
```

A finding holds **evidence only, never a conclusion**. One red flag proves nothing (plenty of real newsletters use a different Reply-To). The verdict comes from `scoring.py`, which looks at all the findings together.

### Scoring

| Severity | Points | Example |
|---|---|---|
| HIGH | 30 | Lookalike domain, link text/destination mismatch, `.pdf.html` attachment |
| MEDIUM | 15 | Reply-To mismatch, URL shortener, forged auth header |
| LOW | 5 | Urgency wording, DMARC `none`, Return-Path differs |
| OK / INFO | 0 | Passed checks and neutral facts |

**≥ 60 → MALICIOUS · ≥ 30 → SUSPICIOUS · otherwise LIKELY SAFE** (capped at 100)

It says *likely* safe because two parts of the triage (asking the reporter, and checking communication history) can only be done by a person.

There is no official industry scoring standard; every vendor uses its own. These weights follow one rule: **evidence that is hard to fake weighs more than evidence that is easy to fake.** A legitimate company never sends from `paypa1.com`, but it might well write "act now", so content checks carry the least weight.

### Security of the tool itself
Everything in the report comes from an attacker-controlled email, so PhishScan:
- never opens or runs attachments
- defangs URLs (`hxxp://evil[.]com`) so they can't be clicked by accident
- escapes control characters and right-to-left marks, so headers can't inject terminal escape codes
- prints with `rich` Text objects, so `[bold]`-style text in an email can't change the output's styling

---

## Limitations
- **Heuristic triage, not a guarantee.** Always confirm before acting.
- Reads SPF/DKIM/DMARC verdicts from your mail server; it doesn't re-verify them via DNS.
- `Received` headers below your own mail server can be forged, so the originating IP is a strong hint, not proof.
- The lookalike check only knows the brands in `utils/lookalike.py`. Add your own.
- Simplified domain handling (a short list of two-part endings like `co.uk` instead of the full Public Suffix List).

## Roadmap (v1.1+)
- [ ] `--online` mode: WHOIS domain age, IP geolocation and reputation, VirusTotal hash and URL lookups
- [ ] Re-verify DKIM signatures and SPF via DNS
- [ ] Inspect inside ZIP attachments
- [ ] Outlook `.msg` support
- [ ] Analyse a whole folder of emails at once

## Running the tests
```bash
pip install -e ".[dev]"
pytest
```

## Disclaimer
Built for learning and defensive use. The sample emails use reserved documentation IP ranges (`203.0.113.0/24`, `198.51.100.0/24`) and contain no live malicious content.
