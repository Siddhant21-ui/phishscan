# PhishScan

**Offline phishing email triage for SOC analysts.** Give PhishScan a raw `.eml` file and it walks through an 8-step phishing triage method: it checks the sender, SPF/DKIM/DMARC, the delivery path, the mail provider's spam verdict, links, attachments and wording. It collects the indicators (IOCs), maps the evidence to **MITRE ATT&CK** techniques, checks escalation criteria, and gives you a risk score, a verdict and next steps, on screen or as a PDF report.

![Python](https://img.shields.io/badge/python-3.9%2B-blue) ![Tests](https://img.shields.io/badge/tests-75%20passing-brightgreen) ![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v20-red) ![License](https://img.shields.io/badge/license-MIT-lightgrey) ![Status](https://img.shields.io/badge/status-active%20development-orange)

![PhishScan terminal report](docs/screenshots/terminal-report-start.png)

---

## Why PhishScan?

Reported phishing emails pile up in every security team. Investigating each one by hand is slow and repetitive. The real evidence is hidden in technical headers, two analysts may check different things, and online checkers mean uploading private emails to someone else's website.

PhishScan does the first, repetitive part of the investigation in about a second, **in the same order an expert would**. It explains every finding in plain English, with the raw evidence underneath, and leaves the final decision to the analyst.

- **Fully offline.** The email never leaves your machine.
- **Never opens links or attachments.** It only reads them as text.
- **Follows a real triage method,** step by step.
- **Exports PDF reports** with an analyst sign-off section, ready for tickets.

> **SPF, DKIM and DMARC passing only proves *where* an email came from, not that the sender is trustworthy.** An attacker can register `paypa1-secure.com`, set it up properly, and pass all three checks. That's why PhishScan never relies on authentication alone.

---

## Features

| Check | What it catches |
|---|---|
| **Sender identity** | Lookalike and homoglyph domains (`paypa1.com`, `rnicrosoft.com`, Cyrillic letters), brand names in the display name, addresses hidden in display names, Reply-To / Return-Path mismatches |
| **Authentication** | SPF / DKIM / DMARC from the *trusted* `Authentication-Results` header only, DKIM alignment, **forged** lower headers |
| **Delivery path** | Reads the `Received` chain bottom-up to find the originating IP (IPv4 and IPv6, Gmail and Outlook formats) |
| **Mail filter verdict** | Microsoft 365's own verdict (SCL, SFV, CAT, delivered to Junk) and SpamAssassin headers |
| **Links** | Link text vs real destination, raw-IP links, URL shorteners, lookalike and punycode domains, `javascript:` / `data:` links |
| **Attachments** | Double extensions (`invoice.pdf.html`), executables, macro documents, HTML and ISO files, right-to-left filename tricks, **SHA-256 hashes** |
| **Content** | Urgency, credential requests, payment bait, generic greetings |

**Report frameworks:** 8-step phishing triage guide (default) · MITRE ATT&CK (`--framework mitre`)
**Report outputs:** terminal · PDF · Markdown · JSON
**Extras:** indicators (IOCs) list, L1 escalation checks, recommended actions per verdict, defanged URLs (`hxxp://evil[.]com`)

---

## Installation

```bash
git clone https://github.com/Siddhant21-ui/phishscan.git
cd phishscan
python -m venv .venv
.venv\Scripts\activate          # Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
pytest                          # all tests should pass
```

## Usage

### Interactive mode (easiest)

Just run `phishscan` with no arguments. It asks three questions and you answer with a number:

```
$ phishscan

Which email do you want to analyse?
  1. samples/legit_github_notification.eml
  2. samples/malicious_attachment.eml
  3. samples/phishing_lookalike.eml
  4. Type a path myself
Enter a number: 3

Which framework should the report follow?
  1. Phishing triage guide (8 steps)  - SOC triage order: reporter questions, 8 steps, escalation checks, analyst sign-off
  2. MITRE ATT&CK  - Attacker techniques by tactic, ATT&CK mitigations, what to hunt for after delivery
Enter a number: 2

What should PhishScan produce?
  1. Show the report in the terminal only
  2. Show it in the terminal and save a PDF report
  3. Show it in the terminal and save a Markdown report
  4. Save a JSON file only (for other tools / SIEMs)
Enter a number: 2
Save the report as (reports/phishing_lookalike_mitre.pdf):
```

`phishscan analyze mail.eml` without `--framework` asks only the framework question.

> **The framework changes how the report is organised, not how the email is analysed.** The same checks, score and verdict run every time, like a lab that runs the same blood tests and then writes the results up for a doctor or for an insurer. That keeps results consistent and comparable.

### Command-line flags (for scripts and automation)

Flags skip the menus, so PhishScan can run in scripts. When the output isn't a terminal (a pipe, a script, JSON), it never stops to ask and uses the triage guide by default.

```bash
phishscan analyze suspicious.eml                     # report in the terminal
phishscan analyze suspicious.eml -v                  # also show checks that passed
phishscan analyze suspicious.eml -o report.pdf       # also save a PDF report
phishscan analyze suspicious.eml -o report.md        # ...or Markdown
phishscan analyze suspicious.eml --framework mitre   # organise the report by MITRE ATT&CK
phishscan analyze suspicious.eml -f json > out.json  # JSON for scripts / SIEMs
phishscan analyze suspicious.eml --trusted-authserv-id mx.google.com
phishscan analyze suspicious.eml --no-banner
```

Try the included samples:

```bash
phishscan analyze samples/phishing_lookalike.eml          # MALICIOUS (100/100)
phishscan analyze samples/malicious_attachment.eml        # MALICIOUS (70/100)
phishscan analyze samples/legit_github_notification.eml   # LIKELY SAFE (0/100)
```

The banner and status messages go to **stderr** and the report goes to **stdout**, so redirected output (`> out.json`) is always clean.

### Getting a `.eml` file

- **Gmail:** open the email → ⋮ → *Show original* → *Download original*
- **Outlook (web / new Outlook):** open the email → ⋯ → *Save as* / *Download*
- **Thunderbird:** *File* → *Save As* → *File*

---

## Benchmark: measure how well it works

`phishscan benchmark` runs PhishScan over a whole collection of emails whose answer you already know, and scores the tool:

```bash
phishscan benchmark corpus/malspam.zip --password <pw> --label phishing   # detection rate
phishscan benchmark corpus/my-inbox/ --label legit                        # false-positive rate
phishscan benchmark corpus/malspam.zip --password <pw> --label phishing --csv results.csv
phishscan benchmark corpus/phishing_pot-main.zip --label phishing --limit 1000             # random sample of 1000
phishscan benchmark corpus/phishing_pot-main.zip --label phishing --ignore-filters         # PhishScan's own checks only
```

```
Benchmark: 3 emails labelled 'phishing'

  Caught (Suspicious or Malicious): 2
  Missed (Likely Safe):             1
  Detection rate:                   66.7%

Missed emails (look at these to improve the checks):
university_internship_scam.eml  20  LIKELY SAFE  Microsoft 365 flagged this email as spam
```

**Safe by design:** emails can be read straight out of a zip file, including password-protected (AES) zips, **without extracting them**. They're read into memory as text and never written to disk, so there's nothing to double-click and nothing for antivirus to quarantine. Emails are read **one at a time**, so even a 1 GB collection uses little memory, and anything over 25 MB is skipped as a zip-bomb guard. Keep sample collections zipped, in a folder outside the project.

Sources of labelled emails: [Phishing Pot](https://github.com/rf-peixoto/phishing_pot), [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/) (malspam), the Nazario phishing corpus, and your own exported inbox for legitimate mail. Old corpora (pre-2010) lack modern SPF/DKIM/DMARC headers and will inflate false positives.

## Triage method

Reports follow the step-by-step method from Phin Security's [*A Step-by-Step Guide to Analyze and Triage Reported Phishing Emails*](https://www.phinsecurity.com/blog/a-step-by-step-guide-to-analyze-and-triage-reported-phishing-emails):

| Section | Filled in by |
|---|---|
| Before you start: ask the reporter | Analyst (Yes/No checklist) |
| 1. Safely review the email | PhishScan (overview) + analyst checkbox |
| 2. Check the sender | `checks/sender.py` |
| 3. Review the message content | `checks/content.py` |
| 4. Analyze URLs | `checks/links.py` + analyst reputation lookups |
| 5. Analyze attachments | `checks/attachments.py` + SHA-256 hashes |
| 6. Review email headers | `checks/auth.py`, `checks/route.py`, `checks/filters.py` |
| 7. Review communication history | Analyst checklist |
| 8. Put the evidence together | `scoring.py` → Malicious / Suspicious / Likely Safe |

<details>
<summary>More screenshots</summary>

![Steps 3 to 7](docs/screenshots/terminal-report-steps.png)
![Verdict and indicators](docs/screenshots/terminal-report-verdict.png)

Sample PDF reports: [triage guide](docs/example_report.pdf) · [MITRE ATT&CK](docs/example_attack_report.pdf).

</details>

---

## MITRE ATT&CK mode

`--framework mitre` organises the same evidence by [MITRE ATT&CK](https://attack.mitre.org/techniques/T1566/) (Enterprise **v20**): tactic by tactic, in the order the attack unfolds, with the ATT&CK mitigations for what was found and what to hunt for after delivery.

| PhishScan finding | ATT&CK technique |
|---|---|
| Link text ≠ destination, raw-IP links, shorteners | T1566.002 Phishing: Spearphishing Link |
| Risky or disguised attachments | T1566.001 Phishing: Spearphishing Attachment |
| Credential request (+ bad link) | T1598 / T1598.003 Phishing for Information |
| Lookalike / punycode domains | T1583.001 Acquire Infrastructure: Domains |
| Brand in display name, lookalike sender | T1684.001 Social Engineering: Impersonation |
| Reply-To mismatch, forged auth header, DMARC fail | T1684.002 Social Engineering: Email Spoofing |
| `invoice.pdf.exe` / right-to-left filename | T1036.007 / T1036.002 Masquerading |
| HTML attachment | T1027.006 HTML Smuggling |
| Malicious link/file waiting for a click | T1204.001 / T1204.002 User Execution (*intended*, never claimed as observed) |

**Coverage of T1566 sub-techniques:** .001 Attachment: covered · .002 Link: covered · .003 via Service: N/A (not email) · .004 Voice / callback phishing: roadmap · thread hijacking: roadmap.

> In ATT&CK v20, Impersonation and Email Spoofing moved from T1656 and T1672 to **T1684.001** and **T1684.002**. PhishScan uses the current IDs.

## Scoring

| Severity | Points | Examples |
|---|---|---|
| HIGH | 30 | Lookalike domain, link text/destination mismatch, `.pdf.html` attachment, DMARC fail |
| MEDIUM | 15 | Reply-To mismatch, URL shortener, forged auth header, Microsoft spam verdict |
| LOW | 5 | Urgency wording, no DMARC policy, Return-Path differs |
| OK / INFO | 0 | Passed checks, neutral facts |

**≥ 60 → MALICIOUS · ≥ 30 → SUSPICIOUS · otherwise LIKELY SAFE** (capped at 100)

There's no official industry scoring table, so these weights follow one rule: **evidence that's hard to fake weighs more than evidence that's easy to fake.** A real company never sends from `paypa1.com`, but it might well write "act now". The verdict says *likely* safe because two triage steps (asking the reporter, and communication history) can only be done by a person.

---

## Architecture

```
phishscan/
├── cli.py            → the `phishscan analyze` command
├── interactive.py    → menus for interactive mode
├── benchmark.py      → score the tool on labelled email collections
├── parser.py         → opens the .eml and extracts headers, body, links, attachments
├── analyzer.py       → glue: parse → run checks → indicators → score
├── checks/           → one "inspection station" per topic
│   ├── sender.py   auth.py   route.py   filters.py
│   └── links.py    attachments.py      content.py
├── utils/
│   ├── domains.py    → hostname / URL helpers
│   ├── lookalike.py  → shared by sender.py and links.py
│   ├── japanese.py   → Japanese company names and language clues
│   └── randomness.py → does a domain look randomly generated?
├── models.py         → the Finding every check returns
├── scoring.py        → step 8: score, verdict, actions
├── triage.py         → the 8-step method and escalation checks
├── attack.py         → MITRE ATT&CK mapping, mitigations, coverage
├── report.py         → terminal / Markdown / JSON
├── pdf_report.py     → PDF (fpdf2)
└── banner.py         → startup banner
```

Every check returns findings in the same shape. A finding carries **evidence only, never a conclusion**. The verdict comes from `scoring.py`, looking at all findings together.

```python
Finding(category="sender", title="Reply-To mismatch", severity="HIGH",
        evidence="Replies go to recovery@gmail.com, not paypa1-secure.com")
```

### Security of the tool itself

Everything in a report comes from an attacker-controlled email, so PhishScan:
- never opens or runs attachments or links
- defangs URLs, domains and IPs
- escapes control characters and right-to-left marks, so headers can't inject terminal escape codes
- prints with `rich` Text objects, so `[bold]`-style text in an email can't restyle the output
- never suggests blocking free-mail domains like `gmail.com`

---

## Testing and real-world validation

**75 tests** cover the parser, every check, scoring, indicators, escalation logic, PDF output and three sample emails.

Tests written by the same person who wrote the code share the same blind spots, so PhishScan was also run against a **real phishing-awareness email delivered through Microsoft 365**. That run exposed bugs the tests had missed: Windows line endings in headers, IPv6 origin IPs in Microsoft's format, and Microsoft's own spam verdict being ignored. All three are now fixed and covered by regression tests.

It also showed an honest limitation. The email came from a properly configured domain the sender really owned, so DKIM and DMARC passed and the deception was entirely in the wording. PhishScan's rules are strongest against **impersonation**, and **scams sent from legitimate-looking domains** are the next thing on the roadmap.

> Real email samples are kept in `samples/real/`, which is git-ignored so private data never gets committed.

---

## Limitations

- Heuristic triage, not a guarantee. **An analyst must confirm every verdict.**
- Offline only for now: no domain age, IP reputation or VirusTotal lookups yet.
- Reads SPF/DKIM/DMARC verdicts from your mail server rather than re-verifying them via DNS.
- `Received` headers below your own mail server can be forged, so the originating IP is a strong hint, not proof.
- Lookalike detection only knows the brands in `utils/lookalike.py`. The display-name check works for any company, but only when the name contains a department-style word ("support", "team", "bank"...) and is written in Latin letters.
- Links that go through the **DMARC-verified sender's own click tracker** score LOW instead of HIGH (this removes newsletter false positives). An attacker who passes DMARC for their own domain and routes links through it gets the same discount; only domain age/reputation (online) can tell them apart.
- `.eml` only, no Outlook `.msg` yet.

## Roadmap

- [ ] Reward/job-scam lures, fee requests and brand claims in the email body
- [x] Detect links to free cloud hosting (`run.app`, Google Storage, `web.app`...)
- [ ] Detect abuse of other trusted services (Google Forms, file-sharing links)
- [ ] Ignore links inserted by the mail provider (e.g. Outlook's first-contact banner)
- [ ] `--online` mode: WHOIS domain age, IP reputation, VirusTotal URL/hash lookups
- [x] Benchmark command (detection rate and false-positive rate)
- [ ] Publish benchmark results on real phishing and inbox collections
- [x] MITRE ATT&CK mapping and report framework
- [ ] Callback phishing (T1566.004-style "call this number" lures)
- [ ] More IR report frameworks (e.g. NIST SP 800-61, SANS PICERL)
- [ ] Outlook `.msg` support and folder scanning

---

## Documentation

A full project report, written for both technical and non-technical readers, is in [`docs/PhishScan_Project_Report.docx`](docs/PhishScan_Project_Report.docx).

## License

[MIT](LICENSE). Built for learning and defensive use. Sample emails use reserved documentation IP ranges (`203.0.113.0/24`, `198.51.100.0/24`) and contain no live malicious content.
