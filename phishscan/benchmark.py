"""
Benchmark: an exam for PhishScan.

You give it a collection of emails whose answer you ALREADY know
(all phishing, or all legitimate). PhishScan analyses each one, and the
benchmark compares its verdicts with your answer key:

    phishing collection  -> detection rate      (how many did we catch?)
    legit collection     -> false-positive rate (how many did we wrongly flag?)

Safety: emails can be read straight from a zip file (even a password-protected
one) WITHOUT extracting them. They are read into memory as text and never
written to disk, so there's nothing to double-click and nothing for antivirus
to quarantine.
"""

import csv
import os

import pyzipper  # reads normal zips AND AES-encrypted ones (Python's zipfile can't)
from rich.table import Table
from rich.text import Text

from phishscan.analyzer import analyze_bytes
from phishscan.models import HIGH, MEDIUM
from phishscan.report import ACCENT, VERDICT_STYLES, make_safe
from phishscan.scoring import LIKELY_SAFE

PHISHING = "phishing"
LEGIT = "legit"


class BenchmarkError(Exception):
    """A problem with the input (bad path, wrong password...), shown to the user as a message."""


# ------------------------------------------------------------ loading emails

def emails_in_folder(folder):
    """All .eml files in a folder and its sub-folders, as (name, bytes) pairs."""
    emails = []
    for current_folder, sub_folders, files in os.walk(folder):
        for name in sorted(files):
            if name.lower().endswith(".eml"):
                path = os.path.join(current_folder, name)
                with open(path, "rb") as f:
                    emails.append((os.path.relpath(path, folder), f.read()))
    return emails


def emails_in_zip(zip_path, password=None):
    """
    All .eml files inside a zip, as (name, bytes) pairs.
    They are read into memory only - nothing is extracted to disk.
    """
    emails = []
    try:
        with pyzipper.AESZipFile(zip_path) as archive:
            if password:
                archive.setpassword(password.encode())
            for name in sorted(archive.namelist()):
                if name.lower().endswith(".eml"):
                    emails.append((name, archive.read(name)))
    except RuntimeError as error:
        # pyzipper raises RuntimeError for a missing or wrong password
        raise BenchmarkError(f"Could not open {zip_path}: {error}. Check --password.")
    except pyzipper.BadZipFile:
        raise BenchmarkError(f"{zip_path} is not a valid zip file.")
    return emails


def load_emails(source, password=None):
    if os.path.isdir(source):
        return emails_in_folder(source)
    if os.path.isfile(source) and source.lower().endswith(".zip"):
        return emails_in_zip(source, password)
    raise BenchmarkError(f"{source} is not a folder or a .zip file.")


# ------------------------------------------------------------ running the exam

def top_reasons(findings):
    """The HIGH and MEDIUM finding titles - the main reasons behind a verdict."""
    reasons = []
    for finding in findings:
        if finding.severity in (HIGH, MEDIUM):
            reasons.append(finding.title)
    return reasons[:3]


def run_benchmark(source, label, password=None):
    """
    Returns (summary, results).
    results is a list with one dictionary per email.
    """
    if label not in (PHISHING, LEGIT):
        raise BenchmarkError("label must be 'phishing' or 'legit'")

    emails = load_emails(source, password)
    if not emails:
        raise BenchmarkError(f"No .eml files found in {source}.")

    results = []
    for name, data in emails:
        try:
            result = analyze_bytes(data, source=name)
        except Exception as error:  # one broken email must not stop the whole exam
            results.append({"name": name, "error": f"{type(error).__name__}: {error}"})
            continue

        flagged = result["verdict"] != LIKELY_SAFE      # Suspicious or Malicious
        if label == PHISHING:
            correct = flagged          # phishing should be flagged
        else:
            correct = not flagged      # legit should NOT be flagged

        results.append({
            "name": name,
            "verdict": result["verdict"],
            "score": result["risk_score"],
            "flagged": flagged,
            "correct": correct,
            "reasons": top_reasons(result["findings"]),
            "error": None,
        })

    analysed = [r for r in results if r["error"] is None]
    flagged_count = len([r for r in analysed if r["flagged"]])
    correct_count = len([r for r in analysed if r["correct"]])
    rate = flagged_count / len(analysed) if analysed else 0.0

    summary = {
        "label": label,
        "total": len(results),
        "analysed": len(analysed),
        "errors": len(results) - len(analysed),
        "flagged": flagged_count,
        "correct": correct_count,
        "wrong": len(analysed) - correct_count,
        # For phishing this is the detection rate; for legit it's the false-positive rate.
        "rate": rate,
    }
    return summary, results


# ------------------------------------------------------------ showing results

def print_benchmark(summary, results, console, show_wrong=20):
    label = summary["label"]
    console.print(Text(f"Benchmark: {summary['total']} emails labelled '{label}'", style="bold " + ACCENT))
    console.print()

    if label == PHISHING:
        console.print(Text(f"  Caught (Suspicious or Malicious): {summary['flagged']}"))
        console.print(Text(f"  Missed (Likely Safe):             {summary['wrong']}"))
        line = Text("  Detection rate:                   ")
        line.append(f"{summary['rate']:.1%}", style="bold")
    else:
        console.print(Text(f"  Correctly Likely Safe:  {summary['correct']}"))
        console.print(Text(f"  Wrongly flagged:        {summary['flagged']}"))
        line = Text("  False-positive rate:    ")
        line.append(f"{summary['rate']:.1%}", style="bold")
    console.print(line)
    if summary["errors"]:
        console.print(Text(f"  Could not be analysed:  {summary['errors']}", style="yellow"))

    wrong = [r for r in results if r["error"] is None and not r["correct"]]
    if wrong:
        title = "Missed emails" if label == PHISHING else "Wrongly flagged emails"
        console.print()
        console.print(Text(f"{title} (look at these to improve the checks):", style="bold " + ACCENT))
        table = Table.grid(padding=(0, 2))
        table.add_column()                  # name
        table.add_column(justify="right")   # score
        table.add_column()                  # verdict
        table.add_column()                  # reasons
        for r in wrong[:show_wrong]:
            reasons = ", ".join(r["reasons"]) if r["reasons"] else "no high/medium findings"
            table.add_row(Text(make_safe(r["name"])), Text(str(r["score"])),
                          Text(r["verdict"], style=VERDICT_STYLES[r["verdict"]]), Text(reasons, style="dim"))
        console.print(table)
        if len(wrong) > show_wrong:
            console.print(Text(f"... and {len(wrong) - show_wrong} more (use --csv to see all)", style="dim"))

    errors = [r for r in results if r["error"]]
    for r in errors[:5]:
        console.print(Text(f"  [error] {make_safe(r['name'])}: {r['error']}", style="yellow"))


def save_csv(results, path):
    """One row per email - handy for Excel or for comparing two benchmark runs."""
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["email", "verdict", "score", "flagged", "correct", "reasons", "error"])
        for r in results:
            if r["error"]:
                writer.writerow([r["name"], "", "", "", "", "", r["error"]])
            else:
                writer.writerow([r["name"], r["verdict"], r["score"], r["flagged"], r["correct"],
                                 "; ".join(r["reasons"]), ""])
