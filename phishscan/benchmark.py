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
to quarantine. Emails are read ONE AT A TIME, so even a 1 GB collection
needs very little memory, and anything over 25 MB is skipped.
"""

import csv
import os
import random

import pyzipper  # reads normal zips AND AES-encrypted ones (Python's zipfile can't)
from rich.table import Table
from rich.text import Text

from phishscan.analyzer import analyze_bytes
from phishscan.models import DEFAULT_SETTINGS, HIGH, MEDIUM
from phishscan.report import ACCENT, VERDICT_STYLES, make_safe
from phishscan.scoring import LIKELY_SAFE

PHISHING = "phishing"
LEGIT = "legit"


class BenchmarkError(Exception):
    """A problem with the input (bad path, wrong password...), shown to the user as a message."""


# ------------------------------------------------------------ finding emails
#
# A collection can hold thousands of emails (Phishing Pot is about 1 GB).
# So we never load them all at once: first we make a LIST OF NAMES, then
# read + analyse + forget one email at a time. Memory use stays small,
# no matter how big the collection is.

MAX_EMAIL_SIZE = 25 * 1024 * 1024   # skip anything bigger than 25 MB (real emails are far smaller)
SAMPLE_SEED = 42                    # same seed = same random sample every run (repeatable exam)
PROGRESS_EVERY = 250                # print a progress line every N emails


def eml_paths_in_folder(folder):
    """Paths of all .eml files in a folder and its sub-folders."""
    paths = []
    for current_folder, sub_folders, files in os.walk(folder):
        for name in files:
            if name.lower().endswith(".eml"):
                paths.append(os.path.join(current_folder, name))
    return sorted(paths)


def open_zip(zip_path, password=None):
    """Open a zip (normal or AES-encrypted) for reading. Nothing is extracted."""
    try:
        archive = pyzipper.AESZipFile(zip_path)
    except pyzipper.BadZipFile:
        raise BenchmarkError(f"{zip_path} is not a valid zip file.")
    if password:
        archive.setpassword(password.encode())
    return archive


def eml_names_in_zip(archive):
    names = []
    for name in archive.namelist():
        if name.lower().endswith(".eml"):
            names.append(name)
    return sorted(names)


def read_email(source, archive, name):
    """
    The raw bytes of ONE email, or None if it is too big to be a real email
    (a guard against zip bombs and huge junk files).
    """
    if archive is not None:
        if archive.getinfo(name).file_size > MAX_EMAIL_SIZE:
            return None
        try:
            return archive.read(name)       # read into memory only, never written to disk
        except RuntimeError as error:
            # pyzipper raises RuntimeError for a missing or wrong password
            raise BenchmarkError(f"Could not open {source}: {error}. Check --password.")

    if os.path.getsize(name) > MAX_EMAIL_SIZE:
        return None
    with open(name, "rb") as f:
        return f.read()


def display_name(source, archive, name):
    """Short name for the results: path inside the zip, or path inside the folder."""
    if archive is not None:
        return name
    return os.path.relpath(name, source)


# ------------------------------------------------------------ running the exam

def top_reasons(findings):
    """The HIGH and MEDIUM finding titles - the main reasons behind a verdict."""
    reasons = []
    for finding in findings:
        if finding.severity in (HIGH, MEDIUM):
            reasons.append(finding.title)
    return reasons[:3]


def check_one(data, name, label, settings=None):
    """Analyse one email and mark PhishScan's answer right or wrong."""
    try:
        result = analyze_bytes(data, source=name, settings=settings)
    except Exception as error:  # one broken email must not stop the whole exam
        return {"name": name, "error": f"{type(error).__name__}: {error}"}

    flagged = result["verdict"] != LIKELY_SAFE      # Suspicious or Malicious
    if label == PHISHING:
        correct = flagged          # phishing should be flagged
    else:
        correct = not flagged      # legit should NOT be flagged

    # Keep only a small summary - not the whole result - so memory stays low.
    return {
        "name": name,
        "verdict": result["verdict"],
        "score": result["risk_score"],
        "flagged": flagged,
        "correct": correct,
        "reasons": top_reasons(result["findings"]),
        "error": None,
    }


def run_benchmark(source, label, password=None, limit=None, status=None, ignore_filters=False):
    """
    Returns (summary, results). results has one small dictionary per email.

    limit  - only test a random sample of this many emails (same sample every run)
    status - a rich Console to print progress lines on (optional)
    ignore_filters - skip the verdicts of other spam filters (Microsoft 365,
                     SpamAssassin), to measure what PhishScan finds by itself
    """
    settings = dict(DEFAULT_SETTINGS)
    if ignore_filters:
        settings["skip_checks"] = ["filters"]

    if label not in (PHISHING, LEGIT):
        raise BenchmarkError("label must be 'phishing' or 'legit'")

    archive = None
    if os.path.isdir(source):
        names = eml_paths_in_folder(source)
    elif os.path.isfile(source) and source.lower().endswith(".zip"):
        archive = open_zip(source, password)
        names = eml_names_in_zip(archive)
    else:
        raise BenchmarkError(f"{source} is not a folder or a .zip file.")

    if not names:
        if archive is not None:
            archive.close()
        raise BenchmarkError(f"No .eml files found in {source}.")

    found = len(names)
    if limit and limit < found:
        picker = random.Random(SAMPLE_SEED)
        names = sorted(picker.sample(names, limit))

    results = []
    try:
        for number, name in enumerate(names, start=1):
            short_name = display_name(source, archive, name)
            data = read_email(source, archive, name)
            if data is None:
                results.append({"name": short_name, "error": "skipped: larger than 25 MB"})
            else:
                results.append(check_one(data, short_name, label, settings))
            data = None   # forget this email before reading the next one

            if status is not None and number % PROGRESS_EVERY == 0:
                status.print(f"[INF] {number}/{len(names)} emails analysed...")
    finally:
        if archive is not None:
            archive.close()

    analysed = [r for r in results if r["error"] is None]
    flagged_count = len([r for r in analysed if r["flagged"]])
    correct_count = len([r for r in analysed if r["correct"]])
    rate = flagged_count / len(analysed) if analysed else 0.0

    summary = {
        "label": label,
        "ignore_filters": ignore_filters,
        "found": found,              # .eml files in the source
        "total": len(results),       # how many we tested (smaller if --limit was used)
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
    if summary["total"] < summary["found"]:
        console.print(Text(f"  Random sample of {summary['total']} out of {summary['found']} "
                           f"(seed {SAMPLE_SEED}, so the same sample every run)", style="dim"))
    if summary["ignore_filters"]:
        console.print(Text("  Ignoring Microsoft 365 / SpamAssassin verdicts (PhishScan's own checks only)", style="dim"))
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
