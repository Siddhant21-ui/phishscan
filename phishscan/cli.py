"""
The command-line entry point:

    phishscan                          (interactive: menus for file, framework and output)
    phishscan analyze suspicious.eml
    phishscan analyze suspicious.eml -o report.pdf
    phishscan analyze suspicious.eml --framework mitre -o attack_report.pdf
    phishscan analyze suspicious.eml -f json
    phishscan benchmark corpus/malspam.zip --password <pw> --label phishing

Where things are printed (same idea as nuclei):
  * stdout  -> the report itself
  * stderr  -> the banner and status messages ("Report saved to ...")
So `phishscan analyze x.eml -f json > out.json` gives a clean JSON file.
"""

import argparse
import os
import sys

from rich.console import Console
from rich.text import Text

from phishscan import __version__
from phishscan.analyzer import analyze_file
from phishscan.banner import print_banner
from phishscan.benchmark import BenchmarkError, print_benchmark, run_benchmark, save_csv
from phishscan.interactive import choose_framework, run_wizard
from phishscan.pdf_report import save_pdf_report
from phishscan.report import ACCENT, json_report, markdown_report, print_terminal_report


def build_argument_parser():
    parser = argparse.ArgumentParser(prog="phishscan", description="Offline phishing triage for raw .eml files.")
    parser.add_argument("--version", action="version", version=f"phishscan v{__version__}")

    # No command at all (just "phishscan") starts interactive mode.
    commands = parser.add_subparsers(dest="command")

    analyze = commands.add_parser("analyze", help="analyse a raw .eml file")
    analyze.add_argument("file", help="path to the .eml file")
    analyze.add_argument("-f", "--format", choices=["terminal", "markdown", "json"], default="terminal",
                         help="what to print (default: terminal)")
    analyze.add_argument("-o", "--output",
                         help="also save the report: .pdf = PDF, .json = JSON, anything else = Markdown")
    analyze.add_argument("--framework", choices=["phin", "mitre"], default=None,
                         help="how to organise the report: phin = 8-step phishing triage guide, "
                              "mitre = MITRE ATT&CK. If left out, PhishScan asks you (or uses phin in scripts)")
    analyze.add_argument("-v", "--verbose", action="store_true", help="also show checks that passed")
    analyze.add_argument("--trusted-authserv-id", metavar="HOST",
                         help="only trust Authentication-Results written by this server, e.g. mx.google.com")
    analyze.add_argument("--no-banner", action="store_true", help="don't print the startup banner")
    analyze.add_argument("--no-color", action="store_true", help="turn off colours")

    bench = commands.add_parser("benchmark", help="test PhishScan on a labelled collection of emails")
    bench.add_argument("source", help="a folder of .eml files, or a .zip file (read without extracting)")
    bench.add_argument("--label", required=True, choices=["phishing", "legit"],
                       help="what ALL emails in the source really are (the answer key)")
    bench.add_argument("--password", help="password of the zip file, if it has one")
    bench.add_argument("--csv", metavar="FILE", help="also save one row per email to a CSV file")
    bench.add_argument("--show", type=int, default=20, help="how many wrong answers to list (default 20)")
    bench.add_argument("--limit", type=int, metavar="N",
                       help="only test a random sample of N emails (the same sample every run)")
    bench.add_argument("--ignore-filters", action="store_true",
                       help="skip Microsoft 365 / SpamAssassin verdicts, to measure PhishScan's own checks")
    bench.add_argument("--no-banner", action="store_true", help="don't print the startup banner")
    bench.add_argument("--no-color", action="store_true", help="turn off colours")
    return parser


def log(console, tag, message, tag_style):
    """Print a status line like  [INF] Report saved to report.pdf"""
    line = Text("[")
    line.append(tag, style=tag_style)
    line.append("] " + message)
    console.print(line)


def save_report(result, path, framework):
    """Pick the file format from the extension the user typed."""
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)

    if path.lower().endswith(".pdf"):
        save_pdf_report(result, path, framework)
        return

    if path.lower().endswith(".json"):
        text = json_report(result)
    else:
        text = markdown_report(result, framework)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def is_interactive():
    """True when a person is typing in a terminal (not a script or a pipe)."""
    return sys.stdin.isatty() and sys.stdout.isatty()


def run_analysis(choices, console, status):
    """Analyse one email and produce the report. `choices` is a dictionary of options."""
    if not os.path.isfile(choices["file"]):
        log(status, "ERR", f"File not found: {choices['file']}", "bold red")
        return 1

    settings = {"trusted_server": choices["trusted_server"]}
    try:
        result = analyze_file(choices["file"], settings)
    except OSError as error:
        log(status, "ERR", f"Could not read {choices['file']}: {error}", "bold red")
        return 1

    framework = choices["framework"]
    if choices["format"] == "terminal":
        print_terminal_report(result, console, verbose=choices["verbose"], framework=framework)
    elif choices["format"] == "markdown":
        print(markdown_report(result, framework))
    elif choices["output"] is None:
        print(json_report(result))   # JSON goes to stdout unless a file was chosen

    if choices["output"]:
        try:
            save_report(result, choices["output"], framework)
            log(status, "INF", f"Report saved to {os.path.abspath(choices['output'])}", ACCENT)
        except OSError as error:
            log(status, "ERR", f"Could not save report: {error}", "bold red")
            return 1
    return 0


def run_benchmark_command(args):
    console = Console(highlight=False, no_color=args.no_color)
    status = Console(stderr=True, highlight=False, no_color=args.no_color)
    if not args.no_banner:
        print_banner(status)
    try:
        summary, results = run_benchmark(args.source, args.label, args.password,
                                         limit=args.limit, status=status,
                                         ignore_filters=args.ignore_filters)
    except BenchmarkError as error:
        log(status, "ERR", str(error), "bold red")
        return 1
    print_benchmark(summary, results, console, show_wrong=args.show)
    if args.csv:
        save_csv(results, args.csv)
        log(status, "INF", f"Results saved to {os.path.abspath(args.csv)}", ACCENT)
    return 0


def main(argv=None):
    # Windows terminals sometimes can't print special characters unless we ask for UTF-8.
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except AttributeError:
        pass

    args = build_argument_parser().parse_args(argv)

    # ---- "phishscan" with no command: interactive mode (menus for everything)
    if args.command is None:
        console = Console(highlight=False)
        status = Console(stderr=True, highlight=False)
        print_banner(status)
        try:
            choices = run_wizard(console)
        except (KeyboardInterrupt, EOFError):
            log(status, "INF", "Cancelled.", ACCENT)
            return 1
        choices["verbose"] = False
        choices["trusted_server"] = None
        return run_analysis(choices, console, status)

    # ---- "phishscan benchmark source --label phishing|legit"
    if args.command == "benchmark":
        return run_benchmark_command(args)

    # ---- "phishscan analyze file.eml [flags]"
    console = Console(highlight=False, no_color=args.no_color)
    status = Console(stderr=True, highlight=False, no_color=args.no_color)
    if not args.no_banner:
        print_banner(status)

    framework = args.framework
    if framework is None:
        # Ask a person; scripts and JSON output get the default without a question.
        if is_interactive() and args.format == "terminal":
            try:
                framework = choose_framework(console)
            except (KeyboardInterrupt, EOFError):
                log(status, "INF", "Cancelled.", ACCENT)
                return 1
            console.print()
        else:
            framework = "phin"

    choices = {
        "file": args.file,
        "framework": framework,
        "format": args.format,
        "output": args.output,
        "verbose": args.verbose,
        "trusted_server": args.trusted_authserv_id,
    }
    return run_analysis(choices, console, status)


if __name__ == "__main__":
    sys.exit(main())
