"""
The command-line entry point:

    phishscan analyze suspicious.eml
    phishscan analyze suspicious.eml -o report.pdf
    phishscan analyze suspicious.eml -f json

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
from phishscan.pdf_report import save_pdf_report
from phishscan.report import ACCENT, json_report, markdown_report, print_terminal_report


def build_argument_parser():
    parser = argparse.ArgumentParser(prog="phishscan", description="Offline phishing triage for raw .eml files.")
    parser.add_argument("--version", action="version", version=f"phishscan v{__version__}")

    commands = parser.add_subparsers(dest="command", required=True)

    analyze = commands.add_parser("analyze", help="analyse a raw .eml file")
    analyze.add_argument("file", help="path to the .eml file")
    analyze.add_argument("-f", "--format", choices=["terminal", "markdown", "json"], default="terminal",
                         help="what to print (default: terminal)")
    analyze.add_argument("-o", "--output",
                         help="also save the report: .pdf = PDF, .json = JSON, anything else = Markdown")
    analyze.add_argument("-v", "--verbose", action="store_true", help="also show checks that passed")
    analyze.add_argument("--trusted-authserv-id", metavar="HOST",
                         help="only trust Authentication-Results written by this server, e.g. mx.google.com")
    analyze.add_argument("--no-banner", action="store_true", help="don't print the startup banner")
    analyze.add_argument("--no-color", action="store_true", help="turn off colours")
    return parser


def log(console, tag, message, tag_style):
    """Print a status line like  [INF] Report saved to report.pdf"""
    line = Text("[")
    line.append(tag, style=tag_style)
    line.append("] " + message)
    console.print(line)


def save_report(result, path):
    """Pick the file format from the extension the user typed."""
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)

    if path.lower().endswith(".pdf"):
        save_pdf_report(result, path)
        return

    if path.lower().endswith(".json"):
        text = json_report(result)
    else:
        text = markdown_report(result)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def main(argv=None):
    # Windows terminals sometimes can't print special characters unless we ask for UTF-8.
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except AttributeError:
        pass

    args = build_argument_parser().parse_args(argv)
    console = Console(highlight=False, no_color=args.no_color)
    status = Console(stderr=True, highlight=False, no_color=args.no_color)

    if not args.no_banner:
        print_banner(status)

    if not os.path.isfile(args.file):
        log(status, "ERR", f"File not found: {args.file}", "bold red")
        return 1

    settings = {"trusted_server": args.trusted_authserv_id}
    try:
        result = analyze_file(args.file, settings)
    except OSError as error:
        log(status, "ERR", f"Could not read {args.file}: {error}", "bold red")
        return 1

    if args.format == "terminal":
        print_terminal_report(result, console, verbose=args.verbose)
    elif args.format == "markdown":
        print(markdown_report(result))
    else:
        print(json_report(result))

    if args.output:
        try:
            save_report(result, args.output)
            log(status, "INF", f"Report saved to {os.path.abspath(args.output)}", ACCENT)
        except OSError as error:
            log(status, "ERR", f"Could not save report: {error}", "bold red")
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
