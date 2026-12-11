"""
Interactive mode: instead of typing flags, the tool asks you questions.

    phishscan            (no arguments)  -> full menu: email file, framework, output
    phishscan analyze x.eml              -> only asks which framework (if you didn't pass --framework)

Every question has a numbered menu, so you just type a number and press Enter.
The flags (--framework, -o, -f) still exist for scripts and automation,
because a script scanning 500 emails can't answer menus.
"""

import os

from rich.prompt import IntPrompt, Prompt
from rich.text import Text

from phishscan.report import ACCENT, FRAMEWORK_MENU

# Folders we never search for .eml files
SKIP_FOLDERS = [".venv", "venv", ".git", "__pycache__", ".pytest_cache", "node_modules"]
MAX_FILES_SHOWN = 20

OUTPUT_MENU = [
    ("terminal", None, "Show the report in the terminal only"),
    ("terminal", ".pdf", "Show it in the terminal and save a PDF report"),
    ("terminal", ".md", "Show it in the terminal and save a Markdown report"),
    ("json", ".json", "Save a JSON file only (for other tools / SIEMs)"),
]


def show_menu(console, question, options):
    """
    Print a numbered menu and return the index the user picked (0-based).
    options = list of (title, description) pairs.
    """
    console.print()
    console.print(Text(question, style="bold " + ACCENT))
    number = 0
    for title, description in options:
        number += 1
        line = Text(f"  {number}. ")
        line.append(title, style="bold")
        if description:
            line.append("  - " + description, style="dim")
        console.print(line)

    choices = [str(n) for n in range(1, len(options) + 1)]
    picked = IntPrompt.ask("Enter a number", console=console, choices=choices, show_choices=False)
    return picked - 1


def choose_framework(console):
    options = [(name, description) for key, name, description in FRAMEWORK_MENU]
    index = show_menu(console, "Which framework should the report follow?", options)
    return FRAMEWORK_MENU[index][0]


def find_eml_files(start_folder="."):
    """All .eml files in this folder and its sub-folders (skipping .venv, .git, ...)."""
    found = []
    for folder, sub_folders, files in os.walk(start_folder):
        # Remove folders we don't want to search (changing the list in place tells os.walk to skip them)
        sub_folders[:] = [f for f in sub_folders if f not in SKIP_FOLDERS]
        for name in files:
            if name.lower().endswith(".eml"):
                found.append(os.path.normpath(os.path.join(folder, name)))
    found.sort()
    return found[:MAX_FILES_SHOWN]


def choose_email_file(console):
    files = find_eml_files()
    options = [(path, "") for path in files]
    options.append(("Type a path myself", ""))

    index = show_menu(console, "Which email do you want to analyse?", options)
    if index < len(files):
        return files[index]

    while True:
        path = Prompt.ask("Path to the .eml file", console=console).strip().strip('"')
        if os.path.isfile(path):
            return path
        console.print(Text(f"File not found: {path} - try again.", style="red"))


def choose_output(console, email_path, framework):
    """Returns (format, output_path). output_path is None when nothing is saved."""
    options = [(description, "") for fmt, extension, description in OUTPUT_MENU]
    index = show_menu(console, "What should PhishScan produce?", options)
    output_format, extension, description = OUTPUT_MENU[index]
    if extension is None:
        return output_format, None

    # Suggest a sensible file name, e.g. reports/phishing_lookalike_mitre.pdf
    email_name = os.path.splitext(os.path.basename(email_path))[0]
    suggested = os.path.join("reports", f"{email_name}_{framework}{extension}")
    console.print(Text("The report will be saved as: ", style="dim") + Text(suggested, style="bold"))
    answer = Prompt.ask("Press Enter to accept, or type a different file name",
                        console=console, default="", show_default=False).strip().strip('"')
    return output_format, pick_file_name(answer, suggested, extension)


def pick_file_name(answer, suggested, extension):
    """
    Turn what the user typed into a file name:
        ""  / "y" / "yes"  -> the suggested name
        "n" / "no"         -> None (don't save)
        "myreport"         -> "myreport.pdf" (the right extension is added)
    """
    if answer.lower() in ("", "y", "yes"):
        return suggested
    if answer.lower() in ("n", "no"):
        return None
    if not answer.lower().endswith(extension):
        answer = answer + extension
    return answer


def run_wizard(console):
    """Ask every question. Returns a dictionary of the choices."""
    console.print(Text("Interactive mode - answer the questions below (Ctrl+C to quit).", style="dim"))
    email_path = choose_email_file(console)
    framework = choose_framework(console)
    output_format, output_path = choose_output(console, email_path, framework)
    console.print()
    return {
        "file": email_path,
        "framework": framework,
        "format": output_format,
        "output": output_path,
    }
