"""
The inspection stations. Every check module has the same function:

    run(email, settings)  ->  list of Finding objects
"""

from phishscan.checks import attachments, auth, content, filters, links, route, sender
from phishscan.models import INFO, Finding

# (category, function) pairs, in the order they should run.
ALL_CHECKS = [
    ("sender", sender.run),
    ("auth", auth.run),
    ("route", route.run),
    ("filters", filters.run),
    ("links", links.run),
    ("attachments", attachments.run),
    ("content", content.run),
]


def run_all(email, settings):
    findings = []
    for category, check_function in ALL_CHECKS:
        if category in settings.get("skip_checks", []):
            continue
        try:
            findings.extend(check_function(email, settings))
        except Exception as error:
            # One broken station must not stop the others.
            findings.append(Finding(category, "Check could not run", INFO, f"{type(error).__name__}: {error}"))
    return findings
