"""
The shared data model - the "standard plate" we designed together.

Every check returns a list of Finding objects. Because every Finding has the
same four fields, scoring.py and report.py can handle them all the same way,
no matter which check created them.
"""

from dataclasses import dataclass

# ---------------------------------------------------------------- severities
# How bad a finding is, from best to worst.
OK = "OK"          # the check passed
INFO = "INFO"      # a neutral fact worth showing (worth 0 points)
LOW = "LOW"
MEDIUM = "MEDIUM"
HIGH = "HIGH"

# The position in this list tells us how bad a severity is (0 = best).
SEVERITY_ORDER = [OK, INFO, LOW, MEDIUM, HIGH]


# ---------------------------------------------------------------- categories
# Category key -> heading shown in the report.
# The order here is the order of the report: it follows an analyst's triage
# order (outside of the parcel first, the contents last).
CATEGORIES = {
    "sender": "Sender identity",
    "auth": "Authentication (SPF / DKIM / DMARC)",
    "route": "Delivery path",
    "filters": "Mail filter verdicts",
    "links": "Links",
    "attachments": "Attachments",
    "content": "Content",
}

# ------------------------------------------------------------------ settings
# Options that change how the checks behave. The CLI fills these in.
DEFAULT_SETTINGS = {
    # Only trust Authentication-Results headers written by this server,
    # e.g. "mx.google.com". If None, we trust the topmost header.
    "trusted_server": None,
}


# ------------------------------------------------------------------- finding
# @dataclass writes the boring __init__ method for us, so we can create a
# finding like this:  Finding("sender", "Reply-To mismatch", HIGH, "...")
@dataclass
class Finding:
    category: str       # a key from CATEGORIES -> which heading it goes under
    title: str          # short name of the problem, e.g. "Reply-To mismatch"
    severity: str       # OK / INFO / LOW / MEDIUM / HIGH -> icon AND points
    evidence: str = ""  # the raw facts only - never the conclusion

    def to_dict(self):
        return {
            "category": self.category,
            "title": self.title,
            "severity": self.severity,
            "evidence": self.evidence,
        }


def severity_rank(finding):
    """Turn a finding's severity into a number so findings can be sorted."""
    return SEVERITY_ORDER.index(finding.severity)
