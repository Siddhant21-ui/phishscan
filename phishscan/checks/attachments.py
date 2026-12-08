"""
Station 6 - what's inside the box?

We only look at names and types. Attachments are never opened or run.
"""

from phishscan.models import HIGH, INFO, MEDIUM, OK, Finding

CATEGORY = "attachments"

EXECUTABLE = ["exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf",
              "ps1", "hta", "msi", "jar", "lnk", "dll", "cpl", "reg"]
MACRO_OFFICE = ["docm", "xlsm", "pptm", "dotm", "xlam", "xlsb"]
HTML = ["html", "htm", "shtml", "xhtml", "svg"]     # fake login pages that open in your browser
DISK_IMAGE = ["iso", "img", "vhd", "vhdx"]          # used to sneak past Windows security warnings
ARCHIVE = ["zip", "rar", "7z", "gz", "tar", "cab"]
DOCUMENT = ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "csv"]

DANGEROUS = EXECUTABLE + MACRO_OFFICE + HTML + DISK_IMAGE

# Invisible "right-to-left" characters. They can make "invoice‮fdp.exe"
# DISPLAY as "invoiceexe.pdf".
DIRECTION_CHARACTERS = ["‪", "‫", "‬", "‭", "‮",
                        "⁦", "⁧", "⁨", "⁩"]


def run(email, settings):
    if not email.attachments:
        return [Finding(CATEGORY, "No attachments", OK)]

    findings = []
    for attachment in email.attachments:
        name = attachment["filename"]
        facts = f"{name} ({attachment['content_type']}, {attachment['size']} bytes)"

        # "Invoice.pdf.html" -> parts ["invoice", "pdf", "html"]
        parts = name.lower().split(".")
        extension = parts[-1] if len(parts) > 1 else ""
        previous_extension = parts[-2] if len(parts) > 2 else ""

        has_direction_trick = False
        for character in DIRECTION_CHARACTERS:
            if character in name:
                has_direction_trick = True

        if has_direction_trick:
            findings.append(Finding(CATEGORY, "Filename uses right-to-left trick", HIGH,
                                    f"Hidden characters change how the name displays: {facts}"))
        elif previous_extension in DOCUMENT and extension in DANGEROUS:
            findings.append(Finding(CATEGORY, "Double extension", HIGH,
                                    f"Looks like a .{previous_extension} but is really .{extension}: {facts}"))
        elif extension in EXECUTABLE:
            findings.append(Finding(CATEGORY, "Executable or script attachment", HIGH, facts))
        elif extension in MACRO_OFFICE:
            findings.append(Finding(CATEGORY, "Macro-enabled Office document", HIGH, facts))
        elif extension in HTML:
            findings.append(Finding(CATEGORY, "HTML attachment", HIGH,
                                    f"Often a fake login page that runs locally: {facts}"))
        elif extension in DISK_IMAGE:
            findings.append(Finding(CATEGORY, "Disk image attachment", HIGH, facts))
        elif extension in ARCHIVE:
            findings.append(Finding(CATEGORY, "Archive attachment", MEDIUM, f"Contents not inspected in v1.0: {facts}"))
        else:
            findings.append(Finding(CATEGORY, "Attachment", INFO, facts))
    return findings
