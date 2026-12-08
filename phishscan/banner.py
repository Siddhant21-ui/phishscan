"""The startup banner - like nuclei and other security CLI tools show."""

from rich.text import Text

from phishscan import __version__

LOGO = r"""
         __   _     __
   ___  / /  (_)__ / /  ___ _______ ____
  / _ \/ _ \/ (_-</ _ \(_-</ __/ _ `/ _ \
 / .__/_//_/_/___/_//_/___/\__/\_,_/_//_/
/_/
"""


def print_banner(console):
    console.print(Text(LOGO, style="cyan"), end="")
    console.print(Text(f"      offline phishing triage for .eml files        v{__version__}", style="dim"))
    console.print()
