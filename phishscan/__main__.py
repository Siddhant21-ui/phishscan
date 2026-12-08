"""Allows `python -m phishscan ...`."""

import sys

from .cli import main

sys.exit(main())
