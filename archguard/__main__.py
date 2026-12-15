"""Allow running the CLI as ``python -m archguard``."""

import sys

from archguard.cli import main

if __name__ == "__main__":
    sys.exit(main())
