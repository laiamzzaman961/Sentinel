"""Allow running the sentinel package as a module: python -m sentinel"""

import sys

from .validator import main

if __name__ == "__main__":
    sys.exit(main())