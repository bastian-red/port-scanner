#!/usr/bin/env python3
"""Backward-compatible entry point.

The CLI now lives in :mod:`scanner.cli` so it can back the ``port-scanner``
console script. This thin wrapper keeps the documented ``python main.py ...``
invocation working.
"""

from scanner.cli import main

if __name__ == "__main__":
    main()
