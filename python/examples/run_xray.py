#!/usr/bin/env python3
"""Start Xray from config.json until Ctrl+C."""

import sys

import pyxrayex

if __name__ == "__main__":
    pyxrayex.start(sys.argv[1] if len(sys.argv) > 1 else "config.json")
