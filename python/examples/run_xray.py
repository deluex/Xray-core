#!/usr/bin/env python3
r"""Run the embedded Xray-core from a JSON/JSONC config.

Usage:
    python run_xray.py config.json
    python run_xray.py config.json --asset-dir D:\xray-data

Put geoip.dat / geosite.dat next to this script, in the working directory,
or pass --asset-dir. Press Ctrl+C to stop.
"""

from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
from pathlib import Path

from pyxrayex import Xray, XrayError, version


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Xray-core inside this Python process."
    )
    parser.add_argument(
        "config",
        nargs="?",
        default="config.json",
        help="path to a JSON/JSONC config (default: config.json)",
    )
    parser.add_argument(
        "--asset-dir",
        type=Path,
        default=None,
        help="directory containing geoip.dat and geosite.dat",
    )
    return parser.parse_args()


def pick_asset_dir(explicit: Path | None) -> Path | None:
    if explicit is not None:
        return explicit.expanduser().resolve()
    script_dir = Path(__file__).resolve().parent
    if (script_dir / "geoip.dat").exists() or (script_dir / "geosite.dat").exists():
        return script_dir
    return None


def main() -> int:
    args = parse_args()
    config_path = Path(args.config).expanduser().resolve()
    if not config_path.is_file():
        print(f"config not found: {config_path}", file=sys.stderr)
        return 2

    asset_dir = pick_asset_dir(args.asset_dir)
    stop = threading.Event()

    def request_stop(signum, _frame) -> None:
        print(f"\nreceived signal {signum}, stopping...", file=sys.stderr)
        stop.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, request_stop)
        except (ValueError, OSError):
            pass

    xray = Xray(config_path, asset_dir=asset_dir)
    try:
        xray.start()
    except XrayError as error:
        print(f"failed to start Xray:\n{error}", file=sys.stderr)
        return 1

    print(version(), flush=True)
    print(f"started (pid={os.getpid()}), press Ctrl+C to stop", flush=True)
    print(f"config: {config_path}", flush=True)
    if asset_dir is not None:
        print(f"assets: {asset_dir}", flush=True)

    try:
        while not stop.wait(1.0):
            pass
    finally:
        try:
            xray.stop()
        except XrayError as error:
            print(f"error while stopping: {error}", file=sys.stderr)
            return 1
        print("Xray stopped", flush=True)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
