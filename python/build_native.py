#!/usr/bin/env python3
"""Build the Xray-core c-shared library used by the pyxrayex wheel."""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGE_DIR = ROOT / "python" / "pyxrayex"
CSHARED_DIR = "./python/cshared"


def host_target() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    os_name = {"linux": "linux", "windows": "windows", "darwin": "darwin"}.get(system)
    arch = {
        "x86_64": "amd64",
        "amd64": "amd64",
        "aarch64": "arm64",
        "arm64": "arm64",
        "i386": "386",
        "i686": "386",
    }.get(machine, machine)
    if os_name is None:
        raise SystemExit(f"unsupported host platform: {system}/{machine}")
    return f"{os_name}-{arch}"


def parse_target(target: str) -> tuple[str, str]:
    try:
        goos, goarch = target.split("-", 1)
    except ValueError:
        raise SystemExit(f"invalid target {target!r}; expected e.g. windows-amd64")
    return goos, goarch


def find_go() -> str:
    go = os.environ.get("GO") or shutil.which("go")
    if go:
        return go
    local = Path("/usr/local/go/bin/go")
    if local.exists():
        return str(local)
    raise SystemExit("go toolchain not found; put it on PATH or set GO")


def git_describe() -> str:
    try:
        return subprocess.check_output(
            ["git", "describe", "--always", "--dirty"],
            cwd=ROOT,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return "dev"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default=host_target())
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args()

    goos, goarch = parse_target(args.target)
    if goos == "windows":
        default_name = "xray.dll"
    elif goos == "darwin":
        default_name = "libxray.dylib"
    else:
        default_name = "libxray.so"

    output = args.output or (PACKAGE_DIR / default_name)
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["CGO_ENABLED"] = "1"
    env["GOOS"] = goos
    env["GOARCH"] = goarch
    if goos == "windows" and not env.get("CC") and os.name != "nt":
        env["CC"] = "x86_64-w64-mingw32-gcc"

    build_tag = git_describe()
    ldflags = (
        "-X github.com/xtls/xray-core/python/cshared.buildTag="
        f"{build_tag} -s -w"
    )
    cmd = [
        find_go(),
        "build",
        "-buildmode=c-shared",
        "-trimpath",
        "-buildvcs=false",
        "-ldflags",
        ldflags,
        "-o",
        str(output),
        CSHARED_DIR,
    ]
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=ROOT, env=env, check=True)

    header = output.with_suffix(".h")
    if header.exists():
        header.unlink()

    print(f"built {output}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
