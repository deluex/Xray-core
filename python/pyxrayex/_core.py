"""ctypes bindings for the bundled Xray-core shared library."""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import signal
import sys
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Union

ConfigInput = Union[str, bytes, Mapping[str, Any], os.PathLike]

_LIBRARY_NAMES = ("xray.dll", "libxray.dll", "libxray.so", "libxray.dylib")


class XrayError(RuntimeError):
    """Raised when the embedded Xray-core reports an error."""


class XrayAlreadyRunning(XrayError):
    """Raised when start() is called while another instance is running."""


_lib = None
_lib_lock = threading.Lock()
_state_lock = threading.RLock()


def _library_path() -> Path:
    override = os.environ.get("PYXRAYEX_LIBRARY")
    if override:
        path = Path(override).expanduser().resolve()
        if not path.exists():
            raise XrayError(f"PYXRAYEX_LIBRARY does not exist: {path}")
        return path

    native_dir = Path(__file__).resolve().parent
    for name in _LIBRARY_NAMES:
        candidate = native_dir / name
        if candidate.exists():
            return candidate
    raise XrayError(
        "bundled Xray shared library not found in "
        f"{native_dir}; rebuild the wheel or set PYXRAYEX_LIBRARY"
    )


def _load_library():
    global _lib
    with _lib_lock:
        if _lib is not None:
            return _lib

        path = _library_path()
        if os.name == "nt":
            # Make sibling runtime DLLs (if any) resolvable.
            add_dll_directory = getattr(os, "add_dll_directory", None)
            if add_dll_directory is not None:
                add_dll_directory(str(path.parent))

        lib = ctypes.CDLL(str(path))
        lib.XrayStartJSON.argtypes = [ctypes.c_char_p]
        lib.XrayStartJSON.restype = ctypes.c_void_p
        lib.XrayStop.argtypes = []
        lib.XrayStop.restype = ctypes.c_void_p
        lib.XrayIsRunning.argtypes = []
        lib.XrayIsRunning.restype = ctypes.c_int
        lib.XrayVersion.argtypes = []
        lib.XrayVersion.restype = ctypes.c_void_p
        lib.XrayFreeString.argtypes = [ctypes.c_void_p]
        lib.XrayFreeString.restype = None
        _lib = lib
        return _lib


def _take_error(pointer: int | None) -> str | None:
    if not pointer:
        return None
    try:
        return ctypes.string_at(pointer).decode("utf-8", "replace")
    finally:
        _load_library().XrayFreeString(pointer)


def _config_text(config: ConfigInput) -> str:
    if isinstance(config, Mapping):
        return json.dumps(config, ensure_ascii=False)
    if isinstance(config, bytes):
        return config.decode("utf-8")
    if isinstance(config, str):
        stripped = config.lstrip()
        if stripped.startswith(("{", "[", "//", "/*")):
            return config
        path = Path(config).expanduser()
        if path.is_file():
            return path.read_text(encoding="utf-8")
        raise FileNotFoundError(f"config file not found: {path}")
    if isinstance(config, os.PathLike):
        return Path(config).read_text(encoding="utf-8")
    raise TypeError(
        "config must be a mapping, JSON/JSONC string, bytes, or path-like object"
    )


def _apply_asset_dir(asset_dir: str | os.PathLike | None) -> None:
    if asset_dir is not None:
        os.environ["xray.location.asset"] = str(Path(asset_dir).expanduser().resolve())
        return

    if os.environ.get("xray.location.asset"):
        return

    # Geodata ships next to the wheel (release zip) rather than inside it.
    # Look in the working directory and next to the entry script.
    candidates = [Path.cwd(), Path(sys.argv[0]).resolve().parent]
    for directory in candidates:
        if (directory / "geoip.dat").exists() or (directory / "geosite.dat").exists():
            os.environ["xray.location.asset"] = str(directory)
            return


class Xray:
    """An embedded Xray-core instance.

    Only one instance may run inside a process at a time. Stop the current
    instance before starting another one.
    """

    def __init__(
        self,
        config: ConfigInput,
        *,
        asset_dir: str | os.PathLike | None = None,
    ) -> None:
        self._config = _config_text(config)
        self._asset_dir = asset_dir
        self._running = False

    def start(self) -> "Xray":
        with _state_lock:
            lib = _load_library()
            if self._running or lib.XrayIsRunning():
                raise XrayAlreadyRunning("an Xray instance is already running")

            _apply_asset_dir(self._asset_dir)
            error = _take_error(lib.XrayStartJSON(self._config.encode("utf-8")))
            if error:
                raise XrayError(error)
            self._running = True
            return self

    def stop(self) -> None:
        with _state_lock:
            lib = _load_library()
            if not self._running:
                if lib.XrayIsRunning():
                    raise XrayError(
                        "another Xray instance is running; stop it through its owner"
                    )
                return
            try:
                error = _take_error(lib.XrayStop())
            finally:
                self._running = False
            if error:
                raise XrayError(error)

    @property
    def is_running(self) -> bool:
        with _state_lock:
            return bool(_load_library().XrayIsRunning())

    def __enter__(self) -> "Xray":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()


def version() -> str:
    """Return the embedded Xray-core version statement."""
    with _state_lock:
        return _take_error(_load_library().XrayVersion()) or ""


def is_running() -> bool:
    """Return whether an Xray instance is running in this process."""
    with _state_lock:
        return bool(_load_library().XrayIsRunning())


def _config_from_argv(argv: list[str] | None = None) -> ConfigInput:
    parser = argparse.ArgumentParser(
        prog=Path(sys.argv[0]).name or "xray",
        description="Run Xray-core inside this Python process.",
    )
    parser.add_argument(
        "config_pos",
        nargs="?",
        default=None,
        help="config file (JSON/JSONC)",
    )
    parser.add_argument(
        "-c",
        "-config",
        "--config",
        dest="config",
        default=None,
        help="config file (JSON/JSONC)",
    )
    args, _ = parser.parse_known_args(sys.argv[1:] if argv is None else argv)
    return args.config or args.config_pos or "config.json"


def start(
    config: ConfigInput | None = None,
    *,
    asset_dir: str | os.PathLike | None = None,
    block: bool = True,
) -> Xray:
    """Start Xray like `xray -c config.json`.

    When config is None, the config path comes from sys.argv
    (-c/--config or a positional argument, default config.json).
    By default this blocks until Ctrl+C / SIGTERM, then stops cleanly.
    Pass block=False to return immediately with the running Xray object.
    """
    if config is None:
        config = _config_from_argv()
    print(version(), flush=True)
    xray = Xray(config, asset_dir=asset_dir).start()
    if not block:
        return xray

    stopped = threading.Event()

    def handle_signal(signum, _frame) -> None:
        stopped.set()

    previous = {}
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            previous[sig] = signal.signal(sig, handle_signal)
        except (ValueError, OSError):
            pass

    try:
        while not stopped.wait(1.0):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        for sig, handler in previous.items():
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError):
                pass
        xray.stop()
    return xray
