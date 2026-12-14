"""Run Xray-core inside the Python process.

The wheel bundles a native shared library built from Xray-core; ``Xray``
loads it with ctypes, so no separate ``xray.exe`` process is spawned.
"""

from ._core import (
    ConfigInput,
    Xray,
    XrayAlreadyRunning,
    XrayError,
    is_running,
    start,
    version,
)

__all__ = [
    "ConfigInput",
    "Xray",
    "XrayAlreadyRunning",
    "XrayError",
    "is_running",
    "start",
    "version",
]
__version__ = "26.11.9"
