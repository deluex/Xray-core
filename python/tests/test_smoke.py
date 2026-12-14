#!/usr/bin/env python3
"""End-to-end smoke test for the embedded pyxrayex wheel.

Starts Xray in-process with an HTTP proxy inbound and a freedom outbound,
then fetches a local HTTP server through the proxy. No external network is
needed, so this also runs on the Windows CI runner.
"""

from __future__ import annotations

import http.client
import socket
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    import pyxrayex
except ModuleNotFoundError:
    # Running from the source tree without an installed wheel.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import pyxrayex


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 (stdlib naming)
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


class EmbeddedXrayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def _config(self, proxy_port: int) -> dict:
        return {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {
                    "tag": "http-in",
                    "listen": "127.0.0.1",
                    "port": proxy_port,
                    "protocol": "http",
                }
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        }

    def _fetch_through_proxy(self, proxy_port: int) -> tuple[int, bytes]:
        target = f"http://127.0.0.1:{self.server.server_port}/"
        conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=10)
        try:
            conn.request("GET", target)
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_start_proxy_stop_and_restart(self) -> None:
        self.assertIn("26.11.9", pyxrayex.version())
        self.assertFalse(pyxrayex.is_running())

        proxy_port = free_port()
        config = self._config(proxy_port)

        xray = pyxrayex.Xray(config)
        xray.start()
        try:
            self.assertTrue(xray.is_running)
            status, body = self._fetch_through_proxy(proxy_port)
            self.assertEqual(status, 200)
            self.assertEqual(body, b"ok")
        finally:
            xray.stop()

        self.assertFalse(pyxrayex.is_running())

        # A stopped instance must not block a fresh one.
        with pyxrayex.Xray(config):
            status, body = self._fetch_through_proxy(proxy_port)
        self.assertEqual(status, 200)
        self.assertEqual(body, b"ok")

    def test_invalid_config_raises(self) -> None:
        with self.assertRaises(pyxrayex.XrayError):
            pyxrayex.Xray({"inbounds": [{"protocol": "not-a-protocol"}]}).start()
        self.assertFalse(pyxrayex.is_running())


if __name__ == "__main__":
    unittest.main(verbosity=2)
