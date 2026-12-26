"""Tests for scripts/stamp.py using a local fake build-count server.

Run from the repository root:

    python3 -m unittest discover -s tests -t . -v
"""

from __future__ import annotations

import http.server
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from scripts import stamp

ROOT = Path(__file__).resolve().parent.parent


class FakeCountServer:
    """Tiny HTTP server recording requests and replying from a script."""

    def __init__(self, responses=None):
        self.requests: list[dict] = []
        self.responses = list(responses or [])
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802 (stdlib naming)
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                owner.requests.append(
                    {
                        "method": "POST",
                        "path": self.path,
                        "authorization": self.headers.get("Authorization"),
                    }
                )
                if owner.responses:
                    item = owner.responses.pop(0)
                else:
                    item = (201, "1")
                if item == "drop":
                    # Simulate the request being received but the response lost.
                    self.connection.close()
                    return
                status, body = item
                data = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, format, *args):  # noqa: A002
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def closed_url() -> str:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return f"http://127.0.0.1:{port}"


class StampTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.env_patch = mock.patch.dict(
            os.environ,
            {"BUILD_COUNT_TOKEN": "test-token", "BUILD_COUNT_URL": "http://127.0.0.1:1"},
            clear=False,
        )
        self.env_patch.start()
        os.environ.pop("GITHUB_ACTIONS", None)
        (self.root / "local.properties").write_text("", encoding="utf-8")

    def tearDown(self):
        self.env_patch.stop()
        self.tmp.cleanup()

    def state(self) -> tuple[int, int]:
        return stamp._load_state(self.root)

    def test_no_bump_uses_explicit_offline_pack_and_never_posts(self):
        with mock.patch.object(stamp, "_post_build", side_effect=AssertionError("must not POST")):
            result = stamp.stamp(self.root, bump=False, pack_value=7)
        self.assertEqual(result.pack, "7")
        self.assertEqual(len(result.version.split(".")), 5)
        self.assertEqual(result.version.split(".")[0:2], ["0", "1"])

    def test_pack_without_no_bump_is_rejected(self):
        with self.assertRaises(stamp.BuildCountError):
            stamp.stamp(self.root, bump=True, pack_value=3)

    def test_posts_once_and_stores_service_total(self):
        with FakeCountServer([(201, "42\n")]) as server:
            os.environ["BUILD_COUNT_URL"] = server.url
            self.assertEqual(stamp.report_build(self.root), "42")
            self.assertEqual(len(server.requests), 1)
            req = server.requests[0]
            self.assertEqual(req["path"], "/projects/fisa/modules/web/builds")
            self.assertEqual(req["authorization"], "Bearer test-token")
        self.assertEqual(self.state(), (42, 0))

    def test_network_failure_defers_locally_and_replays_next_time(self):
        os.environ["BUILD_COUNT_URL"] = closed_url()
        self.assertEqual(stamp.report_build(self.root), "1")
        self.assertEqual(self.state(), (0, 1))

        with FakeCountServer([(201, "1"), (201, "2")]) as server:
            os.environ["BUILD_COUNT_URL"] = server.url
            self.assertEqual(stamp.report_build(self.root), "2")
            self.assertEqual(len(server.requests), 2)
        self.assertEqual(self.state(), (2, 0))

    def test_replay_failure_keeps_pending_plus_current_build(self):
        stamp._write_state(self.root, 10, 2)
        os.environ["BUILD_COUNT_URL"] = closed_url()
        self.assertEqual(stamp.report_build(self.root), "13")
        self.assertEqual(self.state(), (10, 3))

    def test_http_error_fails_without_touching_state(self):
        with FakeCountServer([(500, "boom")]) as server:
            os.environ["BUILD_COUNT_URL"] = server.url
            with self.assertRaises(stamp.BuildCountError) as ctx:
                stamp.report_build(self.root)
            self.assertIn("HTTP 500", str(ctx.exception))
            self.assertIn("boom", str(ctx.exception))
        self.assertEqual(self.state(), (0, 0))

    def test_missing_token_fails(self):
        os.environ.pop("BUILD_COUNT_TOKEN", None)
        with FakeCountServer() as server:
            os.environ["BUILD_COUNT_URL"] = server.url
            with self.assertRaises(stamp.BuildCountError) as ctx:
                stamp.report_build(self.root)
            self.assertIn("BUILD_COUNT_TOKEN", str(ctx.exception))
            self.assertEqual(server.requests, [])

    def test_ci_never_defers_network_failures(self):
        os.environ["GITHUB_ACTIONS"] = "true"
        os.environ["BUILD_COUNT_URL"] = closed_url()
        with self.assertRaises(stamp.BuildCountError):
            stamp.report_build(self.root)
        self.assertFalse(stamp._state_path(self.root).exists())

    def test_lost_response_is_fatal_not_deferred(self):
        with FakeCountServer(["drop"]) as server:
            os.environ["BUILD_COUNT_URL"] = server.url
            with self.assertRaises(stamp.LostResponse) as ctx:
                stamp.report_build(self.root)
            self.assertIn("GET", str(ctx.exception))
        self.assertFalse(stamp._state_path(self.root).exists())

    def test_non_numeric_response_is_rejected(self):
        with FakeCountServer([(201, "not-a-number")]) as server:
            os.environ["BUILD_COUNT_URL"] = server.url
            with self.assertRaises(stamp.BuildCountError):
                stamp.report_build(self.root)

    def test_local_properties_fallback_does_not_override_env(self):
        (self.root / "local.properties").write_text(
            "BUILD_COUNT_URL=https://example.invalid/base/\nBUILD_COUNT_TOKEN=local-token\n",
            encoding="utf-8",
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(stamp.setting(self.root, "BUILD_COUNT_TOKEN"), "local-token")
            self.assertEqual(stamp.module_endpoint(self.root), "https://example.invalid/base/projects/fisa/modules/web")
            os.environ["BUILD_COUNT_TOKEN"] = "env-token"
            self.assertEqual(stamp.setting(self.root, "BUILD_COUNT_TOKEN"), "env-token")

    def test_stamp_uses_single_base_and_five_fields(self):
        result = stamp.Stamp("0.1", "12", "34", "abcdef12")
        self.assertEqual(result.version, "0.1.12.34.abcdef12")
        self.assertEqual(
            stamp.Stamp("1.2", "3", "4", "deadbeef").version,
            "1.2.3.4.deadbeef",
        )


if __name__ == "__main__":
    unittest.main()
