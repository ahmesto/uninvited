"""The Live page (/live) is compressed, and the old dashboard script keeps its speed rules."""
import unittest
from pathlib import Path

from tests.test_hardening import make_client

PAGE = (Path(__file__).resolve().parent.parent / "static" / "index.html").read_text(encoding="utf-8")


class ServerSpeed(unittest.TestCase):
    def test_gzip_etag_and_headers(self):
        client, _, _ = make_client()
        with client:
            # /live is a shell page now (pages_live.py): built per visitor from cached reads, kept a minute.
            plain = client.get("/live", headers={"Accept-Encoding": "identity"})
            self.assertEqual(plain.status_code, 200)
            self.assertNotIn("content-encoding", plain.headers)
            self.assertEqual(plain.headers["cache-control"], "private, max-age=60")
            gz = client.get("/live", headers={"Accept-Encoding": "gzip"})
            self.assertEqual(gz.headers.get("content-encoding"), "gzip")
            self.assertEqual(client.head("/live").status_code, 200)
            for path in ("/api/screen", "/api/funnel"):
                self.assertEqual(client.get(path).headers.get("cache-control"), "no-store", path)
            with client.websocket_connect("/ws") as ws:
                self.assertEqual(ws.receive_json()["type"], "init")


class PageScript(unittest.TestCase):
    def test_script_rules_present(self):
        for needle in ("function collapseRows", "visibilitychange", "aria-current", "role=\"status\"",
                       "prefers-reduced-motion: reduce", "Math.pow(2, attempt)"):
            self.assertIn(needle, PAGE)


if __name__ == "__main__":
    unittest.main()
