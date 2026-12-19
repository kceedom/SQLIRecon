"""CLI-level scan tests against a loopback HTTP server (no external network)."""
from __future__ import annotations

import http.server
import json
import tempfile
import threading
import unittest
from pathlib import Path

from sqli_recon import cli


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"not found"
        self.send_response(404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def write_points(path: Path, urls: list[str], states: list[str] | None = None):
    """Write a points.jsonl + optional pre-seeded scan-results.jsonl."""
    out_dir = path.parent / "out"
    out_dir.mkdir(exist_ok=True)
    if states is not None:
        with open(out_dir / "scan-results.jsonl", "w", encoding="utf-8") as fh:
            for i, (u, st) in enumerate(zip(urls, states), 1):
                fh.write(json.dumps({
                    "point_id": f"pt_{i}", "request_id": f"req_{i}",
                    "position": "query", "param_path": "x", "state": st,
                    "detection": None, "dbms": None, "payload": None,
                    "evidence": [], "attempts": [], "ctx_prefix": None,
                    "ctx_quote": None,
                }) + "\n")
    with open(path, "w", encoding="utf-8") as fh:
        for i, u in enumerate(urls, 1):
            fh.write(json.dumps({
                "id": f"pt_{i}", "request_id": f"req_{i}", "origin": "observed",
                "position": "query", "param_path": "x", "original_value": "1",
                "tags": ["query"], "synthetic": False,
                "template": {"method": "GET", "url": u, "headers": [], "body": None},
            }) + "\n")
    return out_dir


class TestCliScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _url(self):
        return f"http://127.0.0.1:{self.port}/x?x={{{{PAYLOAD}}}}"

    def test_skip_status_404(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as td:
            td = Path(td)
            out = write_points(td / "points.jsonl", [self._url()])
            rc = cli.main(["scan", "--points", str(td / "points.jsonl"),
                           "--out-dir", str(out), "--no-oob",
                           "--skip-status", "404", "--baseline-samples", "1"])
            self.assertEqual(rc, 0)
            lines = [json.loads(l) for l in open(out / "scan-results.jsonl")]
            self.assertEqual(len(lines), 1)
            self.assertEqual(lines[0]["state"], "SKIPPED")

    def test_resume_skips_done_and_retries_error(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as td:
            td = Path(td)
            urls = [self._url(), self._url()]
            out = write_points(td / "points.jsonl", urls,
                               states=["CLEAN", "ERROR"])
            rc = cli.main(["scan", "--points", str(td / "points.jsonl"),
                           "--out-dir", str(out), "--no-oob", "--resume",
                           "--skip-status", "", "--baseline-samples", "1"])
            self.assertEqual(rc, 0)
            lines = [json.loads(l) for l in open(out / "scan-results.jsonl")]
            by_id = {d["point_id"]: d for d in lines}
            self.assertEqual(set(by_id), {"pt_1", "pt_2"})
            # pt_1 was already CLEAN -> kept; pt_2 was ERROR -> re-scanned
            self.assertEqual(by_id["pt_1"]["state"], "CLEAN")
            self.assertNotEqual(by_id["pt_2"]["state"], "ERROR")


if __name__ == "__main__":
    unittest.main()
