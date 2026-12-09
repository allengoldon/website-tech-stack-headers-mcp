"""Unit tests for orchestration engine, PPE billing integration, and CLI."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.engine import run_audit_sync
from src.fetcher import SafePublicFetcher, ValidatedTarget
from src.main import run_cli
from src.models import AuditConfig


def _mock_dns(host: str, port: int) -> List[str]:
    return ["93.184.216.34"]


def _mock_transport(
    target: ValidatedTarget, max_bytes: int, timeout: float, ua: str
) -> Tuple[int, Dict[str, str], List[str], bytes, bool]:
    if target.path_and_query == "/llms.txt":
        return 200, {"content-type": "text/plain"}, [], b"# Example\n> Public docs", False
    if target.path_and_query == "/.well-known/mcp":
        return 200, {"content-type": "application/json"}, [], b'{"name":"demo-mcp"}', False
    if target.path_and_query == "/robots.txt":
        return 200, {"content-type": "text/plain"}, [], b"User-agent: *\nAllow: /\n", False
    if target.path_and_query == "/sitemap.xml":
        return 200, {"content-type": "application/xml"}, [], b"<urlset><url><loc>https://example.com/</loc></url></urlset>", False
    html = (
        "<!doctype html><html lang='en'><head><title>Example Site</title>"
        "<script src='https://js.stripe.com/v3/'></script></head>"
        "<body><main><h1>Hello</h1></main></body></html>"
    ).encode("utf-8")
    return (
        200,
        {
            "content-type": "text/html",
            "server": "cloudflare",
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "x-content-type-options": "nosniff",
        },
        [],
        html,
        False,
    )


class TestEngineAndCli(unittest.TestCase):
    def test_engine_runs_mixed_public_and_ssrf_urls(self) -> None:
        fetcher = SafePublicFetcher(dns_resolver=_mock_dns, transport=_mock_transport)
        cfg = AuditConfig(
            urls=["https://example.com/", "http://127.0.0.1/secret"],
            check_tls=False,
        )
        out = run_audit_sync(cfg, fetcher=fetcher)
        self.assertEqual(len(out.items), 2)
        self.assertEqual(out.items[0]["status"], "ok")
        self.assertGreaterEqual(out.items[0]["techCount"], 2)
        self.assertNotIn("None", out.items[0]["topTechnologies"])
        self.assertEqual(out.items[1]["status"], "ssrf_blocked")
        self.assertIn("# TECH_STACK_AUDIT_BRIEF", out.report_markdown)
        self.assertEqual(out.summary["ssrfBlockedCount"], 1)

    def test_cli_output_dir_writes_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            in_file = Path(tmp) / "input.json"
            in_file.write_text(json.dumps({"urls": ["http://127.0.0.1/"]}), encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = run_cli(["--input-file", str(in_file), "--output-dir", str(out_dir), "--no-tls", "--json"])
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["summary"]["ssrfBlockedCount"], 1)
            self.assertTrue((out_dir / "dataset.json").is_file())
            self.assertTrue((out_dir / "OUTPUT.json").is_file())
            self.assertTrue((out_dir / "TECH_STACK_AUDIT_BRIEF.md").is_file())


if __name__ == "__main__":
    unittest.main()
