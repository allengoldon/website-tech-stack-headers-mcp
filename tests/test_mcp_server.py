"""Unit tests for Hosted HTTP and Stdio JSON-RPC 2.0 MCP Server."""

from __future__ import annotations

import io
import json
import sys
import threading
import unittest
import urllib.request
from pathlib import Path
from typing import Dict, List, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.fetcher import SafePublicFetcher, ValidatedTarget
from src.mcp_server import TechStackMcpServer, make_mcp_http_server


def _mock_dns(host: str, port: int) -> List[str]:
    return ["93.184.216.34"]


def _mock_transport(
    target: ValidatedTarget, max_bytes: int, timeout: float, ua: str
) -> Tuple[int, Dict[str, str], List[str], bytes, bool]:
    if target.path_and_query == "/llms.txt":
        return 200, {"content-type": "text/plain"}, [], b"# Docs", False
    if target.path_and_query == "/.well-known/mcp":
        return 200, {"content-type": "application/json"}, [], b'{"mcp":true}', False
    if target.path_and_query == "/robots.txt":
        return 200, {"content-type": "text/plain"}, [], b"User-agent: *\nAllow: /\n", False
    if target.path_and_query == "/sitemap.xml":
        return 404, {"content-type": "text/plain"}, [], b"", False
    return (
        200,
        {
            "content-type": "text/html",
            "server": "nginx/1.24.0",
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "x-content-type-options": "nosniff",
        },
        [],
        b"<html><head><title>MCP Test</title></head><body><main><h1>OK</h1></main></body></html>",
        False,
    )


class TestMcpServer(unittest.TestCase):
    def setUp(self) -> None:
        self.fetcher = SafePublicFetcher(dns_resolver=_mock_dns, transport=_mock_transport)
        self.server = TechStackMcpServer(fetcher=self.fetcher)

    def test_stdio_initialize_tools_and_resources(self) -> None:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "list_tech_signatures", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "fingerprint_websites", "arguments": {"urls": ["https://example.com/"], "checkTls": False}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "audit_security_headers", "arguments": {"url": "https://example.com/", "checkTls": False}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "check_ai_agent_readiness", "arguments": {"url": "https://example.com/"}}},
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "get_tech_stack_audit_brief", "arguments": {"urls": ["https://example.com/"]}}},
            {"jsonrpc": "2.0", "id": 9, "method": "resources/list"},
            {"jsonrpc": "2.0", "id": 10, "method": "resources/read", "params": {"uri": "tech-stack-mcp://pricing"}},
        ]
        in_stream = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        out_stream = io.StringIO()
        self.server.serve_stdio(in_stream=in_stream, out_stream=out_stream)

        responses = [json.loads(line) for line in out_stream.getvalue().strip().splitlines()]
        self.assertEqual(len(responses), 10)  # notification yields no response
        by_id = {r["id"]: r["result"] for r in responses}
        self.assertEqual(by_id[1]["serverInfo"]["name"], "website-tech-stack-headers-mcp")
        self.assertEqual(len(by_id[3]["tools"]), 5)
        self.assertGreaterEqual(by_id[4]["structuredContent"]["totalTechnologies"], 70)
        self.assertEqual(by_id[5]["structuredContent"]["items"][0]["status"], "ok")
        self.assertIn("securityGrade", by_id[6]["structuredContent"])
        self.assertTrue(by_id[7]["structuredContent"]["aiReadiness"]["wellKnownMcpPresent"])
        self.assertIn("# TECH_STACK_AUDIT_BRIEF", by_id[8]["content"][0]["text"])
        self.assertEqual(len(by_id[9]["resources"]), 2)
        self.assertIn("actor-start", by_id[10]["contents"][0]["text"])

    def test_hosted_http_mcp_endpoints(self) -> None:
        httpd = make_mcp_http_server(host="127.0.0.1", port=0, fetcher=self.fetcher)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")

            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/mcp",
                data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(len(body["result"]["tools"]), 5)
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
