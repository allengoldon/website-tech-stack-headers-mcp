"""Hosted HTTP and JSON-RPC 2.0 stdio MCP Server for Website Tech Stack & Security Headers."""

from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, IO, List, Mapping, Optional

from src import __version__
from src.engine import run_audit_sync
from src.fetcher import SafePublicFetcher
from src.models import AuditConfig, parse_optional_budget_usd
from src.signatures import get_signature_catalog_summary

MCP_PROTOCOL_VERSION: str = "2024-11-05"
SERVER_NAME: str = "website-tech-stack-headers-mcp"
PACKAGE_ROOT: Path = Path(__file__).resolve().parent.parent


def _load_pricing_plan() -> Dict[str, Any]:
    plan_path = PACKAGE_ROOT / ".actor" / "pay_per_event_plan.json"
    if plan_path.is_file():
        return json.loads(plan_path.read_text(encoding="utf-8"))
    return {"pricingModel": "PAY_PER_EVENT", "events": []}


TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "fingerprint_websites",
        "description": (
            "Fingerprint 120+ web technologies (frameworks, CMS, CDN/WAF, payments, analytics, auth) "
            "and audit CSP/HSTS security headers (A+-F), TLS certificates, AI-agent readiness "
            "(/llms.txt, /robots.txt AI bots, /.well-known/mcp, Schema.org JSON-LD), and technical SEO "
            "for one or more public HTTPS/HTTP websites."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "urls": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Public HTTPS or HTTP URLs to fingerprint (SSRF protected).",
                },
                "checkSecurityHeaders": {"type": "boolean", "default": True},
                "checkTls": {"type": "boolean", "default": True},
                "checkAiReadiness": {"type": "boolean", "default": True},
                "checkSeo": {"type": "boolean", "default": True},
                "includeRawHeaders": {"type": "boolean", "default": False},
                "timeoutSeconds": {"type": "number", "default": 12},
                "maxBudgetUsd": {"type": "number"},
            },
            "required": ["urls"],
        },
    },
    {
        "name": "audit_security_headers",
        "description": (
            "Grade HTTP security headers (HSTS, CSP directives, X-Frame-Options, "
            "X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP/CORP, Set-Cookie flags) "
            "from A+ to F and inspect TLS certificates for a single public URL."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Public HTTPS/HTTP URL to audit.",
                },
                "checkTls": {"type": "boolean", "default": True},
                "includeRawHeaders": {"type": "boolean", "default": False},
                "timeoutSeconds": {"type": "number", "default": 12},
            },
            "required": ["url"],
        },
    },
    {
        "name": "check_ai_agent_readiness",
        "description": (
            "Inspect AI-agent readiness signals (/llms.txt, /llms-full.txt, /.well-known/mcp, "
            "/robots.txt AI bot policies, Schema.org JSON-LD, semantic landmarks) for a public URL."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Public HTTPS/HTTP URL to inspect.",
                },
                "timeoutSeconds": {"type": "number", "default": 12},
            },
            "required": ["url"],
        },
    },
    {
        "name": "get_tech_stack_audit_brief",
        "description": (
            "Generate TECH_STACK_AUDIT_BRIEF.md executive Markdown summary covering detected web "
            "technologies, CSP/HSTS A+-F security grades, AI readiness, and remediation actions."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "urls": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "timeoutSeconds": {"type": "number", "default": 12},
            },
            "required": ["urls"],
        },
    },
    {
        "name": "list_tech_signatures",
        "description": (
            "List all 120+ supported web technology fingerprint signatures grouped by category "
            "(Frontend, CSS/UI, CMS/SSG, Backend/Servers, CDN/WAF, Payments, Analytics, Auth, Bot/Widgets)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]

RESOURCE_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "uri": "tech-stack-mcp://catalog",
        "name": "Supported Technology Signatures Catalog",
        "description": "Complete catalog of 120+ deterministic HTTP/HTML/script/cookie fingerprints.",
        "mimeType": "application/json",
    },
    {
        "uri": "tech-stack-mcp://pricing",
        "name": "Pay-Per-Event Pricing Plan",
        "description": "Apify Pay-Per-Event (PPE) event rates and micro-USD pricing.",
        "mimeType": "application/json",
    },
]


class TechStackMcpServer:
    """Stateless JSON-RPC 2.0 MCP Server (stdio + Hosted HTTP)."""

    def __init__(self, fetcher: Optional[SafePublicFetcher] = None) -> None:
        self._fetcher = fetcher

    def _get_fetcher(self, timeout_seconds: float) -> SafePublicFetcher:
        if self._fetcher is not None:
            return self._fetcher
        clamped = max(3.0, min(30.0, float(timeout_seconds)))
        return SafePublicFetcher(timeout_seconds=clamped)

    @staticmethod
    def _result(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }

    def handle_message(self, message: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(message, Mapping) or message.get("jsonrpc") != "2.0":
            return self._error(None, -32600, "Invalid Request: expected JSON-RPC 2.0 object.")

        has_id = "id" in message
        req_id = message.get("id")
        method = message.get("method")
        params = message.get("params") if isinstance(message.get("params"), Mapping) else {}

        if not isinstance(method, str) or not method:
            return self._error(req_id, -32600, "Invalid Request: missing method string.")

        if not has_id or method.startswith("notifications/"):
            return None

        if method == "initialize":
            client_version = params.get("protocolVersion")
            negotiated = (
                client_version.strip()
                if isinstance(client_version, str) and client_version.strip()
                else MCP_PROTOCOL_VERSION
            )
            return self._result(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": __version__,
                    },
                },
            )

        if method == "ping":
            return self._result(req_id, {})

        if method == "tools/list":
            return self._result(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            return self._handle_tool_call(req_id, params)

        if method == "resources/list":
            return self._result(req_id, {"resources": RESOURCE_DEFINITIONS})

        if method == "resources/read":
            return self._handle_resource_read(req_id, params)

        return self._error(req_id, -32601, f"Method not found: {method!r}")

    def _handle_tool_call(
        self, req_id: Any, params: Mapping[str, Any]
    ) -> Dict[str, Any]:
        tool_name = str(params.get("name") or "").strip()
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, Mapping):
            return self._error(req_id, -32602, "Tool arguments must be a JSON object.")

        if tool_name == "list_tech_signatures":
            payload = get_signature_catalog_summary()
            return self._result(
                req_id,
                {
                    "isError": False,
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "structuredContent": payload,
                },
            )

        if tool_name == "fingerprint_websites":
            raw_urls = arguments.get("urls")
            if not isinstance(raw_urls, list) or not raw_urls or not all(
                isinstance(u, str) and u.strip() for u in raw_urls
            ):
                return self._result(
                    req_id,
                    {
                        "isError": True,
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(
                                    {"error": "Parameter 'urls' must be a non-empty array of public URLs."}
                                ),
                            }
                        ],
                    },
                )
            timeout = float(arguments.get("timeoutSeconds", 12))
            config = AuditConfig(
                urls=[u.strip() for u in raw_urls],
                check_security_headers=bool(arguments.get("checkSecurityHeaders", True)),
                check_tls=bool(arguments.get("checkTls", True)),
                check_ai_readiness=bool(arguments.get("checkAiReadiness", True)),
                check_seo=bool(arguments.get("checkSeo", True)),
                include_raw_headers=bool(arguments.get("includeRawHeaders", False)),
                timeout_seconds=max(3.0, min(30.0, timeout)),
                max_budget_usd=parse_optional_budget_usd(arguments.get("maxBudgetUsd")),
            )
            output = run_audit_sync(config, fetcher=self._get_fetcher(config.timeout_seconds))
            payload = {
                "summary": output.summary,
                "items": output.items,
                "briefMarkdown": output.report_markdown,
            }
            return self._result(
                req_id,
                {
                    "isError": False,
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "structuredContent": payload,
                },
            )

        if tool_name == "audit_security_headers":
            raw_url = arguments.get("url")
            if not isinstance(raw_url, str) or not raw_url.strip():
                return self._result(
                    req_id,
                    {
                        "isError": True,
                        "content": [{"type": "text", "text": json.dumps({"error": "Parameter 'url' is required."})}],
                    },
                )
            timeout = float(arguments.get("timeoutSeconds", 12))
            config = AuditConfig(
                urls=[raw_url.strip()],
                check_security_headers=True,
                check_tls=bool(arguments.get("checkTls", True)),
                check_ai_readiness=False,
                check_seo=False,
                include_raw_headers=bool(arguments.get("includeRawHeaders", False)),
                timeout_seconds=max(3.0, min(30.0, timeout)),
            )
            output = run_audit_sync(config, fetcher=self._get_fetcher(config.timeout_seconds))
            item = output.items[0] if output.items else {}
            payload = {
                "url": item.get("finalUrl") or raw_url,
                "status": item.get("status"),
                "httpStatusCode": item.get("httpStatusCode"),
                "securityGrade": item.get("securityGrade"),
                "securityScore": item.get("securityScore"),
                "security": item.get("security"),
                "error": item.get("error"),
            }
            if config.include_raw_headers and "rawHeaders" in item:
                payload["rawHeaders"] = item["rawHeaders"]
            return self._result(
                req_id,
                {
                    "isError": item.get("status") == "ssrf_blocked",
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "structuredContent": payload,
                },
            )

        if tool_name == "check_ai_agent_readiness":
            raw_url = arguments.get("url")
            if not isinstance(raw_url, str) or not raw_url.strip():
                return self._result(
                    req_id,
                    {
                        "isError": True,
                        "content": [{"type": "text", "text": json.dumps({"error": "Parameter 'url' is required."})}],
                    },
                )
            timeout = float(arguments.get("timeoutSeconds", 12))
            config = AuditConfig(
                urls=[raw_url.strip()],
                check_security_headers=False,
                check_tls=False,
                check_ai_readiness=True,
                check_seo=False,
                timeout_seconds=max(3.0, min(30.0, timeout)),
            )
            output = run_audit_sync(config, fetcher=self._get_fetcher(config.timeout_seconds))
            item = output.items[0] if output.items else {}
            payload = {
                "url": item.get("finalUrl") or raw_url,
                "status": item.get("status"),
                "aiReadinessScore": item.get("aiReadinessScore"),
                "aiReadiness": item.get("aiReadiness"),
                "error": item.get("error"),
            }
            return self._result(
                req_id,
                {
                    "isError": item.get("status") == "ssrf_blocked",
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                    "structuredContent": payload,
                },
            )

        if tool_name == "get_tech_stack_audit_brief":
            raw_urls = arguments.get("urls")
            if not isinstance(raw_urls, list) or not raw_urls or not all(
                isinstance(u, str) and u.strip() for u in raw_urls
            ):
                return self._result(
                    req_id,
                    {
                        "isError": True,
                        "content": [{"type": "text", "text": json.dumps({"error": "Parameter 'urls' must be a non-empty array."})}],
                    },
                )
            timeout = float(arguments.get("timeoutSeconds", 12))
            config = AuditConfig(
                urls=[u.strip() for u in raw_urls],
                timeout_seconds=max(3.0, min(30.0, timeout)),
            )
            output = run_audit_sync(config, fetcher=self._get_fetcher(config.timeout_seconds))
            return self._result(
                req_id,
                {
                    "isError": False,
                    "content": [{"type": "text", "text": output.report_markdown}],
                    "structuredContent": {
                        "summary": output.summary,
                        "markdownBrief": output.report_markdown,
                    },
                },
            )

        return self._error(req_id, -32602, f"Unknown tool: {tool_name!r}")

    def _handle_resource_read(
        self, req_id: Any, params: Mapping[str, Any]
    ) -> Dict[str, Any]:
        uri = str(params.get("uri") or "").strip()
        if uri == "tech-stack-mcp://catalog":
            text = json.dumps(get_signature_catalog_summary(), indent=2)
            return self._result(
                req_id,
                {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]},
            )
        if uri == "tech-stack-mcp://pricing":
            text = json.dumps(_load_pricing_plan(), indent=2)
            return self._result(
                req_id,
                {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]},
            )
        return self._error(req_id, -32602, f"Unknown resource URI: {uri!r}")

    def serve_stdio(
        self,
        in_stream: Optional[IO[str]] = None,
        out_stream: Optional[IO[str]] = None,
    ) -> None:
        reader = in_stream or sys.stdin
        writer = out_stream or sys.stdout

        for raw_line in reader:
            line = raw_line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except ValueError as exc:
                resp = self._error(None, -32700, f"Parse error: {exc}")
                writer.write(json.dumps(resp) + "\n")
                writer.flush()
                continue

            response = self.handle_message(parsed)
            if response is not None:
                writer.write(json.dumps(response) + "\n")
                writer.flush()


def make_mcp_http_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    fetcher: Optional[SafePublicFetcher] = None,
) -> ThreadingHTTPServer:
    """Create a Hosted/Streamable JSON-RPC 2.0 HTTP server wrapping TechStackMcpServer."""
    mcp = TechStackMcpServer(fetcher=fetcher)

    class _McpHttpHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if self.path in ("/", "/health", "/healthz"):
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "server": SERVER_NAME,
                        "version": __version__,
                        "mcpEndpoint": "/mcp",
                    },
                )
                return
            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path not in ("/mcp", "/"):
                self._send_json(404, {"error": "Not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length"})
                return
            if length <= 0 or length > 1_048_576:
                self._send_json(400, {"error": "Invalid request body size"})
                return
            raw = self.rfile.read(length)
            try:
                req_obj = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"Parse error: {exc}"},
                    },
                )
                return
            resp = mcp.handle_message(req_obj)
            if resp is None:
                self.send_response(204)
                self.end_headers()
                return
            self._send_json(200, resp)

    return ThreadingHTTPServer((host, port), _McpHttpHandler)


def run_mcp_stdio(fetcher: Optional[SafePublicFetcher] = None) -> int:
    TechStackMcpServer(fetcher=fetcher).serve_stdio()
    return 0


def run_mcp_http(
    host: str = "127.0.0.1",
    port: int = 8080,
    fetcher: Optional[SafePublicFetcher] = None,
) -> int:
    httpd = make_mcp_http_server(host=host, port=port, fetcher=fetcher)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
