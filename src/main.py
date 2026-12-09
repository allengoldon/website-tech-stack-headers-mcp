"""Unified Apify Actor (Batch + Standby) and local CLI / MCP entrypoint."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from src.billing import BillingLedger
from src.engine import AuditRunOutput, run_audit_async, run_audit_sync
from src.mcp_server import run_mcp_http, run_mcp_stdio
from src.models import AuditConfig, parse_optional_budget_usd

DEFAULT_PREFILL_URLS: List[str] = [
    "https://example.com/",
    "https://www.python.org/",
]


def config_from_input_dict(
    raw_input: Dict[str, Any],
    env_max_charge: Optional[str] = None,
) -> AuditConfig:
    """Build AuditConfig from Apify Actor input dict or JSON file payload."""
    urls_raw = raw_input.get("urls")
    if isinstance(urls_raw, str):
        urls = [u.strip() for u in urls_raw.split(",") if u.strip()]
    elif isinstance(urls_raw, list):
        urls = [str(u).strip() for u in urls_raw if isinstance(u, str) and u.strip()]
    else:
        urls = list(DEFAULT_PREFILL_URLS)

    if not urls:
        urls = list(DEFAULT_PREFILL_URLS)

    raw_budget = raw_input.get("maxBudgetUsd", raw_input.get("maxTotalChargeUsd", env_max_charge))

    return AuditConfig(
        urls=urls,
        check_security_headers=bool(raw_input.get("checkSecurityHeaders", True)),
        check_tls=bool(raw_input.get("checkTls", True)),
        check_ai_readiness=bool(raw_input.get("checkAiReadiness", True)),
        check_seo=bool(raw_input.get("checkSeo", True)),
        include_raw_headers=bool(raw_input.get("includeRawHeaders", False)),
        max_urls=max(1, min(50, int(raw_input.get("maxUrls", 20)))),
        timeout_seconds=max(3.0, min(30.0, float(raw_input.get("timeoutSeconds", 12)))),
        max_html_bytes=max(65_536, min(5_000_000, int(raw_input.get("maxHtmlBytes", 1_500_000)))),
        max_redirects=max(0, min(10, int(raw_input.get("maxRedirects", 5)))),
        max_budget_usd=parse_optional_budget_usd(raw_budget),
    )


def _format_cli_summary(output: AuditRunOutput) -> str:
    lines: List[str] = [
        "=== Website Tech Stack, Security Headers (A+-F) & AI Readiness MCP ===",
    ]
    for item in output.items:
        lines.append(
            f"- {item['hostname'] or item['inputUrl']} [{item['status']}] "
            f"HTTP={item['httpStatusCode']} | Techs={item['techCount']} | "
            f"Security={item['securityGrade']} ({item['securityScore']}/100) | "
            f"AI={item['aiReadinessScore']}/100 | SEO={item['seoScore']}/100"
        )
        if item.get("topTechnologies"):
            lines.append(f"  Stack: {item['topTechnologies']}")
        lines.append(
            f"  HSTS={item['hstsPresent']} (max-age={item['hstsMaxAge']}) | "
            f"CSP={item['cspPresent']} | TLS={item.get('tlsProtocol')} | "
            f"llms.txt={item['llmsTxtPresent']} | .well-known/mcp={item['wellKnownMcpPresent']} | "
            f"JSON-LD={item['jsonLdCount']}"
        )
        if item.get("error"):
            lines.append(f"  Note: {item['error']}")

    bill = output.summary["billing"]
    lines.append(
        f"Billing: ${bill['totalUsd']:.6f} USD | Events={bill['events']}"
    )
    return "\n".join(lines)


def _write_local_outputs(output: AuditRunOutput, output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "dataset.json").write_text(
        json.dumps(output.items, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "OUTPUT.json").write_text(
        json.dumps(output.summary, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "TECH_STACK_AUDIT_BRIEF.md").write_text(
        output.report_markdown, encoding="utf-8"
    )


async def run_apify_actor() -> None:
    """Run inside the Apify Actor runtime (Batch Actor or Standby Hosted MCP)."""
    from apify import Actor  # type: ignore[import-not-found]

    async with Actor:
        if os.environ.get("APIFY_META_ORIGIN", "").strip().upper() == "STANDBY":
            standby_port = int(os.environ.get("ACTOR_STANDBY_PORT", "8080"))
            Actor.log.info(
                f"Starting Website Tech Stack Hosted MCP server on 0.0.0.0:{standby_port}"
            )
            await asyncio.to_thread(run_mcp_http, "0.0.0.0", standby_port)
            return

        raw_input = await Actor.get_input() or {}
        env_budget = os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD")
        config = config_from_input_dict(raw_input, env_max_charge=env_budget)
        billing = BillingLedger(max_budget_usd=config.max_budget_usd)

        charge_fn = getattr(Actor, "charge", None)

        async def _actor_charge(event_name: str, count: int) -> Any:
            if callable(charge_fn):
                try:
                    return await charge_fn(event_name=event_name, count=int(count))
                except Exception as exc:  # pragma: no cover
                    Actor.log.warning(f"PPE charge warning for {event_name} x{count}: {exc}")
            return None

        output = await run_audit_async(
            config=config,
            billing=billing,
            charge_callback=_actor_charge,
        )

        if output.items:
            await Actor.push_data(output.items)

        await Actor.set_value("OUTPUT", output.summary)
        await Actor.set_value(
            "TECH_STACK_AUDIT_BRIEF.md",
            output.report_markdown,
            content_type="text/markdown; charset=utf-8",
        )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="website-tech-stack-headers-mcp",
        description=(
            "Fingerprint 120+ web technologies, grade CSP/HSTS security headers (A+-F), "
            "and check AI-agent readiness (/llms.txt, /.well-known/mcp, JSON-LD)."
        ),
    )
    parser.add_argument(
        "--urls",
        type=str,
        default="",
        help="Comma-separated list of public HTTPS/HTTP URLs to fingerprint.",
    )
    parser.add_argument(
        "--url",
        action="append",
        default=[],
        help="Single public HTTPS/HTTP URL to fingerprint (repeatable).",
    )
    parser.add_argument(
        "--input-file",
        type=str,
        default="",
        help="Path to a JSON input file following .actor/input_schema.json.",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default="",
        help="Directory to write dataset.json, OUTPUT.json, and TECH_STACK_AUDIT_BRIEF.md.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=12.0,
        help="Network and TLS timeout in seconds (default: 12).",
    )
    parser.add_argument(
        "--max-budget-usd",
        type=str,
        default=None,
        help="Optional max PPE budget cap in USD (supports finite numbers or 'inf').",
    )
    parser.add_argument("--no-security", action="store_true", help="Skip security headers audit.")
    parser.add_argument("--no-tls", action="store_true", help="Skip TLS inspection.")
    parser.add_argument("--no-ai", action="store_true", help="Skip AI-readiness probes.")
    parser.add_argument("--no-seo", action="store_true", help="Skip SEO & sitemap audit.")
    parser.add_argument(
        "--include-raw-headers",
        action="store_true",
        help="Include Zero-PII sanitized response headers in output.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit full JSON output (summary + items) to stdout.",
    )
    parser.add_argument(
        "--markdown",
        action="store_true",
        help="Emit TECH_STACK_AUDIT_BRIEF.md to stdout.",
    )
    parser.add_argument(
        "--mcp",
        action="store_true",
        help="Start JSON-RPC 2.0 stdio MCP Server mode.",
    )
    parser.add_argument(
        "--mcp-http",
        action="store_true",
        help="Start Hosted JSON-RPC 2.0 HTTP MCP Server mode.",
    )
    parser.add_argument(
        "--http-host",
        type=str,
        default="127.0.0.1",
        help="Bind host for --mcp-http mode.",
    )
    parser.add_argument(
        "--http-port",
        type=int,
        default=8080,
        help="Bind port for --mcp-http mode.",
    )
    return parser


def run_cli(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entrypoint returning process exit code."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.mcp:
        return run_mcp_stdio()
    if args.mcp_http:
        return run_mcp_http(host=args.http_host, port=args.http_port)

    raw_input: Dict[str, Any] = {}
    if args.input_file:
        input_path = Path(args.input_file).resolve()
        raw_input = json.loads(input_path.read_text(encoding="utf-8"))

    cli_urls: List[str] = []
    if args.urls:
        cli_urls.extend([u.strip() for u in args.urls.split(",") if u.strip()])
    if args.url:
        cli_urls.extend([u.strip() for u in args.url if u.strip()])
    if cli_urls:
        raw_input["urls"] = cli_urls

    raw_input.setdefault("timeoutSeconds", args.timeout)
    if args.no_security:
        raw_input["checkSecurityHeaders"] = False
    if args.no_tls:
        raw_input["checkTls"] = False
    if args.no_ai:
        raw_input["checkAiReadiness"] = False
    if args.no_seo:
        raw_input["checkSeo"] = False
    if args.include_raw_headers:
        raw_input["includeRawHeaders"] = True
    if args.max_budget_usd is not None:
        raw_input["maxBudgetUsd"] = args.max_budget_usd

    config = config_from_input_dict(
        raw_input,
        env_max_charge=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
    )
    billing = BillingLedger(max_budget_usd=config.max_budget_usd)
    output = run_audit_sync(config, billing=billing)

    if args.output_dir:
        _write_local_outputs(output, Path(args.output_dir).resolve())

    if args.json:
        print(json.dumps({"summary": output.summary, "items": output.items}, indent=2))
    elif args.markdown:
        print(output.report_markdown, end="")
    else:
        print(_format_cli_summary(output))
    return 0


def _should_use_apify_runtime(argv: Sequence[str]) -> bool:
    if argv:
        return False
    if os.environ.get("APIFY_IS_AT_HOME", "").strip().lower() in ("1", "true", "yes"):
        return True
    if os.environ.get("APIFY_META_ORIGIN", "").strip().upper() == "STANDBY":
        return True
    try:
        import apify  # noqa: F401  # type: ignore[import-not-found]
    except ImportError:
        return False
    return bool(os.environ.get("APIFY_DEFAULT_KEY_VALUE_STORE_ID"))


def main(argv: Optional[Sequence[str]] = None) -> int:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    if _should_use_apify_runtime(effective_argv):
        asyncio.run(run_apify_actor())
        return 0
    return run_cli(effective_argv)


if __name__ == "__main__":
    raise SystemExit(main())
