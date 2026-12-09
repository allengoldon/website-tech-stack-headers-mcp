"""Orchestration engine for Website Tech Stack, Security Headers (A+-F) & AI Readiness."""

from __future__ import annotations

import asyncio
import datetime
import urllib.parse
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, List, Optional

from src import __version__
from src.analyzers import (
    ParsedPage,
    analyze_ai_readiness,
    analyze_security_headers,
    analyze_seo,
    classify_access_state,
    detect_tech_stack,
    parse_html_page,
    parse_set_cookies,
    sanitize_response_headers,
)
from src.billing import (
    EVENT_ACTOR_START,
    EVENT_SITE_FINGERPRINTED,
    EVENT_TECH_SIGNAL_EMITTED,
    BillingLedger,
)
from src.fetcher import SSRFBlockedError, SafePublicFetcher
from src.models import (
    AuditConfig,
    HttpResponse,
    TechSignal,
    TlsInfo,
    scrub_pii,
    scrub_pii_str,
)


@dataclass
class AuditRunOutput:
    """Complete output of a tech stack & security headers audit run."""

    items: List[Dict[str, Any]]
    summary: Dict[str, Any]
    report_markdown: str


def _origin_from_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _build_markdown_brief(
    items: List[Dict[str, Any]],
    summary: Dict[str, Any],
) -> str:
    lines: List[str] = [
        "# TECH_STACK_AUDIT_BRIEF",
        "",
        f"- **Generated (UTC):** {summary['generatedAtUtc']}",
        f"- **Tool Version:** `website-tech-stack-headers-mcp` v{__version__}",
        f"- **Websites Requested:** {summary['websitesRequested']} | **Fingerprinted:** {summary['websitesAudited']} | **SSRF Blocked:** {summary['ssrfBlockedCount']}",
        f"- **Total Technologies Emitted:** {summary['totalTechSignalsEmitted']} | **Average Security Score:** {summary['averageSecurityScore']}/100 | **Average AI Readiness:** {summary['averageAiReadinessScore']}/100",
        f"- **PPE Billing:** `${summary['billing']['totalUsd']:.6f}` USD (`{summary['billing']['events']}`)",
        "",
        "## Executive Summary Table",
        "",
        "| Hostname | Status | HTTP | Techs | Security Grade | AI Score | SEO Score | Top Stack |",
        "| --- | --- | ---: | ---: | :---: | ---: | ---: | --- |",
    ]

    for item in items:
        host = item.get("hostname") or item.get("inputUrl")
        grade_str = f"{item.get('securityGrade', 'N/A')} ({item.get('securityScore', 0)})"
        top_stack = item.get("topTechnologies") or "-"
        lines.append(
            f"| `{host}` | {item['status']} | {item['httpStatusCode']} | "
            f"{item['techCount']} | {grade_str} | {item['aiReadinessScore']} | "
            f"{item['seoScore']} | {top_stack} |"
        )

    for item in items:
        host = item.get("hostname") or item.get("inputUrl")
        lines.extend(
            [
                "",
                f"## {host}",
                "",
                f"- **Final URL:** {item.get('finalUrl') or item.get('inputUrl')}",
                f"- **Status:** `{item['status']}` (HTTP `{item['httpStatusCode']}`, `{item['elapsedMs']} ms`)",
            ]
        )
        if item.get("error"):
            lines.append(f"- **Note / Error:** {item['error']}")

        by_cat = item.get("technologiesByCategory") or {}
        if by_cat:
            lines.append("- **Detected Tech Stack:**")
            for cat, names in sorted(by_cat.items()):
                lines.append(f"  - **{cat}:** {', '.join(names)}")
        else:
            lines.append("- **Detected Tech Stack:** None observed in static response.")

        sec = item.get("security") or {}
        if sec:
            lines.append(
                f"- **Security Headers Grade:** **{sec.get('grade', 'F')}** ({sec.get('score', 0)}/100) "
                f"| HSTS=`{sec.get('hstsPresent')}` (max-age=`{sec.get('hstsMaxAge')}`) "
                f"| CSP=`{sec.get('cspPresent')}` (directives=`{sec.get('cspDirectivesCount')}`)"
            )
            tls = sec.get("tls") or {}
            if tls.get("checked"):
                lines.append(
                    f"- **TLS:** status=`{tls.get('status')}` | protocol=`{tls.get('protocol')}` | "
                    f"issuer=`{tls.get('issuer')}` | daysLeft=`{tls.get('daysUntilExpiry')}`"
                )
            recs = sec.get("recommendations") or []
            if recs:
                lines.append("- **Top Security Recommendations:**")
                for rec in recs[:5]:
                    lines.append(f"  - {rec}")

        ai = item.get("aiReadiness") or {}
        if ai:
            policies = ai.get("robotsAiBotPolicies") or {}
            bots_str = ", ".join(f"{b}={p}" for b, p in policies.items())
            lines.append(
                f"- **AI-Agent Readiness ({ai.get('score', 0)}/100):** "
                f"`/llms.txt`={ai.get('llmsTxtPresent')} | "
                f"`/.well-known/mcp`={ai.get('wellKnownMcpPresent')} (valid_json={ai.get('wellKnownMcpValidJson')}) | "
                f"`/robots.txt`={ai.get('robotsTxtPresent')} | "
                f"JSON-LD={ai.get('jsonLdCount')} ({', '.join(ai.get('jsonLdTypes') or []) or 'none'})"
            )
            if bots_str:
                lines.append(f"  - **AI Bot Policies:** {bots_str}")

    return "\n".join(lines) + "\n"


def _audit_single_url(
    raw_url: str,
    config: AuditConfig,
    fetcher: SafePublicFetcher,
    billing: BillingLedger,
) -> Dict[str, Any]:
    try:
        target = fetcher.validate_url(raw_url)
    except SSRFBlockedError as exc:
        return {
            "inputUrl": scrub_pii_str(raw_url),
            "finalUrl": None,
            "hostname": None,
            "status": "ssrf_blocked",
            "httpStatusCode": 0,
            "elapsedMs": 0,
            "redirectChain": [],
            "techCount": 0,
            "topTechnologies": "",
            "technologiesByCategory": {},
            "technologies": [],
            "securityGrade": "F",
            "securityScore": 0,
            "hstsPresent": False,
            "hstsMaxAge": None,
            "cspPresent": False,
            "tlsProtocol": None,
            "tlsDaysUntilExpiry": None,
            "security": {},
            "aiReadinessScore": 0,
            "llmsTxtPresent": False,
            "wellKnownMcpPresent": False,
            "robotsTxtPresent": False,
            "jsonLdCount": 0,
            "aiReadiness": {},
            "seoScore": 0,
            "sitemapPresent": False,
            "seo": {},
            "error": scrub_pii_str(str(exc)),
        }

    try:
        home_resp = fetcher.fetch(target.url, max_bytes=config.max_html_bytes)
    except SSRFBlockedError as exc:
        return {
            "inputUrl": scrub_pii_str(raw_url),
            "finalUrl": target.url,
            "hostname": target.hostname,
            "status": "ssrf_blocked",
            "httpStatusCode": 0,
            "elapsedMs": 0,
            "redirectChain": [],
            "techCount": 0,
            "topTechnologies": "",
            "technologiesByCategory": {},
            "technologies": [],
            "securityGrade": "F",
            "securityScore": 0,
            "hstsPresent": False,
            "hstsMaxAge": None,
            "cspPresent": False,
            "tlsProtocol": None,
            "tlsDaysUntilExpiry": None,
            "security": {},
            "aiReadinessScore": 0,
            "llmsTxtPresent": False,
            "wellKnownMcpPresent": False,
            "robotsTxtPresent": False,
            "jsonLdCount": 0,
            "aiReadiness": {},
            "seoScore": 0,
            "sitemapPresent": False,
            "seo": {},
            "error": scrub_pii_str(str(exc)),
        }

    billing.charge(EVENT_SITE_FINGERPRINTED, 1)

    final_url = home_resp.final_url or target.url
    final_parsed = urllib.parse.urlsplit(final_url)
    final_hostname = (final_parsed.hostname or target.hostname).lower()
    final_scheme = (final_parsed.scheme or target.scheme).lower()
    is_https = final_scheme == "https"
    final_port = final_parsed.port or (443 if is_https else 80)
    origin = _origin_from_url(final_url)

    html_text = home_resp.text(max_chars=config.max_html_bytes)
    access_state = classify_access_state(home_resp, html_text)
    page = parse_html_page(html_text) if html_text else ParsedPage()
    cookies = parse_set_cookies(home_resp.set_cookie_headers)

    detected_signals: List[TechSignal] = detect_tech_stack(
        home_resp, page, html_text, cookies
    )

    affordable_signals = billing.max_affordable_units(EVENT_TECH_SIGNAL_EMITTED)
    if affordable_signals is not None:
        emitted_signals = detected_signals[:affordable_signals]
    else:
        emitted_signals = detected_signals

    if emitted_signals:
        billing.charge(EVENT_TECH_SIGNAL_EMITTED, len(emitted_signals))

    by_category: Dict[str, List[str]] = {}
    for sig in emitted_signals:
        label = f"{sig.name} {sig.version}" if sig.version else sig.name
        by_category.setdefault(sig.category, []).append(label)

    top_technologies = ", ".join(
        f"{sig.name} {sig.version}" if sig.version else sig.name
        for sig in emitted_signals[:6]
    )

    tls_info = TlsInfo(hostname=final_hostname, port=final_port, status="skipped")
    if config.check_tls and is_https and access_state != "network_error":
        try:
            tls_info = fetcher.inspect_tls(final_hostname, port=final_port)
        except SSRFBlockedError as exc:
            tls_info = TlsInfo(
                checked=True,
                hostname=final_hostname,
                port=final_port,
                status="error",
                error=scrub_pii_str(str(exc)),
            )

    if config.check_security_headers and access_state != "network_error":
        security_result = analyze_security_headers(
            home_resp, cookies, tls_info, is_https=is_https
        )
        security_dict = security_result.to_camel_dict()
        security_grade = security_result.grade
        security_score = security_result.score
        hsts_present = security_result.hsts_present
        hsts_max_age = security_result.hsts_max_age
        csp_present = security_result.csp_present
    else:
        security_dict = {}
        security_grade = "F"
        security_score = 0
        hsts_present = False
        hsts_max_age = None
        csp_present = False

    def _safe_probe(path: str) -> Optional[HttpResponse]:
        try:
            return fetcher.fetch(f"{origin}{path}", max_bytes=262_144)
        except SSRFBlockedError:
            return None

    llms_resp: Optional[HttpResponse] = None
    llms_full_resp: Optional[HttpResponse] = None
    mcp_resp: Optional[HttpResponse] = None
    robots_resp: Optional[HttpResponse] = None
    sitemap_resp: Optional[HttpResponse] = None

    should_probe_secondary = access_state == "ok"
    if config.check_ai_readiness and should_probe_secondary:
        llms_resp = _safe_probe("/llms.txt")
        llms_full_resp = _safe_probe("/llms-full.txt")
        mcp_resp = _safe_probe("/.well-known/mcp")
        robots_resp = _safe_probe("/robots.txt")

    if config.check_seo and should_probe_secondary:
        sitemap_resp = _safe_probe("/sitemap.xml")

    if config.check_ai_readiness:
        ai_result = analyze_ai_readiness(
            page, llms_resp, llms_full_resp, mcp_resp, robots_resp
        )
        ai_dict = ai_result.to_camel_dict()
        ai_score = ai_result.score
        llms_present = ai_result.llms_txt_present
        mcp_present = ai_result.well_known_mcp_present
        robots_present = ai_result.robots_txt_present
        json_ld_count = ai_result.json_ld_count
    else:
        ai_dict = {}
        ai_score = 0
        llms_present = False
        mcp_present = False
        robots_present = False
        json_ld_count = page.json_ld_count

    if config.check_seo:
        seo_result = analyze_seo(page, sitemap_resp)
        seo_dict = seo_result.to_camel_dict()
        seo_score = seo_result.score
        sitemap_present = seo_result.sitemap_present
    else:
        seo_dict = {}
        seo_score = 0
        sitemap_present = False

    note_error = home_resp.error
    if not note_error and access_state == "challenge_blocked":
        note_error = (
            "Anti-bot/WAF challenge encountered (graceful passive stop; zero bypass attempted)."
        )
    elif not note_error and access_state == "rate_limited":
        note_error = "HTTP 429 rate limited by origin (graceful stop)."
    elif not note_error and access_state == "forbidden":
        note_error = "HTTP 403 Forbidden returned by origin."

    item: Dict[str, Any] = {
        "inputUrl": scrub_pii_str(raw_url),
        "finalUrl": scrub_pii_str(final_url),
        "hostname": final_hostname,
        "status": access_state,
        "httpStatusCode": home_resp.status_code,
        "elapsedMs": home_resp.elapsed_ms,
        "redirectChain": [scrub_pii_str(u) for u in home_resp.redirect_chain],
        "techCount": len(emitted_signals),
        "topTechnologies": top_technologies,
        "technologiesByCategory": by_category,
        "technologies": [sig.to_camel_dict() for sig in emitted_signals],
        "securityGrade": security_grade,
        "securityScore": security_score,
        "hstsPresent": hsts_present,
        "hstsMaxAge": hsts_max_age,
        "cspPresent": csp_present,
        "tlsProtocol": tls_info.protocol,
        "tlsDaysUntilExpiry": tls_info.days_until_expiry,
        "security": security_dict,
        "aiReadinessScore": ai_score,
        "llmsTxtPresent": llms_present,
        "wellKnownMcpPresent": mcp_present,
        "robotsTxtPresent": robots_present,
        "jsonLdCount": json_ld_count,
        "aiReadiness": ai_dict,
        "seoScore": seo_score,
        "sitemapPresent": sitemap_present,
        "seo": seo_dict,
        "error": scrub_pii(note_error),
    }

    if config.include_raw_headers:
        item["rawHeaders"] = sanitize_response_headers(
            home_resp.headers, set_cookie_count=len(home_resp.set_cookie_headers)
        )

    return item


def run_audit_sync(
    config: AuditConfig,
    fetcher: Optional[SafePublicFetcher] = None,
    billing: Optional[BillingLedger] = None,
) -> AuditRunOutput:
    """Execute tech stack & security headers audit synchronously."""
    active_fetcher = fetcher or SafePublicFetcher(
        timeout_seconds=config.timeout_seconds,
        max_redirects=config.max_redirects,
    )
    active_billing = billing or BillingLedger(max_budget_usd=config.max_budget_usd)

    urls = list(config.urls)[: max(1, min(50, config.max_urls))]
    items: List[Dict[str, Any]] = []

    if active_billing.charge(EVENT_ACTOR_START, 1):
        for raw_url in urls:
            if not active_billing.can_afford(EVENT_SITE_FINGERPRINTED, 1):
                active_billing.charge(EVENT_SITE_FINGERPRINTED, 1)  # triggers budget_stopped
                break
            items.append(
                _audit_single_url(raw_url, config, active_fetcher, active_billing)
            )

    audited_items = [i for i in items if i["status"] != "ssrf_blocked"]
    ssrf_blocked_count = sum(1 for i in items if i["status"] == "ssrf_blocked")
    avg_sec = (
        round(sum(i["securityScore"] for i in audited_items) / len(audited_items), 1)
        if audited_items
        else 0.0
    )
    avg_ai = (
        round(sum(i["aiReadinessScore"] for i in audited_items) / len(audited_items), 1)
        if audited_items
        else 0.0
    )
    avg_seo = (
        round(sum(i["seoScore"] for i in audited_items) / len(audited_items), 1)
        if audited_items
        else 0.0
    )

    grade_dist: Dict[str, int] = {}
    for i in audited_items:
        g = i["securityGrade"]
        grade_dist[g] = grade_dist.get(g, 0) + 1

    summary: Dict[str, Any] = {
        "generatedAtUtc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "version": __version__,
        "websitesRequested": len(urls),
        "websitesAudited": len(audited_items),
        "ssrfBlockedCount": ssrf_blocked_count,
        "totalTechSignalsEmitted": sum(i["techCount"] for i in items),
        "averageSecurityScore": avg_sec,
        "averageAiReadinessScore": avg_ai,
        "averageSeoScore": avg_seo,
        "securityGradeDistribution": grade_dist,
        "billing": active_billing.to_dict(),
    }

    report_markdown = _build_markdown_brief(items, summary)
    return AuditRunOutput(items=items, summary=summary, report_markdown=report_markdown)


async def run_audit_async(
    config: AuditConfig,
    fetcher: Optional[SafePublicFetcher] = None,
    billing: Optional[BillingLedger] = None,
    charge_callback: Optional[Callable[[str, int], Awaitable[Any]]] = None,
) -> AuditRunOutput:
    """Async wrapper for Apify Actor runtime with async Actor.charge() support."""
    active_billing = billing or BillingLedger(max_budget_usd=config.max_budget_usd)
    output = await asyncio.to_thread(
        run_audit_sync,
        config,
        fetcher,
        active_billing,
    )
    if charge_callback is not None:
        for event_name, count in active_billing.event_counts.items():
            if count > 0:
                await charge_callback(event_name, count)
    return output
