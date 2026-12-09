"""Pure stdlib analyzers for tech stack fingerprinting, A+-F security header grading, AI readiness, and SEO."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple

from src.models import (
    AI_BOT_NAMES,
    AiReadinessResult,
    CookieSecuritySummary,
    HttpResponse,
    SecurityAuditResult,
    SecurityHeaderFinding,
    SeoResult,
    TechSignal,
    TlsInfo,
    scrub_pii,
    scrub_pii_str,
)
from src.signatures import TECH_SIGNATURES, TechSignature

_WHITESPACE_RE = re.compile(r"\s+")
_HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)
_SITEMAP_LOC_RE = re.compile(r"<loc\b[^>]*>", re.IGNORECASE)
_SERVER_VERSION_RE = re.compile(r"/\d+\.\d+")
_CHALLENGE_MARKERS = (
    "just a moment...",
    "attention required! | cloudflare",
    "cf-challenge",
    "captcha-delivery.com",
    "datadome",
    "px-captcha",
    "access denied |",
)


def _collapse_ws(text: str) -> str:
    return _WHITESPACE_RE.sub(" ", text).strip()


def _extract_json_ld_types(node: Any, out: List[str]) -> None:
    if isinstance(node, dict):
        raw_type = node.get("@type")
        if isinstance(raw_type, str):
            cleaned = raw_type.strip()
            if cleaned and cleaned not in out:
                out.append(cleaned)
        elif isinstance(raw_type, list):
            for entry in raw_type:
                if isinstance(entry, str) and entry.strip() and entry.strip() not in out:
                    out.append(entry.strip())
        if "@graph" in node:
            _extract_json_ld_types(node["@graph"], out)
        for key, value in node.items():
            if key not in ("@type", "@graph") and isinstance(value, (dict, list)):
                _extract_json_ld_types(value, out)
    elif isinstance(node, list):
        for item in node:
            _extract_json_ld_types(item, out)


@dataclass
class ParsedPage:
    """Structured metadata, scripts, links, and JSON-LD extracted from HTML."""

    html_lang: Optional[str] = None
    title: Optional[str] = None
    meta_description: Optional[str] = None
    canonical_url: Optional[str] = None
    robots_meta: Optional[str] = None
    viewport_present: bool = False
    meta_generators: List[str] = field(default_factory=list)
    meta_named: Dict[str, str] = field(default_factory=dict)
    open_graph: Dict[str, Optional[str]] = field(
        default_factory=lambda: {
            "og:title": None,
            "og:description": None,
            "og:image": None,
            "og:type": None,
            "og:url": None,
        }
    )
    twitter_card: Dict[str, Optional[str]] = field(
        default_factory=lambda: {
            "twitter:card": None,
            "twitter:title": None,
            "twitter:description": None,
            "twitter:image": None,
        }
    )
    h1_texts: List[str] = field(default_factory=list)
    script_srcs: List[str] = field(default_factory=list)
    link_hrefs: List[str] = field(default_factory=list)
    json_ld_count: int = 0
    json_ld_types: List[str] = field(default_factory=list)
    semantic_landmarks_present: bool = False


class _PageHtmlParser(HTMLParser):
    """Single-pass stdlib HTML parser for tech assets, SEO metadata, and JSON-LD."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.page = ParsedPage()
        self._in_svg_depth = 0
        self._in_title = False
        self._title_chunks: List[str] = []
        self._in_h1_depth = 0
        self._h1_chunks: List[str] = []
        self._in_json_ld = False
        self._json_ld_chunks: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_low = tag.lower()
        attr_map = {k.lower(): (v if v is not None else "") for k, v in attrs if k}

        if tag_low == "svg":
            self._in_svg_depth += 1
            return

        if tag_low == "html" and self.page.html_lang is None:
            lang = attr_map.get("lang", "").strip()
            if lang:
                self.page.html_lang = lang

        elif tag_low in ("main", "article"):
            self.page.semantic_landmarks_present = True

        elif tag_low == "title" and self._in_svg_depth == 0 and self.page.title is None:
            self._in_title = True
            self._title_chunks = []

        elif tag_low == "h1":
            if self._in_h1_depth == 0:
                self._h1_chunks = []
            self._in_h1_depth += 1

        elif tag_low == "meta":
            name_key = attr_map.get("name", "").strip().lower()
            prop_key = attr_map.get("property", "").strip().lower()
            content = _collapse_ws(attr_map.get("content", ""))

            if name_key and content and name_key not in self.page.meta_named:
                self.page.meta_named[name_key] = content

            if name_key == "generator" and content:
                self.page.meta_generators.append(content)
            elif name_key == "description" and content and self.page.meta_description is None:
                self.page.meta_description = content
            elif name_key == "robots" and content:
                if self.page.robots_meta:
                    self.page.robots_meta = f"{self.page.robots_meta}, {content}"
                else:
                    self.page.robots_meta = content
            elif name_key == "viewport" and content:
                self.page.viewport_present = True

            for key_candidate in (prop_key, name_key):
                if key_candidate in self.page.open_graph and content:
                    if self.page.open_graph[key_candidate] is None:
                        self.page.open_graph[key_candidate] = content
                if key_candidate in self.page.twitter_card and content:
                    if self.page.twitter_card[key_candidate] is None:
                        self.page.twitter_card[key_candidate] = content

        elif tag_low == "link":
            rel_tokens = {
                tok.strip().lower()
                for tok in attr_map.get("rel", "").split()
                if tok.strip()
            }
            href = attr_map.get("href", "").strip()
            if href:
                self.page.link_hrefs.append(href)
            if "canonical" in rel_tokens and href and self.page.canonical_url is None:
                self.page.canonical_url = href

        elif tag_low == "script":
            src = attr_map.get("src", "").strip()
            if src:
                self.page.script_srcs.append(src)
            script_type = attr_map.get("type", "").split(";", 1)[0].strip().lower()
            if script_type == "application/ld+json":
                self._in_json_ld = True
                self._json_ld_chunks = []

    def handle_endtag(self, tag: str) -> None:
        tag_low = tag.lower()
        if tag_low == "svg" and self._in_svg_depth > 0:
            self._in_svg_depth -= 1
            return

        if tag_low == "title" and self._in_title:
            self._in_title = False
            title_text = _collapse_ws("".join(self._title_chunks))
            if title_text:
                self.page.title = title_text

        elif tag_low == "h1" and self._in_h1_depth > 0:
            self._in_h1_depth -= 1
            if self._in_h1_depth == 0:
                h1_text = _collapse_ws("".join(self._h1_chunks))
                if h1_text:
                    self.page.h1_texts.append(h1_text[:160])

        elif tag_low == "script" and self._in_json_ld:
            self._in_json_ld = False
            raw_json = "".join(self._json_ld_chunks).strip()
            if raw_json:
                try:
                    parsed = json.loads(raw_json)
                except ValueError:
                    return
                self.page.json_ld_count += 1
                _extract_json_ld_types(parsed, self.page.json_ld_types)

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_chunks.append(data)
        if self._in_h1_depth > 0:
            self._h1_chunks.append(data)
        if self._in_json_ld:
            self._json_ld_chunks.append(data)


def parse_html_page(html_text: str) -> ParsedPage:
    """Parse HTML string into structured scripts, links, meta tags, and JSON-LD."""
    parser = _PageHtmlParser()
    parser.feed(html_text)
    parser.close()
    return parser.page


def parse_set_cookies(set_cookie_headers: List[str]) -> List[CookieSecuritySummary]:
    """Parse Set-Cookie headers into Zero-PII summaries (cookie names & flags only)."""
    summaries: List[CookieSecuritySummary] = []
    seen_names: set[str] = set()
    for raw in set_cookie_headers:
        parts = [part.strip() for part in raw.split(";") if part.strip()]
        if not parts or "=" not in parts[0]:
            continue
        cookie_name = parts[0].split("=", 1)[0].strip()
        if not cookie_name or cookie_name in seen_names:
            continue
        seen_names.add(cookie_name)

        secure = False
        http_only = False
        same_site: Optional[str] = None
        for attr in parts[1:]:
            low = attr.lower()
            if low == "secure":
                secure = True
            elif low == "httponly":
                http_only = True
            elif low.startswith("samesite="):
                same_site = attr.split("=", 1)[1].strip()
        summaries.append(
            CookieSecuritySummary(
                name=cookie_name,
                secure=secure,
                http_only=http_only,
                same_site=same_site,
            )
        )
    return summaries


def classify_access_state(response: HttpResponse, html_text: str) -> str:
    """Classify response reachability gracefully without anti-bot bypass."""
    if response.error is not None or response.status_code == 0:
        return "network_error"
    if response.status_code == 429:
        return "rate_limited"

    cf_mitigated = response.headers.get("cf-mitigated", "").lower()
    low_html = html_text[:4096].lower()
    is_challenge = (
        "challenge" in cf_mitigated
        or any(marker in low_html for marker in _CHALLENGE_MARKERS)
    )
    if is_challenge and response.status_code in (200, 403, 429, 503):
        return "challenge_blocked"
    if response.status_code == 403:
        return "forbidden"
    if response.status_code >= 400:
        return "http_error"
    return "ok"


def _match_signature(
    sig: TechSignature,
    norm_headers: Dict[str, str],
    cookie_names: List[str],
    page: ParsedPage,
    html_text: str,
) -> Optional[TechSignal]:
    evidence_sources: List[str] = []
    matched_patterns: List[str] = []
    detected_version: Optional[str] = None

    def _capture_version(match: re.Match[str]) -> None:
        nonlocal detected_version
        if sig.version_group and detected_version is None and match.lastindex:
            cand = match.group(1)
            if cand and cand.strip():
                detected_version = cand.strip()

    for hdr_name, pattern in sig.headers:
        val = norm_headers.get(hdr_name)
        if val:
            m = pattern.search(val)
            if m:
                _capture_version(m)
                if "header" not in evidence_sources:
                    evidence_sources.append("header")
                matched_patterns.append(f"header:{hdr_name}")

    for cookie_pat in sig.cookies:
        for cname in cookie_names:
            m = cookie_pat.search(cname)
            if m:
                if "cookie" not in evidence_sources:
                    evidence_sources.append("cookie")
                matched_patterns.append(f"cookie:{cname}")
                break

    for gen_pat in sig.meta_generator:
        for gen_val in page.meta_generators:
            m = gen_pat.search(gen_val)
            if m:
                _capture_version(m)
                if "meta_generator" not in evidence_sources:
                    evidence_sources.append("meta_generator")
                matched_patterns.append("meta:generator")
                break

    for meta_name, meta_pat in sig.meta_tags:
        meta_val = page.meta_named.get(meta_name)
        if meta_val:
            m = meta_pat.search(meta_val)
            if m:
                _capture_version(m)
                if "meta_tag" not in evidence_sources:
                    evidence_sources.append("meta_tag")
                matched_patterns.append(f"meta:{meta_name}")

    for src_pat in sig.script_src:
        for src in page.script_srcs:
            m = src_pat.search(src)
            if m:
                _capture_version(m)
                if "script" not in evidence_sources:
                    evidence_sources.append("script")
                matched_patterns.append(f"script:{src_pat.pattern[:48]}")
                break

    for link_pat in sig.link_href:
        for href in page.link_hrefs:
            m = link_pat.search(href)
            if m:
                _capture_version(m)
                if "link" not in evidence_sources:
                    evidence_sources.append("link")
                matched_patterns.append(f"link:{link_pat.pattern[:48]}")
                break

    for html_pat in sig.html_patterns:
        m = html_pat.search(html_text)
        if m:
            _capture_version(m)
            if "html" not in evidence_sources:
                evidence_sources.append("html")
            matched_patterns.append(f"html:{html_pat.pattern[:48]}")

    if not evidence_sources:
        return None

    confidence = min(100, sig.base_confidence + 10 * (len(evidence_sources) - 1))
    return TechSignal(
        id=sig.id,
        name=sig.name,
        category=sig.category,
        confidence=confidence,
        evidence_sources=evidence_sources,
        matched_patterns=matched_patterns[:6],
        version=detected_version,
        website=sig.website,
    )


def detect_tech_stack(
    response: HttpResponse,
    page: ParsedPage,
    html_text: str,
    cookies: List[CookieSecuritySummary],
) -> List[TechSignal]:
    """Run deterministic multi-surface fingerprinting across all catalog signatures."""
    norm_headers = {k.lower(): v for k, v in response.headers.items()}
    cookie_names = [c.name for c in cookies]
    signals: List[TechSignal] = []

    for sig in TECH_SIGNATURES:
        matched = _match_signature(sig, norm_headers, cookie_names, page, html_text)
        if matched is not None:
            signals.append(matched)

    signals.sort(key=lambda item: (-item.confidence, item.category, item.name))
    return signals


def _grade_from_score(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def analyze_security_headers(
    response: HttpResponse,
    cookies: List[CookieSecuritySummary],
    tls_info: TlsInfo,
    is_https: bool,
) -> SecurityAuditResult:
    """Compute deterministic 0-100 CSP/HSTS/security header score and A+-F grade."""
    norm = {k.lower(): v for k, v in response.headers.items()}
    findings: Dict[str, SecurityHeaderFinding] = {}
    recommendations: List[str] = []
    score = 0

    # 1. Strict-Transport-Security (20 pts)
    hsts_val = norm.get("strict-transport-security")
    hsts_max_age: Optional[int] = None
    hsts_sub = False
    hsts_preload = False
    if hsts_val:
        m = _HSTS_MAX_AGE_RE.search(hsts_val)
        if m:
            hsts_max_age = int(m.group(1))
        low_hsts = hsts_val.lower()
        hsts_sub = "includesubdomains" in low_hsts
        hsts_preload = "preload" in low_hsts
        if hsts_max_age is not None and hsts_max_age >= 31_536_000 and hsts_sub:
            pts, status, rec = 20, "strong", None
        elif hsts_max_age is not None and hsts_max_age >= 15_552_000:
            pts = 15
            status = "adequate"
            rec = "Increase HSTS max-age to >= 31536000 and add includeSubDomains."
        else:
            pts = 8
            status = "weak"
            rec = "Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload."
        score += pts
        findings["strict-transport-security"] = SecurityHeaderFinding(
            header="Strict-Transport-Security",
            present=True,
            status=status,
            points_awarded=pts,
            points_possible=20,
            value_preview=hsts_val[:200],
            recommendation=rec,
        )
        if rec:
            recommendations.append(rec)
    else:
        rec = "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."
        findings["strict-transport-security"] = SecurityHeaderFinding(
            header="Strict-Transport-Security",
            present=False,
            status="missing",
            points_awarded=0,
            points_possible=20,
            value_preview=None,
            recommendation=rec,
        )
        recommendations.append(rec)

    # 2. Content-Security-Policy (25 pts)
    csp_val = norm.get("content-security-policy")
    csp_directives_count = 0
    csp_unsafe_inline = False
    csp_unsafe_eval = False
    csp_frame_ancestors = False
    csp_object_none = False
    if csp_val:
        directives = [d.strip() for d in csp_val.split(";") if d.strip()]
        csp_directives_count = len(directives)
        low_csp = csp_val.lower()
        csp_unsafe_inline = "'unsafe-inline'" in low_csp
        csp_unsafe_eval = "'unsafe-eval'" in low_csp
        csp_frame_ancestors = "frame-ancestors" in low_csp
        csp_object_none = "object-src 'none'" in low_csp or "object-src 'none'" in low_csp.replace('"', "'")
        has_wildcard_default = "default-src *" in low_csp

        if (
            csp_directives_count >= 3
            and not csp_unsafe_eval
            and not has_wildcard_default
            and (csp_frame_ancestors or csp_object_none)
        ):
            pts, status, rec = 25, "strong", None
        elif not csp_unsafe_eval and not has_wildcard_default:
            pts = 18
            status = "adequate"
            rec = "Strengthen CSP by adding frame-ancestors and object-src 'none' directives."
        else:
            pts = 10
            status = "weak"
            rec = "Remove 'unsafe-eval' and broad 'default-src *' wildcards from Content-Security-Policy."
        score += pts
        findings["content-security-policy"] = SecurityHeaderFinding(
            header="Content-Security-Policy",
            present=True,
            status=status,
            points_awarded=pts,
            points_possible=25,
            value_preview=csp_val[:220],
            recommendation=rec,
        )
        if rec:
            recommendations.append(rec)
    else:
        rec = "Configure a Content-Security-Policy (CSP) with script-src restrictions and frame-ancestors."
        findings["content-security-policy"] = SecurityHeaderFinding(
            header="Content-Security-Policy",
            present=False,
            status="missing",
            points_awarded=0,
            points_possible=25,
            value_preview=None,
            recommendation=rec,
        )
        recommendations.append(rec)

    # 3. X-Content-Type-Options (15 pts)
    xcto = norm.get("x-content-type-options")
    if xcto and "nosniff" in xcto.lower():
        score += 15
        findings["x-content-type-options"] = SecurityHeaderFinding(
            header="X-Content-Type-Options",
            present=True,
            status="strong",
            points_awarded=15,
            points_possible=15,
            value_preview=xcto[:120],
        )
    else:
        rec = "Set 'X-Content-Type-Options: nosniff' to prevent MIME-sniffing attacks."
        findings["x-content-type-options"] = SecurityHeaderFinding(
            header="X-Content-Type-Options",
            present=bool(xcto),
            status="weak" if xcto else "missing",
            points_awarded=0,
            points_possible=15,
            value_preview=xcto[:120] if xcto else None,
            recommendation=rec,
        )
        recommendations.append(rec)

    # 4. X-Frame-Options / CSP frame-ancestors (10 pts)
    xfo = norm.get("x-frame-options")
    if xfo and any(tok in xfo.upper() for tok in ("DENY", "SAMEORIGIN")):
        score += 10
        findings["x-frame-options"] = SecurityHeaderFinding(
            header="X-Frame-Options",
            present=True,
            status="strong",
            points_awarded=10,
            points_possible=10,
            value_preview=xfo[:120],
        )
    elif csp_frame_ancestors:
        score += 10
        findings["x-frame-options"] = SecurityHeaderFinding(
            header="X-Frame-Options",
            present=False,
            status="adequate",
            points_awarded=10,
            points_possible=10,
            value_preview="(Covered by CSP frame-ancestors)",
        )
    else:
        rec = "Set 'X-Frame-Options: DENY' (or SAMEORIGIN) and CSP frame-ancestors to block clickjacking."
        findings["x-frame-options"] = SecurityHeaderFinding(
            header="X-Frame-Options",
            present=bool(xfo),
            status="weak" if xfo else "missing",
            points_awarded=0,
            points_possible=10,
            value_preview=xfo[:120] if xfo else None,
            recommendation=rec,
        )
        recommendations.append(rec)

    # 5. Referrer-Policy (10 pts)
    ref_pol = norm.get("referrer-policy")
    strong_ref = {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "no-referrer-when-downgrade",
    }
    if ref_pol:
        tokens = [t.strip().lower() for t in ref_pol.split(",") if t.strip()]
        if any(t in strong_ref for t in tokens):
            pts, status, rec = 10, "strong", None
        else:
            pts = 5
            status = "weak"
            rec = "Set Referrer-Policy to 'strict-origin-when-cross-origin' or 'no-referrer'."
        score += pts
        findings["referrer-policy"] = SecurityHeaderFinding(
            header="Referrer-Policy",
            present=True,
            status=status,
            points_awarded=pts,
            points_possible=10,
            value_preview=ref_pol[:120],
            recommendation=rec,
        )
        if rec:
            recommendations.append(rec)
    else:
        rec = "Add 'Referrer-Policy: strict-origin-when-cross-origin'."
        findings["referrer-policy"] = SecurityHeaderFinding(
            header="Referrer-Policy",
            present=False,
            status="missing",
            points_awarded=0,
            points_possible=10,
            value_preview=None,
            recommendation=rec,
        )
        recommendations.append(rec)

    # 6. Permissions-Policy (10 pts)
    perm_pol = norm.get("permissions-policy") or norm.get("feature-policy")
    if perm_pol:
        pts = 10 if "permissions-policy" in norm else 5
        score += pts
        findings["permissions-policy"] = SecurityHeaderFinding(
            header="Permissions-Policy",
            present=True,
            status="strong" if pts == 10 else "adequate",
            points_awarded=pts,
            points_possible=10,
            value_preview=perm_pol[:160],
        )
    else:
        rec = "Add a Permissions-Policy header restricting camera, microphone, and geolocation APIs."
        findings["permissions-policy"] = SecurityHeaderFinding(
            header="Permissions-Policy",
            present=False,
            status="missing",
            points_awarded=0,
            points_possible=10,
            value_preview=None,
            recommendation=rec,
        )
        recommendations.append(rec)

    # 7. Cross-Origin-Opener-Policy & Cross-Origin-Resource-Policy (10 pts)
    coop = norm.get("cross-origin-opener-policy")
    corp = norm.get("cross-origin-resource-policy")
    coop_pts = 5 if coop and any(x in coop.lower() for x in ("same-origin", "same-origin-allow-popups")) else 0
    corp_pts = 5 if corp and any(x in corp.lower() for x in ("same-origin", "same-site", "cross-origin")) else 0
    score += coop_pts + corp_pts
    findings["cross-origin-opener-policy"] = SecurityHeaderFinding(
        header="Cross-Origin-Opener-Policy",
        present=bool(coop),
        status="strong" if coop_pts == 5 else "missing",
        points_awarded=coop_pts,
        points_possible=5,
        value_preview=coop[:120] if coop else None,
        recommendation=None if coop_pts == 5 else "Set 'Cross-Origin-Opener-Policy: same-origin' for process isolation.",
    )
    findings["cross-origin-resource-policy"] = SecurityHeaderFinding(
        header="Cross-Origin-Resource-Policy",
        present=bool(corp),
        status="strong" if corp_pts == 5 else "missing",
        points_awarded=corp_pts,
        points_possible=5,
        value_preview=corp[:120] if corp else None,
        recommendation=None if corp_pts == 5 else "Set 'Cross-Origin-Resource-Policy: same-site' or 'same-origin'.",
    )

    # Deductions: verbose server/framework version leakage
    info_leak_headers: List[str] = []
    server_val = norm.get("server", "")
    if server_val and _SERVER_VERSION_RE.search(server_val):
        info_leak_headers.append(f"server: {server_val[:80]}")
    for leak_key in ("x-powered-by", "x-aspnet-version", "x-debug-token"):
        if norm.get(leak_key):
            info_leak_headers.append(f"{leak_key}: {norm[leak_key][:80]}")
    if info_leak_headers:
        score = max(0, score - min(9, len(info_leak_headers) * 3))
        recommendations.append(
            "Suppress version-disclosing Server / X-Powered-By headers in production responses."
        )

    # Deductions: insecure cookies on HTTPS
    insecure_cookies = 0
    if is_https:
        for cookie in cookies:
            if not cookie.secure or not cookie.http_only:
                insecure_cookies += 1
        if insecure_cookies > 0:
            score = max(0, score - min(6, insecure_cookies * 2))
            recommendations.append(
                "Ensure Set-Cookie headers include Secure, HttpOnly, and SameSite attributes."
            )

    # TLS penalty / cap
    tls_forced_fail = False
    if tls_info.checked:
        proto = (tls_info.protocol or "").upper()
        if tls_info.is_expired or tls_info.status == "expired":
            score = max(0, score - 30)
            tls_forced_fail = True
            recommendations.append("Renew expired TLS/SSL certificate immediately.")
        elif tls_info.status == "error":
            score = max(0, score - 25)
            tls_forced_fail = True
            recommendations.append("Fix TLS certificate chain / handshake verification errors.")
        elif proto and proto not in ("TLSV1.3", "TLSV1.2"):
            score = max(0, score - 20)
            tls_forced_fail = True
            recommendations.append("Disable deprecated TLS 1.0/1.1 protocols and enable TLS 1.3.")

    if not is_https:
        score = min(score, 55)
        recommendations.append("Migrate from plain HTTP to HTTPS with HSTS enabled.")

    final_score = max(0, min(100, score))
    grade = "F" if tls_forced_fail else _grade_from_score(final_score)

    return SecurityAuditResult(
        score=final_score,
        grade=grade,
        hsts_present=bool(hsts_val),
        hsts_max_age=hsts_max_age,
        hsts_include_subdomains=hsts_sub,
        hsts_preload=hsts_preload,
        csp_present=bool(csp_val),
        csp_directives_count=csp_directives_count,
        csp_unsafe_inline=csp_unsafe_inline,
        csp_unsafe_eval=csp_unsafe_eval,
        csp_has_frame_ancestors=csp_frame_ancestors,
        csp_has_object_src_none=csp_object_none,
        headers=findings,
        cookies=cookies,
        info_leak_headers=info_leak_headers,
        recommendations=recommendations,
        tls=tls_info,
    )


def _looks_like_html(body: bytes, content_type: str) -> bool:
    ct_low = (content_type or "").lower()
    if "text/html" in ct_low or "application/xhtml" in ct_low:
        return True
    head = body[:256].lstrip().lower()
    return head.startswith((b"<!doctype html", b"<html", b"<head"))


def is_valid_text_metadata_response(resp: Optional[HttpResponse]) -> bool:
    """Return True if response is a real 2xx non-empty non-HTML text file."""
    if resp is None or resp.error is not None:
        return False
    if not (200 <= resp.status_code < 300):
        return False
    if not resp.body or not resp.body.strip():
        return False
    if _looks_like_html(resp.body, resp.content_type):
        return False
    return True


def is_valid_mcp_well_known(resp: Optional[HttpResponse]) -> Tuple[bool, bool]:
    """Return (present, valid_json) for /.well-known/mcp."""
    if resp is None or resp.error is not None:
        return False, False
    if not (200 <= resp.status_code < 300):
        return False, False
    if not resp.body or not resp.body.strip() or _looks_like_html(resp.body, resp.content_type):
        return False, False
    try:
        parsed = json.loads(resp.text())
        return True, isinstance(parsed, dict)
    except ValueError:
        return True, False


def is_valid_sitemap_response(resp: Optional[HttpResponse]) -> Tuple[bool, int]:
    """Check whether response is an XML or text sitemap and estimate URL entries."""
    if resp is None or resp.error is not None:
        return False, 0
    if not (200 <= resp.status_code < 300):
        return False, 0
    if not resp.body or not resp.body.strip() or _looks_like_html(resp.body, resp.content_type):
        return False, 0

    text = resp.text()
    low = text.lower()
    if "<urlset" in low or "<sitemapindex" in low:
        return True, len(_SITEMAP_LOC_RE.findall(text))
    if "text/plain" in (resp.content_type or "").lower():
        urls = [
            line.strip()
            for line in text.splitlines()
            if line.strip().startswith(("https://", "http://"))
        ]
        if urls:
            return True, len(urls)
    return False, 0


def parse_robots_txt(robots_text: str) -> Tuple[Dict[str, str], List[str]]:
    """Parse RFC 9309 robots.txt rules for key AI bots and extract Sitemap URLs."""
    groups: List[Tuple[List[str], List[Tuple[str, str]]]] = []
    current_agents: List[str] = []
    current_rules: List[Tuple[str, str]] = []
    sitemaps: List[str] = []

    for raw_line in robots_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key_raw, val_raw = line.split(":", 1)
        key = key_raw.strip().lower()
        val = val_raw.strip()

        if key == "sitemap":
            if val and val not in sitemaps:
                sitemaps.append(val)
            continue
        if key == "user-agent":
            if current_agents and current_rules:
                groups.append((current_agents, current_rules))
                current_agents = []
                current_rules = []
            if val:
                current_agents.append(val.lower())
        elif key in ("allow", "disallow"):
            if current_agents:
                current_rules.append((key, val))

    if current_agents:
        groups.append((current_agents, current_rules))

    def _eval_bot(bot_name: str) -> str:
        bot_low = bot_name.lower()
        matched_rules: List[Tuple[str, str]] = []
        for agents, rules in groups:
            if bot_low in agents:
                matched_rules.extend(rules)
        if not matched_rules:
            for agents, rules in groups:
                if "*" in agents:
                    matched_rules.extend(rules)
        if not matched_rules:
            return "not_specified"
        has_root_disallow = any(k == "disallow" and v == "/" for k, v in matched_rules)
        has_other_disallow = any(
            k == "disallow" and v not in ("", "/") for k, v in matched_rules
        )
        has_root_allow = any(k == "allow" and v == "/" for k, v in matched_rules)
        if has_root_disallow and not has_root_allow:
            return "disallowed"
        if has_other_disallow:
            return "partial"
        return "allowed"

    policies = {bot: _eval_bot(bot) for bot in AI_BOT_NAMES}
    return policies, sitemaps


def analyze_ai_readiness(
    page: ParsedPage,
    llms_resp: Optional[HttpResponse],
    llms_full_resp: Optional[HttpResponse],
    well_known_mcp_resp: Optional[HttpResponse],
    robots_resp: Optional[HttpResponse],
) -> AiReadinessResult:
    """Evaluate AI-agent discovery signals: llms.txt, robots.txt bots, .well-known/mcp, JSON-LD."""
    score = 0

    llms_present = is_valid_text_metadata_response(llms_resp)
    llms_bytes = len(llms_resp.body) if llms_present and llms_resp else 0
    if llms_present:
        score += 25

    llms_full_present = is_valid_text_metadata_response(llms_full_resp)
    llms_full_bytes = len(llms_full_resp.body) if llms_full_present and llms_full_resp else 0
    if llms_full_present:
        score += 10

    mcp_present, mcp_valid_json = is_valid_mcp_well_known(well_known_mcp_resp)
    if mcp_present:
        score += 20 if mcp_valid_json else 10

    robots_present = is_valid_text_metadata_response(robots_resp)
    if robots_present and robots_resp is not None:
        policies, sitemaps = parse_robots_txt(robots_resp.text())
        score += 10
        allowed_cnt = sum(1 for v in policies.values() if v in ("allowed", "not_specified"))
        if allowed_cnt >= len(AI_BOT_NAMES) - 1:
            score += 10
        elif allowed_cnt >= 3:
            score += 5
    else:
        policies = {bot: "not_specified" for bot in AI_BOT_NAMES}
        sitemaps = []

    if page.json_ld_count > 0:
        score += 15
    if page.semantic_landmarks_present:
        score += 10

    return AiReadinessResult(
        score=max(0, min(100, score)),
        llms_txt_present=llms_present,
        llms_txt_status=llms_resp.status_code if llms_resp else None,
        llms_txt_bytes=llms_bytes,
        llms_full_txt_present=llms_full_present,
        llms_full_txt_status=llms_full_resp.status_code if llms_full_resp else None,
        llms_full_txt_bytes=llms_full_bytes,
        well_known_mcp_present=mcp_present,
        well_known_mcp_status=well_known_mcp_resp.status_code if well_known_mcp_resp else None,
        well_known_mcp_valid_json=mcp_valid_json,
        robots_txt_present=robots_present,
        robots_txt_status=robots_resp.status_code if robots_resp else None,
        robots_ai_bot_policies=policies,
        robots_sitemaps=sitemaps,
        json_ld_count=page.json_ld_count,
        json_ld_types=list(page.json_ld_types),
        semantic_landmarks_present=page.semantic_landmarks_present,
    )


def analyze_seo(
    page: ParsedPage,
    sitemap_resp: Optional[HttpResponse],
) -> SeoResult:
    """Compute deterministic 0-100 Technical SEO score from parsed HTML and sitemap."""
    score = 0
    title = page.title
    title_len = len(title) if title else 0
    if not title:
        title_status = "missing"
    elif 30 <= title_len <= 65:
        title_status = "optimal"
        score += 20
    elif title_len < 30:
        title_status = "short"
        score += 12
    else:
        title_status = "long"
        score += 12

    desc = page.meta_description
    desc_len = len(desc) if desc else 0
    if not desc:
        desc_status = "missing"
    elif 70 <= desc_len <= 165:
        desc_status = "optimal"
        score += 16
    elif desc_len < 70:
        desc_status = "short"
        score += 10
    else:
        desc_status = "long"
        score += 10

    canonical_present = bool(page.canonical_url)
    if canonical_present:
        score += 12

    og_complete = all(bool(page.open_graph.get(k)) for k in ("og:title", "og:description", "og:image"))
    score += sum(4 for k in ("og:title", "og:description", "og:image") if page.open_graph.get(k))

    if page.twitter_card.get("twitter:card"):
        score += 6

    h1_count = len(page.h1_texts)
    if h1_count == 1:
        score += 12
    elif h1_count > 1:
        score += 7

    if page.html_lang:
        score += 7
    if page.viewport_present:
        score += 5

    sitemap_present, sitemap_count = is_valid_sitemap_response(sitemap_resp)
    if sitemap_present:
        score += 10

    noindex = "noindex" in (page.robots_meta or "").lower()
    if noindex:
        score = max(0, score - 15)

    return SeoResult(
        score=max(0, min(100, score)),
        title=title,
        title_length=title_len,
        title_status=title_status,
        meta_description=desc,
        meta_description_length=desc_len,
        meta_description_status=desc_status,
        canonical_url=page.canonical_url,
        canonical_present=canonical_present,
        robots_meta=page.robots_meta,
        noindex_detected=noindex,
        html_lang=page.html_lang,
        h1_count=h1_count,
        h1_texts=page.h1_texts[:3],
        open_graph=dict(page.open_graph),
        twitter_card=dict(page.twitter_card),
        viewport_present=page.viewport_present,
        sitemap_present=sitemap_present,
        sitemap_status=sitemap_resp.status_code if sitemap_resp else None,
        sitemap_url_count_estimate=sitemap_count,
    )


def sanitize_response_headers(
    headers: Dict[str, str],
    set_cookie_count: int = 0,
) -> Dict[str, str]:
    """Return Zero-PII normalized headers with raw Set-Cookie values redacted."""
    sanitized: Dict[str, str] = {}
    for key, val in sorted(headers.items()):
        low = key.lower()
        if low == "set-cookie":
            sanitized["set-cookie"] = f"[REDACTED: {set_cookie_count} cookie(s); see security.cookies]"
        elif low in ("authorization", "cookie", "proxy-authorization"):
            sanitized[low] = "[REDACTED]"
        else:
            sanitized[low] = scrub_pii_str(val)
    return sanitized
