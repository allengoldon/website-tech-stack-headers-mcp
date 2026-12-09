"""Data models, Zero-PII scrubbers, and configuration for Website Tech Stack & Security Headers MCP."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

DEFAULT_USER_AGENT = (
    "WebsiteTechStackHeadersMCP/0.1.0 "
    "(+https://github.com/allengoldon/website-tech-stack-headers-mcp)"
)

AI_BOT_NAMES = (
    "GPTBot",
    "OAI-SearchBot",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
    "CCBot",
    "Applebot-Extended",
)

SECURITY_HEADER_NAMES = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
)

_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
)
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[\s.\-]?)?(?:\(\d{2,4}\)[\s.\-]?|\d{2,4}[\s.\-])\d{3,4}[\s.\-]?\d{4}(?!\w)"
)
_QUERY_TOKEN_RE = re.compile(
    r"([?&](?:token|key|api_key|apikey|secret|auth|session|email)=)[^&\s]+",
    re.IGNORECASE,
)


def scrub_pii(text: Optional[str]) -> Optional[str]:
    """Redact emails, phone numbers, and sensitive query parameters from text."""
    if text is None:
        return None
    cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    cleaned = _PHONE_RE.sub("[REDACTED_PHONE]", cleaned)
    cleaned = _QUERY_TOKEN_RE.sub(r"\1[REDACTED]", cleaned)
    return cleaned


def scrub_pii_str(text: str) -> str:
    """Redact PII from a guaranteed non-None string."""
    res = scrub_pii(text)
    return res if res is not None else ""


def parse_optional_budget_usd(raw_value: Any) -> Optional[float]:
    """Parse optional budget USD into a finite non-negative float or None (unlimited)."""
    if raw_value is None or raw_value == "":
        return None
    try:
        val = float(raw_value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(val):
        return None
    if val < 0.0:
        return 0.0
    return val


@dataclass(frozen=True)
class AuditConfig:
    """Normalized execution configuration for a website tech stack & header audit run."""

    urls: List[str]
    check_security_headers: bool = True
    check_tls: bool = True
    check_ai_readiness: bool = True
    check_seo: bool = True
    include_raw_headers: bool = False
    max_urls: int = 20
    timeout_seconds: float = 12.0
    max_html_bytes: int = 1_500_000
    max_redirects: int = 5
    max_budget_usd: Optional[float] = None


@dataclass
class HttpResponse:
    """Bounded HTTP/HTTPS GET response payload."""

    url: str
    final_url: str
    status_code: int
    headers: Dict[str, str]
    set_cookie_headers: List[str] = field(default_factory=list)
    body: bytes = b""
    content_type: str = ""
    truncated: bool = False
    elapsed_ms: int = 0
    redirect_chain: List[str] = field(default_factory=list)
    error: Optional[str] = None

    def text(self, max_chars: int = 1_500_000) -> str:
        """Decode body safely as UTF-8/latin-1."""
        if not self.body:
            return ""
        charset = "utf-8"
        if "charset=" in self.content_type.lower():
            part = self.content_type.lower().split("charset=", 1)[1]
            candidate = part.split(";", 1)[0].strip().strip("\"'")
            if candidate:
                charset = candidate
        try:
            decoded = self.body.decode(charset, errors="replace")
        except LookupError:
            decoded = self.body.decode("utf-8", errors="replace")
        return decoded[:max_chars]


@dataclass
class TlsInfo:
    """TLS/SSL handshake and certificate inspection summary."""

    checked: bool = False
    hostname: str = ""
    port: int = 443
    protocol: Optional[str] = None
    cipher_name: Optional[str] = None
    subject_cn: Optional[str] = None
    issuer: Optional[str] = None
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    days_until_expiry: Optional[int] = None
    san_count: int = 0
    san_sample: List[str] = field(default_factory=list)
    is_expired: bool = False
    status: str = "skipped"
    error: Optional[str] = None

    def to_camel_dict(self) -> Dict[str, Any]:
        return {
            "checked": self.checked,
            "hostname": self.hostname,
            "port": self.port,
            "protocol": self.protocol,
            "cipherName": self.cipher_name,
            "subjectCn": scrub_pii(self.subject_cn),
            "issuer": scrub_pii(self.issuer),
            "notBefore": self.not_before,
            "notAfter": self.not_after,
            "daysUntilExpiry": self.days_until_expiry,
            "sanCount": self.san_count,
            "sanSample": list(self.san_sample),
            "isExpired": self.is_expired,
            "status": self.status,
            "error": scrub_pii(self.error),
        }


@dataclass(frozen=True)
class TechSignal:
    """Single fingerprinted technology detected on a website."""

    id: str
    name: str
    category: str
    confidence: int
    evidence_sources: List[str]
    matched_patterns: List[str]
    version: Optional[str] = None
    website: Optional[str] = None

    def to_camel_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "confidence": self.confidence,
            "version": self.version,
            "website": self.website,
            "evidenceSources": list(self.evidence_sources),
            "matchedPatterns": list(self.matched_patterns),
        }


@dataclass(frozen=True)
class CookieSecuritySummary:
    """Zero-PII security flag summary for a Set-Cookie header (values omitted)."""

    name: str
    secure: bool
    http_only: bool
    same_site: Optional[str]

    def to_camel_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "secure": self.secure,
            "httpOnly": self.http_only,
            "sameSite": self.same_site,
        }


@dataclass(frozen=True)
class SecurityHeaderFinding:
    """Deterministic assessment of a single HTTP security header."""

    header: str
    present: bool
    status: str  # "strong" | "adequate" | "weak" | "missing" | "leak"
    points_awarded: int
    points_possible: int
    value_preview: Optional[str]
    recommendation: Optional[str] = None

    def to_camel_dict(self) -> Dict[str, Any]:
        return {
            "header": self.header,
            "present": self.present,
            "status": self.status,
            "pointsAwarded": self.points_awarded,
            "pointsPossible": self.points_possible,
            "valuePreview": scrub_pii(self.value_preview),
            "recommendation": self.recommendation,
        }


@dataclass
class SecurityAuditResult:
    """CSP, HSTS, security headers (A+-F), cookie flags, and TLS audit result."""

    score: int
    grade: str  # A+, A, B, C, D, F
    hsts_present: bool = False
    hsts_max_age: Optional[int] = None
    hsts_include_subdomains: bool = False
    hsts_preload: bool = False
    csp_present: bool = False
    csp_directives_count: int = 0
    csp_unsafe_inline: bool = False
    csp_unsafe_eval: bool = False
    csp_has_frame_ancestors: bool = False
    csp_has_object_src_none: bool = False
    headers: Dict[str, SecurityHeaderFinding] = field(default_factory=dict)
    cookies: List[CookieSecuritySummary] = field(default_factory=list)
    info_leak_headers: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    tls: TlsInfo = field(default_factory=TlsInfo)

    def to_camel_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "grade": self.grade,
            "hstsPresent": self.hsts_present,
            "hstsMaxAge": self.hsts_max_age,
            "hstsIncludeSubdomains": self.hsts_include_subdomains,
            "hstsPreload": self.hsts_preload,
            "cspPresent": self.csp_present,
            "cspDirectivesCount": self.csp_directives_count,
            "cspUnsafeInline": self.csp_unsafe_inline,
            "cspUnsafeEval": self.csp_unsafe_eval,
            "cspHasFrameAncestors": self.csp_has_frame_ancestors,
            "cspHasObjectSrcNone": self.csp_has_object_src_none,
            "headers": {k: v.to_camel_dict() for k, v in self.headers.items()},
            "cookies": [c.to_camel_dict() for c in self.cookies],
            "infoLeakHeaders": list(self.info_leak_headers),
            "recommendations": list(self.recommendations),
            "tls": self.tls.to_camel_dict(),
        }


@dataclass
class AiReadinessResult:
    """AI-agent readiness signals: llms.txt, robots.txt AI bots, .well-known/mcp, JSON-LD."""

    score: int
    llms_txt_present: bool = False
    llms_txt_status: Optional[int] = None
    llms_txt_bytes: int = 0
    llms_full_txt_present: bool = False
    llms_full_txt_status: Optional[int] = None
    llms_full_txt_bytes: int = 0
    well_known_mcp_present: bool = False
    well_known_mcp_status: Optional[int] = None
    well_known_mcp_valid_json: bool = False
    robots_txt_present: bool = False
    robots_txt_status: Optional[int] = None
    robots_ai_bot_policies: Dict[str, str] = field(default_factory=dict)
    robots_sitemaps: List[str] = field(default_factory=list)
    json_ld_count: int = 0
    json_ld_types: List[str] = field(default_factory=list)
    semantic_landmarks_present: bool = False

    def to_camel_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "llmsTxtPresent": self.llms_txt_present,
            "llmsTxtStatus": self.llms_txt_status,
            "llmsTxtBytes": self.llms_txt_bytes,
            "llmsFullTxtPresent": self.llms_full_txt_present,
            "llmsFullTxtStatus": self.llms_full_txt_status,
            "llmsFullTxtBytes": self.llms_full_txt_bytes,
            "wellKnownMcpPresent": self.well_known_mcp_present,
            "wellKnownMcpStatus": self.well_known_mcp_status,
            "wellKnownMcpValidJson": self.well_known_mcp_valid_json,
            "robotsTxtPresent": self.robots_txt_present,
            "robotsTxtStatus": self.robots_txt_status,
            "robotsAiBotPolicies": dict(self.robots_ai_bot_policies),
            "robotsSitemaps": [scrub_pii_str(s) for s in self.robots_sitemaps],
            "jsonLdCount": self.json_ld_count,
            "jsonLdTypes": list(self.json_ld_types),
            "semanticLandmarksPresent": self.semantic_landmarks_present,
        }


@dataclass
class SeoResult:
    """Technical SEO metadata summary."""

    score: int
    title: Optional[str] = None
    title_length: int = 0
    title_status: str = "missing"
    meta_description: Optional[str] = None
    meta_description_length: int = 0
    meta_description_status: str = "missing"
    canonical_url: Optional[str] = None
    canonical_present: bool = False
    robots_meta: Optional[str] = None
    noindex_detected: bool = False
    html_lang: Optional[str] = None
    h1_count: int = 0
    h1_texts: List[str] = field(default_factory=list)
    open_graph: Dict[str, Optional[str]] = field(default_factory=dict)
    twitter_card: Dict[str, Optional[str]] = field(default_factory=dict)
    viewport_present: bool = False
    sitemap_present: bool = False
    sitemap_status: Optional[int] = None
    sitemap_url_count_estimate: int = 0

    def to_camel_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "title": scrub_pii(self.title),
            "titleLength": self.title_length,
            "titleStatus": self.title_status,
            "metaDescription": scrub_pii(self.meta_description),
            "metaDescriptionLength": self.meta_description_length,
            "metaDescriptionStatus": self.meta_description_status,
            "canonicalUrl": scrub_pii(self.canonical_url),
            "canonicalPresent": self.canonical_present,
            "robotsMeta": scrub_pii(self.robots_meta),
            "noindexDetected": self.noindex_detected,
            "htmlLang": self.html_lang,
            "h1Count": self.h1_count,
            "h1Texts": [scrub_pii_str(t) for t in self.h1_texts],
            "openGraph": {k: scrub_pii(v) for k, v in self.open_graph.items()},
            "twitterCard": {k: scrub_pii(v) for k, v in self.twitter_card.items()},
            "viewportPresent": self.viewport_present,
            "sitemapPresent": self.sitemap_present,
            "sitemapStatus": self.sitemap_status,
            "sitemapUrlCountEstimate": self.sitemap_url_count_estimate,
        }
