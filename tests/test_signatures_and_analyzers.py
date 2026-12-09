"""Unit tests for 120+ tech signatures, CSP/HSTS A+-F grading, Zero-PII, and AI readiness."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.analyzers import (
    analyze_ai_readiness,
    analyze_security_headers,
    analyze_seo,
    classify_access_state,
    detect_tech_stack,
    parse_html_page,
    parse_set_cookies,
    sanitize_response_headers,
)
from src.models import HttpResponse, TlsInfo, scrub_pii


SAMPLE_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Acme Cloud Platform - Developer Infrastructure</title>
  <meta name="description" content="Acme Cloud Platform helps engineering teams deploy serverless APIs and real-time analytics globally.">
  <meta name="generator" content="WordPress 6.5.2">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta property="og:title" content="Acme Cloud">
  <meta property="og:description" content="Serverless APIs">
  <meta property="og:image" content="https://acme.example/og.png">
  <meta name="twitter:card" content="summary_large_image">
  <link rel="canonical" href="https://acme.example/">
  <link rel="stylesheet" href="https://cdn.example/tailwind.min.css">
  <script src="https://acme.example/_next/static/chunks/main.js"></script>
  <script src="https://js.stripe.com/v3/"></script>
  <script src="https://www.googletagmanager.com/gtag/js?id=G-ABC1234567"></script>
  <script src="https://cdn.auth0.com/js/auth0/9.11/auth0.min.js"></script>
  <script type="application/ld+json">
    {"@context": "https://schema.org", "@type": "SoftwareApplication", "name": "Acme"}
  </script>
</head>
<body>
  <main><h1>Deploy Globally in Seconds</h1></main>
  <script id="__NEXT_DATA__" type="application/json">{}</script>
  <div data-reactroot="">Contact support@acme.example or +1-555-234-5678</div>
</body>
</html>
"""


class TestSignaturesAndAnalyzers(unittest.TestCase):
    def test_detects_multi_category_tech_stack_and_versions(self) -> None:
        resp = HttpResponse(
            url="https://acme.example/",
            final_url="https://acme.example/",
            status_code=200,
            headers={
                "server": "cloudflare",
                "cf-ray": "881234abcd-LAX",
                "x-powered-by": "Next.js",
            },
            set_cookie_headers=["__cf_bm=secret_cookie_val; Path=/; Secure; HttpOnly; SameSite=Lax"],
            body=SAMPLE_HTML.encode("utf-8"),
            content_type="text/html; charset=utf-8",
        )
        page = parse_html_page(SAMPLE_HTML)
        cookies = parse_set_cookies(resp.set_cookie_headers)
        signals = detect_tech_stack(resp, page, SAMPLE_HTML, cookies)
        ids = {s.id: s for s in signals}

        for expected in ("nextjs", "react", "tailwindcss", "wordpress", "cloudflare", "stripe", "google_analytics", "auth0"):
            self.assertIn(expected, ids, f"Missing expected tech {expected}")
        self.assertEqual(ids["wordpress"].version, "6.5.2")
        self.assertGreaterEqual(ids["nextjs"].confidence, 85)

    def test_zero_pii_scrubbing_and_cookie_redaction(self) -> None:
        raw = "Reach alice@example.com or +1 415-555-1234 with ?token=supersecret123"
        cleaned = scrub_pii(raw)
        self.assertNotIn("alice@example.com", cleaned)
        self.assertNotIn("415-555-1234", cleaned)
        self.assertNotIn("supersecret123", cleaned)

        cookies = parse_set_cookies([
            "session_id=top_secret_session_value; Secure; HttpOnly; SameSite=Strict"
        ])
        self.assertEqual(len(cookies), 1)
        self.assertEqual(cookies[0].name, "session_id")
        self.assertTrue(cookies[0].secure)
        self.assertTrue(cookies[0].http_only)
        self.assertEqual(cookies[0].same_site, "Strict")

        sanitized = sanitize_response_headers(
            {"set-cookie": "session_id=top_secret_session_value; Secure", "server": "nginx"},
            set_cookie_count=1,
        )
        self.assertNotIn("top_secret_session_value", sanitized["set-cookie"])

    def test_security_header_grading_a_plus_and_f(self) -> None:
        strong_resp = HttpResponse(
            url="https://secure.example/",
            final_url="https://secure.example/",
            status_code=200,
            headers={
                "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
                "content-security-policy": "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
                "x-content-type-options": "nosniff",
                "x-frame-options": "DENY",
                "referrer-policy": "strict-origin-when-cross-origin",
                "permissions-policy": "geolocation=(), microphone=()",
                "cross-origin-opener-policy": "same-origin",
                "cross-origin-resource-policy": "same-origin",
            },
            set_cookie_headers=["sid=abc; Secure; HttpOnly; SameSite=Strict"],
        )
        tls_ok = TlsInfo(checked=True, protocol="TLSv1.3", status="valid", days_until_expiry=90)
        res_a_plus = analyze_security_headers(
            strong_resp, parse_set_cookies(strong_resp.set_cookie_headers), tls_ok, is_https=True
        )
        self.assertEqual(res_a_plus.grade, "A+")
        self.assertEqual(res_a_plus.score, 100)

        weak_resp = HttpResponse(
            url="https://weak.example/",
            final_url="https://weak.example/",
            status_code=200,
            headers={"server": "Apache/2.4.49", "x-powered-by": "PHP/7.4.0"},
        )
        tls_exp = TlsInfo(checked=True, protocol="TLSv1.2", status="expired", is_expired=True)
        res_f = analyze_security_headers(weak_resp, [], tls_exp, is_https=True)
        self.assertEqual(res_f.grade, "F")

    def test_graceful_403_429_and_challenge_classification(self) -> None:
        r_429 = HttpResponse(url="https://a.test/", final_url="https://a.test/", status_code=429, headers={})
        self.assertEqual(classify_access_state(r_429, ""), "rate_limited")

        r_cf = HttpResponse(
            url="https://a.test/",
            final_url="https://a.test/",
            status_code=403,
            headers={"cf-mitigated": "challenge", "server": "cloudflare"},
        )
        self.assertEqual(classify_access_state(r_cf, "Just a moment..."), "challenge_blocked")

        r_403 = HttpResponse(url="https://a.test/", final_url="https://a.test/", status_code=403, headers={})
        self.assertEqual(classify_access_state(r_403, "Forbidden"), "forbidden")

    def test_ai_readiness_and_seo(self) -> None:
        page = parse_html_page(SAMPLE_HTML)
        llms = HttpResponse(url="u", final_url="u", status_code=200, headers={}, body=b"# Acme\n> Docs", content_type="text/plain")
        mcp = HttpResponse(url="u", final_url="u", status_code=200, headers={}, body=b'{"mcpVersion":"2024-11-05"}', content_type="application/json")
        robots = HttpResponse(
            url="u",
            final_url="u",
            status_code=200,
            headers={},
            body=b"User-agent: GPTBot\nAllow: /\nUser-agent: ClaudeBot\nDisallow: /\nSitemap: https://acme.example/sitemap.xml\n",
            content_type="text/plain",
        )
        sitemap = HttpResponse(
            url="u",
            final_url="u",
            status_code=200,
            headers={},
            body=b"<urlset><url><loc>https://acme.example/</loc></url></urlset>",
            content_type="application/xml",
        )
        ai = analyze_ai_readiness(page, llms, None, mcp, robots)
        self.assertTrue(ai.llms_txt_present)
        self.assertTrue(ai.well_known_mcp_present)
        self.assertTrue(ai.well_known_mcp_valid_json)
        self.assertEqual(ai.robots_ai_bot_policies["GPTBot"], "allowed")
        self.assertEqual(ai.robots_ai_bot_policies["ClaudeBot"], "disallowed")
        self.assertEqual(ai.json_ld_types, ["SoftwareApplication"])

        seo = analyze_seo(page, sitemap)
        self.assertTrue(seo.sitemap_present)
        self.assertEqual(seo.sitemap_url_count_estimate, 1)
        self.assertGreaterEqual(seo.score, 80)


if __name__ == "__main__":
    unittest.main()
