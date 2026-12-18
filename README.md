# Website Tech Stack, Security Headers (A+–F) & AI Readiness MCP

A zero-browser, pure Python standard-library **Website Tech Stack Detector**, **CSP/HSTS Security Header Grader (`A+` to `F`)**, **TLS/SSL Inspector**, and **AI-Agent Readiness Auditor** packaged as an **Apify Actor**, **`uvx`-installable CLI**, and **Hosted / Stdio MCP Server**.

> **Run 24×7 Hosted or Upgrade Your Workflow:**
> - **Run Hosted on Apify Store / Cloud MCP:** [Apify Store (`devpulse_labs/website-tech-stack-headers-mcp`)](https://apify.com/devpulse_labs/website-tech-stack-headers-mcp) · [One-Click Hosted MCP (`mcp.apify.com`)](https://mcp.apify.com/?actors=devpulse_labs/website-tech-stack-headers-mcp) · [GitHub Source](https://github.com/allengoldon/website-tech-stack-headers-mcp)
> - **Deliver White-Label Client Audits for AI Readiness (llms.txt), SEO & Security Headers?** → [**AI GEO & Technical SEO Audit Agency Kit**](https://havsoul.gumroad.com/l/ai-geo-audit-agency-kit) · [**Live White-Label Agency Report Preview (`Cmd/Ctrl+P` → PDF)**](https://allengoldon.github.io/previews/ai-geo-agency-audit-report.html)
> - **Get All 10+ Engineering, GEO, DevSecOps & MCP Kits (Save 60%+):** → [**DevPulse All-Access Bundle ($99 Solo / $149 Team)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle)
> - **Enforce Automated GitHub CI/CD PR Blocking Gates:** → [**DevPulse AI-Ready PR Gate (GitHub Marketplace)**](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate)

Built for security engineers, technical SEO teams, competitive intelligence researchers, SaaS lead enrichment pipelines, and autonomous AI agents that need deterministic HTTP/HTML/header/script/meta/cookie fingerprinting without browser overhead, paid API keys, or anti-bot bypasses.

---

## Live Sample Output (Real Engine JSON + `TECH_STACK_AUDIT_BRIEF.md`)

Running `website-tech-stack-headers-mcp` fingerprints 120+ web technologies, grades CSP/HSTS security headers (`A+`–`F`), and scores AI readiness & SEO in one HTTP pass:

```json
{
  "hostname": "www.python.org",
  "status": "ok",
  "httpStatusCode": 200,
  "techCount": 5,
  "topTechnologies": "Fastly, Nginx, Django, Google Analytics (GA4), jQuery",
  "securityGrade": "A",
  "securityScore": 90,
  "hstsPresent": true,
  "cspPresent": true,
  "tlsProtocol": "TLSv1.3",
  "aiReadinessScore": 75,
  "llmsTxtPresent": false,
  "robotsTxtPresent": true,
  "seoScore": 92,
  "sitemapPresent": true,
  "finalUrl": "https://www.python.org/"
}
```

Sample `TECH_STACK_AUDIT_BRIEF.md` Executive Summary Table:

| Hostname | Status | HTTP | Techs | Security Grade | AI Score | SEO Score | Top Stack |
| --- | --- | ---: | ---: | :---: | ---: | ---: | --- |
| `www.python.org` | ok | 200 | 5 | A (90) | 75 | 92 | Fastly, Nginx, Django, Google Analytics (GA4), jQuery |

---

## Key Capabilities

- **120+ Deterministic Tech Stack Fingerprints (Zero Browser):**
  - **Frontend Frameworks & Libraries:** React, Next.js, Vue.js, Nuxt.js, Angular, Svelte, SvelteKit, Astro, Remix, Gatsby, SolidJS, Qwik, Preact, Alpine.js, HTMX, jQuery, Ember.js, Backbone.js.
  - **UI / CSS Frameworks:** Tailwind CSS, Bootstrap, Material UI (MUI), Chakra UI, Bulma, Ant Design, DaisyUI, ZURB Foundation.
  - **CMS, E-Commerce & Static Site Generators:** WordPress, WooCommerce, Shopify, Wix, Squarespace, Webflow, Ghost, Drupal, Joomla, Magento, Hugo, Jekyll, Eleventy (11ty), Docusaurus, MkDocs, Sphinx, Framer, HubSpot CMS, Contentful, Sanity, Strapi, Prismic.
  - **Backend, Runtimes & Web Servers:** Express (Node.js), Django, Flask, FastAPI, Ruby on Rails, Laravel, Symfony, ASP.NET, Spring Boot, PHP, Nginx, Apache HTTP Server, LiteSpeed, Caddy, Gunicorn, Uvicorn, Envoy, OpenResty.
  - **CDN, WAF, Edge & Cloud Hosting:** Cloudflare, Fastly, Akamai, Amazon CloudFront, Amazon S3, Vercel, Netlify, GitHub Pages, Google Cloud Edge (GFE), Azure Front Door, BunnyCDN, Sucuri WAF, Imperva, DataDome, AWS WAF.
  - **Payments & Billing:** Stripe, PayPal, Braintree, Adyen, Square, Paddle, Lemon Squeezy, Chargebee, Recurly, Razorpay, Klarna, Shop Pay.
  - **Analytics, Tag Managers & Observability:** Google Analytics (GA4), Google Tag Manager, Plausible, Fathom, PostHog, Mixpanel, Amplitude, Segment, Hotjar, Microsoft Clarity, Matomo, Sentry, Datadog RUM, New Relic, Cloudflare Web Analytics.
  - **Authentication & Identity:** Auth0, Clerk, Okta, Firebase, Supabase, AWS Cognito, WorkOS, Keycloak.
  - **Bot Protection, Search & Widgets:** Cloudflare Turnstile, Google reCAPTCHA, hCaptcha, Intercom, Zendesk, Crisp Chat, Algolia Search, Drift.
- **CSP & HSTS Security Header Grading (`A+` to `F`):**
  - Evaluates `Strict-Transport-Security` (`max-age`, `includeSubDomains`, `preload`), `Content-Security-Policy` (directive count, `unsafe-inline`, `unsafe-eval`, `frame-ancestors`, `object-src 'none'`), `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, server/framework version leakage (`Server`, `X-Powered-By`), and `Set-Cookie` attributes (`Secure`, `HttpOnly`, `SameSite`).
  - Inspects TLS protocol version (`TLSv1.3` / `TLSv1.2`), cipher suite, certificate issuer, SANs, and days until expiry.
- **AI-Agent Readiness & Technical SEO:**
  - Probes `/llms.txt`, `/llms-full.txt`, `/.well-known/mcp` (including JSON validation), `/robots.txt` AI crawler rules (`GPTBot`, `OAI-SearchBot`, `ClaudeBot`, `PerplexityBot`, `Google-Extended`, `CCBot`, `Applebot-Extended`), `Schema.org` JSON-LD types, semantic landmarks, `<title>`, meta description, canonical, OpenGraph, Twitter Card, and `/sitemap.xml`.
- **Executive Markdown Report (`TECH_STACK_AUDIT_BRIEF.md`):**
  - Generates a crisp, ready-to-share audit brief with summary metrics, technology breakdown by category, security header grades, and top remediation actions.
- **Strict SSRF, Graceful 403/429 & Zero-PII Compliance:**
  - Public HTTPS/HTTP GET only with DNS-pinned connections blocking loopback, RFC1918 private, link-local, CGNAT, cloud IMDS (`169.254.169.254`, `fd00:ec2::254`), obfuscated IP literals, and internal redirects.
  - Gracefully reports HTTP `403`, `429`, and WAF/anti-bot challenges (`challenge_blocked`) without attempting any bypass.
  - Redacts emails, phone numbers, sensitive query params, and raw `Set-Cookie` values (exposing only cookie names and security flags).

---

## Quick Start (`uvx` Zero-Install MCP & CLI)

Run directly as a stdio MCP server using **`uvx`** (no manual cloning required):

```bash
uvx --from git+https://github.com/allengoldon/website-tech-stack-headers-mcp website-tech-stack-headers-mcp --mcp
```

Or run locally from source (Python 3.9+ stdlib only, zero external runtime dependencies):

```bash
python3 -B -m src.main --mcp
```

Or start the Hosted Streamable JSON-RPC 2.0 HTTP MCP server (also auto-enabled on Apify Standby):

```bash
python3 -B -m src.main --mcp-http --http-host 127.0.0.1 --http-port 8080
```

### Claude Desktop / Cursor / Windsurf MCP Config (`uvx`)

```json
{
  "mcpServers": {
    "website-tech-stack-headers": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/allengoldon/website-tech-stack-headers-mcp",
        "website-tech-stack-headers-mcp",
        "--mcp"
      ]
    }
  }
}
```

### Exposed MCP Tools & Resources

- **`fingerprint_websites`**: Full tech stack detection (120+ signatures), CSP/HSTS `A+`–`F` security grading, TLS inspection, AI-agent readiness, and SEO audit.
- **`audit_security_headers`**: Focused CSP, HSTS, security header (`A+`–`F`), cookie flags, and TLS check for a single public URL.
- **`check_ai_agent_readiness`**: Focused `/llms.txt`, `/llms-full.txt`, `/.well-known/mcp`, `/robots.txt` AI bot policy, and Schema.org JSON-LD check.
- **`get_tech_stack_audit_brief`**: Generates `TECH_STACK_AUDIT_BRIEF.md` executive Markdown brief.
- **`list_tech_signatures`**: Lists all 120+ supported technology fingerprint signatures grouped by category.
- **Resources:** `tech-stack-mcp://catalog` and `tech-stack-mcp://pricing`.

---

## Standalone CLI Usage

```bash
# Fingerprint websites and print human-readable summary
python3 -B -m src.main --urls https://example.com/,https://www.python.org/

# Export JSON dataset, summary, and TECH_STACK_AUDIT_BRIEF.md
python3 -B -m src.main \
  --urls https://example.com/,https://www.python.org/ \
  --output-dir ./out \
  --markdown
```

---

## Pay-Per-Event (PPE) Pricing

| Event Name | Description | Unit Price (USD) |
| --- | --- | ---: |
| `actor-start` | Charged once when an audit run initializes | `$0.005` |
| `site-fingerprinted` | Charged per public HTTPS/HTTP website fingerprinted and audited | `$0.004` |
| `tech-signal-emitted` | Charged per unique verified technology fingerprint emitted | `$0.002` |

Example run (2 websites audited, 8 total technology signals detected):
`$0.005 + 2 × $0.004 + 8 × $0.002 = $0.029`.

---

## Input Parameters

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `urls` | stringList | `["https://example.com/", "https://www.python.org/"]` | Public HTTPS/HTTP URLs to fingerprint and audit. |
| `checkSecurityHeaders` | boolean | `true` | Grade CSP, HSTS, security headers (`A+`–`F`), and cookie flags. |
| `checkTls` | boolean | `true` | Inspect TLS protocol, cipher, issuer, SANs, and expiry. |
| `checkAiReadiness` | boolean | `true` | Probe `/llms.txt`, `/.well-known/mcp`, `/robots.txt` AI bots, and JSON-LD. |
| `checkSeo` | boolean | `true` | Audit title, meta description, canonical, OpenGraph, Twitter Card, and `/sitemap.xml`. |
| `includeRawHeaders` | boolean | `false` | Include sanitized response headers (with `Set-Cookie` values redacted). |
| `maxUrls` | integer | `20` | Maximum URLs per run (`1–50`). |
| `timeoutSeconds` | integer | `12` | Socket/TLS timeout in seconds (`3–30`). |
| `maxHtmlBytes` | integer | `1500000` | Maximum HTML bytes read per response (`65536–5000000`). |
| `maxRedirects` | integer | `5` | Maximum redirect hops (`0–10`; each hop is SSRF-validated). |
| `maxBudgetUsd` | number | `null` | Optional finite PPE spending cap in USD (`null` = unlimited). |

---

## License

MIT License — maintained by DevPulse Labs (`allengoldon`).

---

## Upgrade to Production Automation, White-Label Packs & 24×7 Hosted MCP

- **Vertical Toolkit:** [**AI GEO & Technical SEO Audit Agency Kit**](https://havsoul.gumroad.com/l/ai-geo-audit-agency-kit) — Includes client-ready white-label HTML/PDF audit report templates, `llms.txt` & Schema.org remediation checklists, security header playbooks, and Apify MCP bridge scripts.
- **Full 10-in-1 Engineering, FinOps, GEO & DevSecOps Suite (Save 60%+):** Unlock the [**DevPulse All-Access Bundle ($99 Solo / $149 Team)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle).
- **Automated GitHub CI/CD PR Blocking Gate:** Enforce OpenAPI diffs, security headers, `llms.txt`, and SSRF checks on every PR with [**DevPulse AI-Ready PR Gate (GitHub Marketplace)**](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate).
- **24×7 Hosted Cloud MCP & Apify Store:** Run zero-config scheduled jobs on [Apify Store (`devpulse_labs/website-tech-stack-headers-mcp`)](https://apify.com/devpulse_labs/website-tech-stack-headers-mcp) or wire Claude Desktop, Cursor, and Windsurf directly to [`https://mcp.apify.com/?actors=devpulse_labs/website-tech-stack-headers-mcp`](https://mcp.apify.com/?actors=devpulse_labs/website-tech-stack-headers-mcp) · [GitHub Source](https://github.com/allengoldon/website-tech-stack-headers-mcp).
