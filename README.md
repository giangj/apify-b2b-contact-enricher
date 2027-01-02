# Website Contact Scraper, Email Extractor & B2B Company Enrichment (MCP + Batch)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-giangj-apify-b2b-contact-enricher-955b88c0/badge.svg)](https://www.tensorblock.co/mcp/servers/github-giangj-apify-b2b-contact-enricher-955b88c0)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/giangj/apify-b2b-contact-enricher)
[![giangj/apify-b2b-contact-enricher MCP server](https://glama.ai/mcp/servers/giangj/apify-b2b-contact-enricher/badges/score.svg)](https://glama.ai/mcp/servers/giangj/apify-b2b-contact-enricher)

Fast **HTTP + Cheerio** **Contact Scraper**, **Email Extractor**, and **B2B Company Enrichment** Actor with a built-in **Model Context Protocol (MCP)** server. Enrich up to 100 domains per batch run with zero headless browser overhead—plus live **DNS MX / SPF / DMARC** email deliverability verification and 30+ tech-stack & ad-pixel buying signals.

- **Pay-Per-Event (Zero-Charge-on-Error):** `$0.008` per enriched domain (`$8 / 1,000 domains`), `$0.002` per optional DNS MX/SPF/DMARC check. No `actor-start` fee.
- **Standby MCP Server:** Plug straight into **Claude Desktop**, **Cursor**, **n8n**, or **Make.com** at `/mcp`.
- **Safe & Compliant:** Public pages only, built-in SSRF protection, zero logins/CAPTCHA bypass.

---

## Top Use Cases

- **B2B Cold Outreach & SDR Lead Lists:** Turn raw domain lists from directories or ad libraries into role-classified emails (`sales`, `support`, `hr`, `general`, `personal`), phones, booking links, and LinkedIn URLs.
- **Email Deliverability Pre-Check:** Filter dead domains and identify email hosts (`Google Workspace`, `Microsoft 365`, `Zoho Mail`, `Proton Mail`, `Cloudflare Email`, `Fastmail`, `Mimecast`, `Proofpoint`) plus `SPF`/`DMARC` readiness before launching campaigns.
- **Agency Qualification & Buying Signals:** Spot high-intent companies running `Meta Pixel`, `Google Tag Manager`, `GA4`, `LinkedIn Insight`, `TikTok Pixel`, `HubSpot`, `Salesforce`, `Stripe`, `Shopify`, or active hiring (`isHiring: true`).
- **AI Agent Enrichment Tool (MCP):** Give autonomous research or sales agents instant single-domain and batch contact enrichment with predictable per-domain billing.

---

## Pricing & Cost Comparison

| Option | Price per 1,000 Domains | Headless Proxy Overhead | Charge on Dead/Blocked Sites |
| :--- | :---: | :---: | :---: |
| **This Actor (`domain-enriched`)** | **$8.00** (`$0.008`/domain) | **$0** (HTTP + Cheerio) | **No ($0)** |
| **Optional DNS (`mx-dns-check`)** | **$2.00** (`$0.002`/domain) | **$0** (Native DNS) | **No ($0)** |
| Browser + Residential Proxy Scraper | $25 – $60+ | High (compute + bandwidth) | Usually yes (compute billed) |
| Credit-Based SaaS Enrichment | $50 – $150+ | Monthly seat lock-in | Often burns credits |

Estimate your monthly volume savings with the free [Scraping & MCP Cost Benchmark](https://giangj.github.io/ai-stack-calc-web/?tab=scraping&wl=contacts&rec=10000).

---

## Key Features

- **Role-Classified & De-Obfuscated Emails:** Extracts `mailto:` links, visible text, JSON-LD `Organization`/`contactPoint` emails, and `name [at] domain [dot] com` patterns while filtering out image/asset/Sentry/WixPress junk.
- **Multi-Page Smart Crawl:** Checks the homepage plus prioritized contact, about, team, pricing, careers, and legal pages (configurable `1–8` pages per domain).
- **Live DNS MX / SPF / DMARC Check:** Confirms mail server existence, identifies the email provider, and sets `deliverabilityReady`.
- **30+ Tech & Paid-Ad Fingerprints:** Surfaces marketing pixels, CRMs, analytics, payment stacks, and storefront platforms in one pass.

---

## Batch Actor Input Example

```json
{
  "urls": ["apify.com", "https://example.com"],
  "maxPagesPerDomain": 4,
  "verifyEmailDns": true,
  "maxConcurrency": 5
}
```

## Sample Output (Dataset Item)

```json
{
  "domain": "acme.io",
  "companyName": "Acme Inc.",
  "primaryEmail": "sales@acme.io",
  "emails": ["careers@acme.io", "sales@acme.io", "support@acme.io"],
  "emailCount": 3,
  "categorizedEmails": {
    "sales": ["sales@acme.io"],
    "support": ["support@acme.io"],
    "hr": ["careers@acme.io"],
    "general": [],
    "personal": []
  },
  "phones": ["+1 415 555 0199"],
  "bookingLinks": ["https://calendly.com/acme/demo"],
  "linkedin": "https://www.linkedin.com/company/acme",
  "isHiring": true,
  "techStack": ["Google Tag Manager", "HubSpot", "Intercom", "Meta Pixel", "Next.js", "Stripe"],
  "pagesCrawled": 4,
  "dnsChecked": true,
  "hasMx": true,
  "mxProvider": "Google Workspace",
  "hasSpf": true,
  "hasDmarc": true,
  "deliverabilityReady": true,
  "error": null
}
```

---

## Quick Start Integrations

### cURL (Synchronous Apify API)

```bash
curl -X POST "https://api.apify.com/v2/acts/maroon_jumpstart~apify-b2b-contact-enricher/run-sync-get-dataset-items?token=$APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "urls": ["apify.com"],
    "maxPagesPerDomain": 4,
    "verifyEmailDns": true
  }'
```

### Node.js (`apify-client`)

```javascript
import { ApifyClient } from 'apify-client';

const client = new ApifyClient({ token: process.env.APIFY_TOKEN });
const run = await client.actor('maroon_jumpstart/apify-b2b-contact-enricher').call({
    urls: ['apify.com'],
    maxPagesPerDomain: 4,
    verifyEmailDns: true,
    maxConcurrency: 5,
});

const { items } = await client.dataset(run.defaultDatasetId).listItems();
console.log(items);
```

### Python (`apify-client`)

```python
import os
from apify_client import ApifyClient

client = ApifyClient(os.environ["APIFY_TOKEN"])
run = client.actor("maroon_jumpstart/apify-b2b-contact-enricher").call(run_input={
    "urls": ["apify.com"],
    "maxPagesPerDomain": 4,
    "verifyEmailDns": True,
})

for item in client.dataset(run["defaultDatasetId"]).iterate_items():
    print(item["domain"], item["primaryEmail"], item["mxProvider"])
```

### MCP Server (Claude Desktop, Cursor, n8n, Make)

```json
{
  "mcpServers": {
    "b2b-contact-enricher": {
      "url": "https://<your-actor-standby-url>/mcp"
    }
  }
}
```

**Exposed MCP Tools:**
1. `enrich_domain_contacts` — Full contact, firmographics, tech/ad-pixel, and optional MX enrichment for 1 domain.
2. `verify_domain_email_dns` — Fast DNS-only MX / provider / SPF / DMARC verification for 1 domain (`$0.002`).
3. `batch_enrich_domains` — Parallel enrichment for 2–15 domains (billed only for successful domains).

---

## FAQ

### Am I charged if a website is down, blocks HTTP requests, or times out?
No. There is **no `actor-start` fee** and billing events fire only *after* a domain is parsed successfully.

### Can I pass bare domains like `stripe.com` without `https://`?
Yes. Both full URLs (`https://stripe.com`) and bare domains (`stripe.com`) are accepted and normalized automatically.

### How does DNS MX/SPF/DMARC verification help cold email?
Checking `hasMx`, `mxProvider`, `hasSpf`, and `hasDmarc` before importing leads into your sequencer lowers bounce rates and reveals whether a prospect uses Google Workspace, Microsoft 365, or enterprise gateways like Mimecast/Proofpoint.

### Does this Actor use a headless browser or proxies?
No. It uses lightweight HTTP + Cheerio + native DNS resolution for high throughput and predictable low pricing.

### What security guardrails are built in?
Built-in SSRF protection blocks `localhost`, `.local`, `.internal`, private IPv4/IPv6 ranges, cloud metadata (`169.254.169.254`), and embedded URL credentials.

---

## Full HTTP + MCP Actor Suite

| Actor | Best For | Starting Price |
| :--- | :--- | :---: |
| **[AI Website Intelligence & `llms.txt` Auditor (MCP)](https://apify.com/maroon_jumpstart/apify-mcp-site-intel?fpr=x69q1l)** | AI-readiness score (`0–100`), `robots.txt` AI crawlers & clean RAG Markdown | `$5 / 1,000` |
| **[Shopify & WooCommerce Product & Pricing Scraper (MCP)](https://apify.com/maroon_jumpstart/apify-shopify-woo-scraper?fpr=x69q1l)** | Prices, discounts, SKU, variants & stock status | `$1 / 1,000` |
| **[Greenhouse, Lever & Ashby ATS Jobs Scraper (MCP)](https://apify.com/maroon_jumpstart/apify-ats-jobs-scraper?fpr=x69q1l)** | Open roles, remote flags, departments & salary ranges | `$2 / 1,000` |
| **[Bulk URL Status, SSL/TLS & Broken Link Checker (MCP)](https://apify.com/maroon_jumpstart/apify-ssl-broken-link-auditor?fpr=x69q1l)** | Status codes, redirects, TTFB, TLS expiry & broken links | `$3 / 1,000` |

- Free FinOps Tool: [AI API Cost & Automation ROI Calculator](https://giangj.github.io/ai-stack-calc-web/)
- Strategy Lab: [giangj/revenue-engine-lab](https://github.com/giangj/revenue-engine-lab)

## Try it on Glama

View this server's listing on [Glama](https://glama.ai/mcp/servers/giangj/apify-b2b-contact-enricher) to:

- browse the server's tools and check its quality score
- test the server online using [MCP Inspector](https://glama.ai/mcp/inspector)

## License

[MIT](./LICENSE) © 2026 `giangj`
