# Website Contact Scraper, Email Extractor & B2B Company Enrichment (MCP + Batch)

Fast **HTTP + Cheerio** **Contact Scraper**, **Email Extractor**, and **B2B Company Enrichment** Actor with a built-in **Model Context Protocol (MCP)** server. Enrich up to 100 domains per batch run with zero headless browser overhead—plus live **DNS MX / SPF / DMARC** email deliverability verification and 30+ tech-stack & ad-pixel buying signals.

## Why Use This Actor?

- **Zero-Charge-on-Error Guarantee**: No `actor-start` fee. Billing events fire *only* after a domain is successfully parsed. Unreachable, blocked, or invalid domains are never billed.
- **Role-Classified & De-Obfuscated Emails**: Extracts `mailto:` links, visible text, JSON-LD `Organization`/`contactPoint` emails, and `name [at] domain [dot] com` patterns—filtered against image/asset/Sentry/WixPress junk and bucketed into `sales`, `support`, `hr`, `general`, and `personal`.
- **Live DNS Email Deliverability Check**: Resolves real `MX`, `SPF`, and `DMARC` records and identifies the email provider (`Google Workspace`, `Microsoft 365`, `Zoho Mail`, `Proton Mail`, `Cloudflare Email`, `Fastmail`, `Mimecast`, `Proofpoint`).
- **30+ Tech & Paid-Ad Buying Signals**: Detects `Meta Pixel`, `Google Tag Manager`, `GA4`, `LinkedIn Insight`, `TikTok Pixel`, `Stripe`, `Paddle`, `Shopify`, `HubSpot`, `Salesforce`, `Intercom`, `Webflow`, `Next.js`, and more.
- **Dual Mode (Batch + Standby MCP Server)**: Run from Apify Console / API / Make / n8n or attach directly to Claude Desktop & Cursor over `/mcp`.

## Pricing (Pay-Per-Event)

| Event / Tool | Price (USD) | Per 1,000 Domains | What You Get |
| :--- | :---: | :---: | :--- |
| `domain-enriched` (Primary) | `$0.008` | `$8.00` | Multi-page crawl (up to 8 pages): emails, role buckets, phones, booking/messaging links, socials, hiring status, firmographics, and 30+ tech/ad signals. |
| `mx-dns-check` (Optional) | `$0.002` | `$2.00` | Live DNS MX records, provider detection (`Google Workspace`, `Microsoft 365`, etc.), SPF, DMARC, and `deliverabilityReady` flag. |

## Batch Actor Input Example

```json
{
  "urls": ["apify.com", "https://example.com"],
  "maxPagesPerDomain": 4,
  "verifyEmailDns": true,
  "maxConcurrency": 5
}
```

## Sample Output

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

## Connect via MCP (Claude Desktop, Cursor, n8n, Make)

```json
{
  "mcpServers": {
    "b2b-contact-enricher": {
      "url": "https://<your-actor-standby-url>/mcp"
    }
  }
}
```

### Exposed MCP Tools
1. `enrich_domain_contacts` — Full contact + firmographics + tech/ad-pixel + optional MX enrichment for 1 domain.
2. `verify_domain_email_dns` — Fast DNS-only MX / provider / SPF / DMARC verification for 1 domain (`$0.002`).
3. `batch_enrich_domains` — Parallel enrichment for 2–15 domains (charges only for successful domains).

## Compliance & Security

- Only crawls publicly accessible HTTP/HTTPS pages. Does not bypass logins, paywalls, or CAPTCHAs.
- Built-in SSRF guard blocks `localhost`, `.local`, `.internal`, private IPv4/IPv6 ranges, cloud metadata (`169.254.169.254`), and embedded URL credentials.

## Related Tools

- [AI Website Intelligence, `llms.txt` Auditor & B2B Signals (MCP)](https://apify.com/maroon_jumpstart/apify-mcp-site-intel?fpr=x69q1l) — AI-readiness score (`0–100`), `robots.txt` AI crawler rules, and clean LLM Markdown.
- [Free AI API Cost & Automation ROI Calculator](https://giangj.github.io/ai-stack-calc-web/) — Estimate LLM tokens, n8n/Make/Zapier ROI, and SaaS unit economics.
- Strategy Lab: [giangj/revenue-engine-lab](https://github.com/giangj/revenue-engine-lab)

## License

[MIT](./LICENSE) © 2026 `giangj`
