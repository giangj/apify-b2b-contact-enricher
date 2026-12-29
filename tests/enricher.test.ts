import { describe, expect, it, vi } from 'vitest';
import type { AddressInfo } from 'node:net';
import { classifyMxProvider, verifyDomainEmailDns, type DnsResolver } from '../src/dnsVerifier.js';
import { classifyEmails, decodeCloudflareEmail, enrichDomain } from '../src/enricher.js';
import { createExpressApp } from '../src/mcpServer.js';
import { assertSafePublicUrl, normalizeTargetUrl, type FetchResponse, type SafeFetcher } from '../src/security.js';

function makeResponse(url: string, body: string, status = 200, headers: Record<string, string> = {}): FetchResponse {
    return {
        url,
        status,
        ok: status >= 200 && status < 300,
        contentType: headers['content-type'] ?? 'text/html; charset=utf-8',
        headers: { 'content-type': 'text/html; charset=utf-8', ...headers },
        body,
    };
}

const mockDns: DnsResolver = {
    resolveMx: async () => [
        { exchange: 'alt1.aspmx.l.google.com.', priority: 5 },
        { exchange: 'aspmx.l.google.com.', priority: 1 },
    ],
    resolveTxt: async (host) => {
        if (host.startsWith('_dmarc.')) {
            return [['v=DMARC1; p=quarantine; rua=mailto:dmarc@acme.io']];
        }
        return [['v=spf1 include:_spf.google.com ~all']];
    },
};

describe('security & URL normalization', () => {
    it('normalizes bare domains to https://', () => {
        expect(normalizeTargetUrl('stripe.com').toString()).toBe('https://stripe.com/');
        expect(normalizeTargetUrl('  http://example.com/about ').toString()).toBe('http://example.com/about');
    });

    it('blocks SSRF targets, private IPs, metadata endpoints, and non-HTTP protocols', () => {
        expect(() => assertSafePublicUrl('http://localhost:3000')).toThrow();
        expect(() => assertSafePublicUrl('http://127.0.0.1/admin')).toThrow();
        expect(() => assertSafePublicUrl('http://169.254.169.254/latest/meta-data/')).toThrow();
        expect(() => assertSafePublicUrl('http://10.0.0.1/')).toThrow();
        expect(() => assertSafePublicUrl('http://192.168.1.5/')).toThrow();
        expect(() => assertSafePublicUrl('http://[::1]/')).toThrow();
        expect(() => assertSafePublicUrl('ftp://example.com/file')).toThrow();
        expect(() => assertSafePublicUrl('https://user:pass@example.com/')).toThrow();
        expect(() => normalizeTargetUrl('file:///etc/passwd')).toThrow();
    });
});

describe('DNS MX / SPF / DMARC verification', () => {
    it('classifies major email providers accurately', () => {
        expect(classifyMxProvider(['aspmx.l.google.com'])).toBe('Google Workspace');
        expect(classifyMxProvider(['acme-com.mail.protection.outlook.com'])).toBe('Microsoft 365');
        expect(classifyMxProvider(['mx.zoho.com'])).toBe('Zoho Mail');
        expect(classifyMxProvider(['mail.protonmail.ch'])).toBe('Proton Mail');
        expect(classifyMxProvider(['route1.mx.cloudflare.net'])).toBe('Cloudflare Email');
        expect(classifyMxProvider(['in1-smtp.messagingengine.com'])).toBe('Fastmail');
        expect(classifyMxProvider(['us-smtp-inbound-1.mimecast.com'])).toBe('Mimecast');
        expect(classifyMxProvider(['mxa-001.gslb.pphosted.com'])).toBe('Proofpoint');
        expect(classifyMxProvider(['mail.customcorp.net'])).toBe('Custom');
        expect(classifyMxProvider([])).toBe('None');
    });

    it('returns full deliverability report for a valid domain', async () => {
        const report = await verifyDomainEmailDns('https://www.acme.io/about', mockDns);
        expect(report.domain).toBe('acme.io');
        expect(report.hasMx).toBe(true);
        expect(report.mxProvider).toBe('Google Workspace');
        expect(report.mxRecords[0]).toBe('aspmx.l.google.com');
        expect(report.hasSpf).toBe(true);
        expect(report.hasDmarc).toBe(true);
        expect(report.deliverabilityReady).toBe(true);
    });

    it('handles NXDOMAIN/ENODATA gracefully without throwing', async () => {
        const failingDns: DnsResolver = {
            resolveMx: async () => {
                throw new Error('ENOTFOUND');
            },
            resolveTxt: async () => {
                throw new Error('ENODATA');
            },
        };
        const report = await verifyDomainEmailDns('missing-domain.test', failingDns);
        expect(report.hasMx).toBe(false);
        expect(report.mxProvider).toBe('None');
        expect(report.hasSpf).toBe(false);
        expect(report.hasDmarc).toBe(false);
        expect(report.deliverabilityReady).toBe(false);
    });
});

describe('email classification', () => {
    it('buckets emails by B2B role correctly', () => {
        const res = classifyEmails([
            'sales@acme.io',
            'support@acme.io',
            'careers@acme.io',
            'hello@acme.io',
            'jane.doe@acme.io',
        ]);
        expect(res.sales).toEqual(['sales@acme.io']);
        expect(res.support).toEqual(['support@acme.io']);
        expect(res.hr).toEqual(['careers@acme.io']);
        expect(res.general).toEqual(['hello@acme.io']);
        expect(res.personal).toEqual(['jane.doe@acme.io']);
    });
});

describe('enrichDomain multi-page crawl', () => {
    const pages: Record<string, FetchResponse> = {
        'https://acme.io/': makeResponse(
            'https://acme.io/',
            `<!doctype html><html lang="en"><head>
                <title>Acme Inc. | B2B SaaS</title>
                <meta name="description" content="Workflow intelligence for revenue teams." />
                <meta property="og:site_name" content="Acme Inc." />
                <script type="application/ld+json">
                  {"@context":"https://schema.org","@type":"Organization","name":"Acme Inc.","foundingDate":"2021","email":"info@acme.io","address":{"streetAddress":"100 Main St","addressLocality":"Austin","addressRegion":"TX","addressCountry":"US"}}
                </script>
                <script src="https://connect.facebook.net/en_US/fbevents.js"></script>
                <script src="https://js.stripe.com/v3/"></script>
                <script src="https://www.googletagmanager.com/gtm.js?id=GTM-XYZ123"></script>
                <script src="https://widget.intercom.io/widget/abc"></script>
            </head><body>
                <img src="hero@2x.png" alt="logo" />
                <a href="/contact">Contact</a>
                <a href="/careers">Careers</a>
                <a href="/pricing">Pricing</a>
                <a href="https://www.linkedin.com/company/acme">LinkedIn</a>
                <a href="https://github.com/acme">GitHub</a>
                <a href="https://calendly.com/acme/demo">Book Demo</a>
                <a href="https://wa.me/14155550199">WhatsApp</a>
                <p>Ignore junk: user@example.com err@sentry.io fake@wixpress.com</p>
            </body></html>`,
            200,
            { 'x-vercel-id': 'iad1::123' },
        ),
        'https://acme.io/contact': makeResponse(
            'https://acme.io/contact',
            `<html><body>
                <a href="mailto:sales@acme.io?subject=Demo">Email Sales</a>
                <p>Reach leadership at jane.doe [at] acme [dot] io</p>
                <a href="tel:+1 415 555 0199">Call us</a>
                <p>Updated 2026-12-28</p>
                <script src="https://js.hs-scripts.com/12345.js"></script>
            </body></html>`,
        ),
        'https://acme.io/careers': makeResponse(
            'https://acme.io/careers',
            `<html><body><a href="mailto:careers@acme.io">Apply</a></body></html>`,
        ),
    };

    const mockFetcher: SafeFetcher = async (url) => {
        const res = pages[url];
        if (res) return res;
        return makeResponse(url, 'Not found', 404);
    };

    it('extracts clean de-obfuscated emails, phones, socials, firmographics, pixels, and DNS', async () => {
        const result = await enrichDomain(
            'acme.io',
            { maxPagesPerDomain: 4, verifyEmailDns: true },
            { fetcher: mockFetcher, dnsResolver: mockDns },
        );

        expect(result.domain).toBe('acme.io');
        expect(result.companyName).toBe('Acme Inc.');
        expect(result.address).toBe('100 Main St, Austin, TX, US');
        expect(result.foundingDate).toBe('2021');
        expect(result.language).toBe('en');
        expect(result.pagesCrawled).toBe(3);

        // Junk filtered out, de-obfuscated + mailto + JSON-LD included
        expect(result.emails).toEqual(['careers@acme.io', 'info@acme.io', 'jane.doe@acme.io', 'sales@acme.io']);
        expect(result.primaryEmail).toBe('sales@acme.io');
        expect(result.categorizedEmails.sales).toEqual(['sales@acme.io']);
        expect(result.categorizedEmails.personal).toEqual(['jane.doe@acme.io']);
        expect(result.categorizedEmails.hr).toEqual(['careers@acme.io']);

        expect(result.phones).toContain('+1 415 555 0199');
        expect(result.phones).not.toContain('2026-12-28');
        expect(result.bookingLinks).toContain('https://calendly.com/acme/demo');
        expect(result.messagingLinks).toContain('https://wa.me/14155550199');
        expect(result.linkedin).toBe('https://www.linkedin.com/company/acme');
        expect(result.socialLinks.github).toBe('https://github.com/acme');
        expect(result.isHiring).toBe(true);
        expect(result.pricingUrl).toBe('https://acme.io/pricing');

        // Tech & ad pixel detection across homepage + subpage + headers
        expect(result.techStack).toEqual(
            expect.arrayContaining(['Meta Pixel', 'Google Tag Manager', 'Stripe', 'Intercom', 'HubSpot', 'Vercel']),
        );

        // DNS deliverability
        expect(result.dnsChecked).toBe(true);
        expect(result.hasMx).toBe(true);
        expect(result.mxProvider).toBe('Google Workspace');
        expect(result.deliverabilityReady).toBe(true);
    });

    it('throws on failed homepage so billing is never triggered', async () => {
        const failFetcher: SafeFetcher = async (url) => makeResponse(url, 'Forbidden', 403);
        await expect(
            enrichDomain('https://blocked.example', { maxPagesPerDomain: 2 }, { fetcher: failFetcher, dnsResolver: mockDns }),
        ).rejects.toThrow(/HTTP 403/);
    });

    it('ignores English "at" phrases while parsing bracketed obfuscation', async () => {
        const tricker: SafeFetcher = async (url) =>
            makeResponse(url, '<html><body><p>Meet the team at acme.io or write bob (at) acme (dot) io</p></body></html>');
        const res = await enrichDomain('acme.io', { maxPagesPerDomain: 1, verifyEmailDns: false }, { fetcher: tricker, dnsResolver: mockDns });
        expect(res.emails).toEqual(['bob@acme.io']);
        expect(res.dnsChecked).toBe(false);
    });

    it('decodes Cloudflare data-cfemail, strips script false-positive phones, and skips social share links', async () => {
        // 'sales@cf.io' XOR 0x2a => 2a 59 4b 46 4f 59 6a 49 4c 04 43 45
        const cfHex = '2a594b464f596a494c044345';
        expect(decodeCloudflareEmail(cfHex)).toBe('sales@cf.io');

        const fetcher: SafeFetcher = async (url) =>
            makeResponse(
                url,
                `<html><body>
                    <script>window.__FAKE_ID__ = "123 456 7890";</script>
                    <a href="/cdn-cgi/l/email-protection#${cfHex}">Email</a>
                    <a href="https://www.linkedin.com/sharing/share-offsite/?url=https://cf.io">Share</a>
                    <a href="https://www.linkedin.com/company/cf-io">LinkedIn</a>
                    <a href="https://twitter.com/intent/tweet?text=hi">Tweet</a>
                    <a href="https://x.com/cfio">X</a>
                    <p>Call 000 000 0000 or +1 415 555 0142</p>
                </body></html>`,
            );

        const res = await enrichDomain(
            'cf.io',
            { maxPagesPerDomain: 1, verifyEmailDns: false },
            { fetcher, dnsResolver: mockDns },
        );

        expect(res.emails).toEqual(['sales@cf.io']);
        expect(res.phones).toEqual(['+1 415 555 0142']);
        expect(res.linkedin).toBe('https://www.linkedin.com/company/cf-io');
        expect(res.socialLinks.twitter).toBe('https://x.com/cfio');
    });
});

describe('MCP Express server', () => {
    it('responds to Apify readiness probe and health endpoint', async () => {
        const app = createExpressApp({ chargeFn: vi.fn(async () => undefined) });
        const server = app.listen(0);
        try {
            const { port } = server.address() as AddressInfo;
            const probeRes = await fetch(`http://127.0.0.1:${port}/`, {
                headers: { 'x-apify-container-server-readiness-probe': '1' },
            });
            expect(probeRes.status).toBe(200);
            expect(await probeRes.text()).toBe('ok\n');

            const healthRes = await fetch(`http://127.0.0.1:${port}/`);
            const json = (await healthRes.json()) as { name: string; tools: string[] };
            expect(json.name).toBe('b2b-contact-enricher-mcp');
            expect(json.tools).toEqual(['enrich_domain_contacts', 'verify_domain_email_dns', 'batch_enrich_domains']);
        } finally {
            server.close();
        }
    });

    it('returns MCP tools list via POST /mcp and never charges on error', async () => {
        const chargeFn = vi.fn(async () => undefined);
        const failFetcher: SafeFetcher = async (url) => makeResponse(url, 'Server error', 500);
        const app = createExpressApp({ fetcher: failFetcher, dnsResolver: mockDns, chargeFn });
        const server = app.listen(0);
        try {
            const { port } = server.address() as AddressInfo;
            const listRes = await fetch(`http://127.0.0.1:${port}/mcp`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    Accept: 'application/json, text/event-stream',
                },
                body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
            });
            expect(listRes.status).toBe(200);
            const listText = await listRes.text();
            expect(listText).toContain('enrich_domain_contacts');
            expect(listText).toContain('verify_domain_email_dns');
            expect(listText).toContain('batch_enrich_domains');

            const callRes = await fetch(`http://127.0.0.1:${port}/mcp`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    Accept: 'application/json, text/event-stream',
                },
                body: JSON.stringify({
                    jsonrpc: '2.0',
                    id: 2,
                    method: 'tools/call',
                    params: {
                        name: 'enrich_domain_contacts',
                        arguments: { url: 'https://down.example', verifyEmailDns: true },
                    },
                }),
            });
            const callText = await callRes.text();
            expect(callText).toContain('not charged');
            expect(chargeFn).not.toHaveBeenCalled();
        } finally {
            server.close();
        }
    });

    it('charges only for successful domains in batch_enrich_domains', async () => {
        const chargeFn = vi.fn(async () => undefined);
        const mixedFetcher: SafeFetcher = async (url) => {
            if (url.includes('good.io')) {
                return makeResponse(url, '<html><head><title>Good IO</title></head><body><a href="mailto:hi@good.io">Email</a></body></html>');
            }
            return makeResponse(url, 'Unavailable', 503);
        };
        const app = createExpressApp({ fetcher: mixedFetcher, dnsResolver: mockDns, chargeFn });
        const server = app.listen(0);
        try {
            const { port } = server.address() as AddressInfo;
            const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    Accept: 'application/json, text/event-stream',
                },
                body: JSON.stringify({
                    jsonrpc: '2.0',
                    id: 3,
                    method: 'tools/call',
                    params: {
                        name: 'batch_enrich_domains',
                        arguments: { urls: ['https://good.io', 'https://down.io'], maxPagesPerDomain: 1, verifyEmailDns: true },
                    },
                }),
            });
            const body = await res.text();
            expect(body).toContain('successfulDomains');
            expect(chargeFn).toHaveBeenCalledTimes(2);
            expect(chargeFn).toHaveBeenCalledWith('domain-enriched', 1);
            expect(chargeFn).toHaveBeenCalledWith('mx-dns-check', 1);
        } finally {
            server.close();
        }
    });
});
