import cors from 'cors';
import express, { type Express, type Request, type Response } from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod';
import { chargeEventSafe, type ChargeFn } from './billing.js';
import { defaultDnsResolver, verifyDomainEmailDns, type DnsResolver } from './dnsVerifier.js';
import { enrichDomain } from './enricher.js';
import { safeFetchText, type SafeFetcher } from './security.js';

export interface McpServerDeps {
    fetcher?: SafeFetcher;
    dnsResolver?: DnsResolver;
    chargeFn?: ChargeFn;
}

export const TOOL_NAMES = [
    'enrich_domain_contacts',
    'verify_domain_email_dns',
    'batch_enrich_domains',
] as const;

function jsonResult(payload: Record<string, unknown>): CallToolResult {
    return {
        content: [
            {
                type: 'text',
                text: JSON.stringify(payload, null, 2),
            },
        ],
        structuredContent: payload,
    };
}

function errorResult(message: string): CallToolResult {
    return {
        isError: true,
        content: [
            {
                type: 'text',
                text: `Error (not charged): ${message}`,
            },
        ],
    };
}

export function createMcpServer(deps: McpServerDeps = {}): McpServer {
    const fetcher = deps.fetcher ?? safeFetchText;
    const dnsResolver = deps.dnsResolver ?? defaultDnsResolver;
    const chargeFn = deps.chargeFn ?? chargeEventSafe;

    const server = new McpServer(
        {
            name: 'b2b-contact-enricher-mcp',
            version: '1.0.0',
        },
        { capabilities: { logging: {} } },
    );

    server.registerTool(
        'enrich_domain_contacts',
        {
            description:
                'Crawls a public website (homepage + contact/about/team/pricing/careers pages) to extract clean emails (with role classification), phones, booking links, socials, firmographics, 30+ tech & ad-pixel signals, and optional live DNS MX/SPF/DMARC check. Never charged on error.',
            inputSchema: {
                url: z.string().min(3).describe('Public website URL or bare domain, e.g. https://apify.com or stripe.com'),
                maxPagesPerDomain: z
                    .number()
                    .int()
                    .min(1)
                    .max(8)
                    .optional()
                    .default(4)
                    .describe('Maximum pages to crawl per domain (1-8)'),
                verifyEmailDns: z
                    .boolean()
                    .optional()
                    .default(true)
                    .describe('Run live DNS MX, email provider, SPF & DMARC check'),
            },
        },
        async ({ url, maxPagesPerDomain, verifyEmailDns }) => {
            try {
                const result = await enrichDomain(
                    url,
                    { maxPagesPerDomain, verifyEmailDns },
                    { fetcher, dnsResolver },
                );
                await chargeFn('domain-enriched', 1);
                if (verifyEmailDns) {
                    await chargeFn('mx-dns-check', 1);
                }
                return jsonResult(result as unknown as Record<string, unknown>);
            } catch (error) {
                return errorResult(error instanceof Error ? error.message : String(error));
            }
        },
    );

    server.registerTool(
        'verify_domain_email_dns',
        {
            description:
                'Checks live DNS MX records, email provider (Google Workspace, Microsoft 365, Zoho, etc.), SPF, and DMARC deliverability readiness for a domain. Never charged on error.',
            inputSchema: {
                domain: z.string().min(3).describe('Domain or URL to verify, e.g. apify.com'),
            },
        },
        async ({ domain }) => {
            try {
                const result = await verifyDomainEmailDns(domain, dnsResolver);
                await chargeFn('mx-dns-check', 1);
                return jsonResult(result as unknown as Record<string, unknown>);
            } catch (error) {
                return errorResult(error instanceof Error ? error.message : String(error));
            }
        },
    );

    server.registerTool(
        'batch_enrich_domains',
        {
            description:
                'Enriches 2-15 public domains in parallel for B2B contact details, firmographics, ad/tech pixels, and optional DNS MX/SPF/DMARC verification. Charged only for domains that succeed.',
            inputSchema: {
                urls: z
                    .array(z.string().min(3))
                    .min(2)
                    .max(15)
                    .describe('List of 2 to 15 public URLs or bare domains'),
                maxPagesPerDomain: z.number().int().min(1).max(6).optional().default(3),
                verifyEmailDns: z.boolean().optional().default(true),
            },
        },
        async ({ urls, maxPagesPerDomain, verifyEmailDns }) => {
            const uniqueUrls = Array.from(new Set(urls.map((u) => u.trim()).filter(Boolean))).slice(0, 15);
            const results = await Promise.all(
                uniqueUrls.map(async (target) => {
                    try {
                        const data = await enrichDomain(
                            target,
                            { maxPagesPerDomain, verifyEmailDns },
                            { fetcher, dnsResolver },
                        );
                        await chargeFn('domain-enriched', 1);
                        if (verifyEmailDns) {
                            await chargeFn('mx-dns-check', 1);
                        }
                        return data;
                    } catch (error) {
                        return {
                            domain: target,
                            error: error instanceof Error ? error.message : String(error),
                        };
                    }
                }),
            );
            const successfulDomains = results.filter((r) => r.error === null).length;
            return jsonResult({
                totalRequested: uniqueUrls.length,
                successfulDomains,
                failedDomains: uniqueUrls.length - successfulDomains,
                results,
            });
        },
    );

    return server;
}

export function createExpressApp(deps: McpServerDeps = {}): Express {
    const app = express();
    app.use(express.json({ limit: '1mb' }));
    app.use(
        cors({
            origin: '*',
            exposedHeaders: ['Mcp-Session-Id'],
        }),
    );

    app.get('/', (req: Request, res: Response) => {
        if (req.headers['x-apify-container-server-readiness-probe']) {
            res.status(200).send('ok\n');
            return;
        }
        res.status(200).json({
            name: 'b2b-contact-enricher-mcp',
            version: '1.0.0',
            status: 'ok',
            mcpPath: '/mcp',
            tools: TOOL_NAMES,
        });
    });

    app.post('/mcp', async (req: Request, res: Response) => {
        const server = createMcpServer(deps);
        try {
            const transport = new StreamableHTTPServerTransport({
                sessionIdGenerator: undefined,
            });
            await server.connect(transport);
            await transport.handleRequest(req, res, req.body);
            res.on('close', () => {
                transport.close().catch(() => undefined);
                server.close().catch(() => undefined);
            });
        } catch (error) {
            if (!res.headersSent) {
                res.status(500).json({
                    jsonrpc: '2.0',
                    error: {
                        code: -32603,
                        message: error instanceof Error ? error.message : 'Internal server error',
                    },
                    id: null,
                });
            }
        }
    });

    app.get('/mcp', (_req: Request, res: Response) => {
        res.status(405).json({
            jsonrpc: '2.0',
            error: {
                code: -32000,
                message: 'Method not allowed. Use POST /mcp.',
            },
            id: null,
        });
    });

    app.delete('/mcp', (_req: Request, res: Response) => {
        res.status(405).json({
            jsonrpc: '2.0',
            error: {
                code: -32000,
                message: 'Method not allowed. Stateless transport does not support session DELETE.',
            },
            id: null,
        });
    });

    return app;
}
