import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { Actor, log } from 'apify';
import { chargeEventSafe } from './billing.js';
import { enrichDomain } from './enricher.js';
import { createExpressApp, createMcpServer } from './mcpServer.js';

interface BatchActorInput {
    urls?: string[];
    maxPagesPerDomain?: number;
    verifyEmailDns?: boolean;
    maxConcurrency?: number;
}

const useStdio =
    process.argv.includes('--stdio') ||
    process.env.MCP_TRANSPORT === 'stdio' ||
    (!process.env.APIFY_IS_AT_HOME &&
        !process.env.APIFY_TOKEN &&
        process.env.APIFY_META_ORIGIN !== 'STANDBY' &&
        process.env.MCP_SERVER_MODE !== '1' &&
        !process.stdin.isTTY &&
        !process.env.APIFY_LOCAL_STORAGE_DIR);

if (useStdio) {
    const mcpServer = createMcpServer();
    const transport = new StdioServerTransport();
    await mcpServer.connect(transport);
} else {
await Actor.init();

const isStandby =
    process.env.APIFY_META_ORIGIN === 'STANDBY' || process.env.MCP_SERVER_MODE === '1';

if (isStandby) {
    const app = createExpressApp();
    const port = process.env.APIFY_CONTAINER_PORT
        ? Number.parseInt(process.env.APIFY_CONTAINER_PORT, 10)
        : 3000;

    const server = app.listen(port, () => {
        log.info(`b2b-contact-enricher-mcp Standby MCP Server listening on port ${port} (/mcp)`);
    });

    const shutdown = async () => {
        log.info('Shutting down Standby MCP Server...');
        server.close(() => {
            process.exit(0);
        });
    };

    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
} else {
    const input = (await Actor.getInput<BatchActorInput>()) ?? {};
    const urls = Array.from(
        new Set((input.urls ?? ['https://apify.com']).map((u) => u.trim()).filter(Boolean)),
    ).slice(0, 100);
    const maxPagesPerDomain = Math.min(8, Math.max(1, input.maxPagesPerDomain ?? 4));
    const verifyEmailDns = input.verifyEmailDns ?? true;
    const maxConcurrency = Math.min(10, Math.max(1, input.maxConcurrency ?? 5));

    log.info(
        `Starting batch enrichment for ${urls.length} domain(s) (maxPages=${maxPagesPerDomain}, verifyDns=${verifyEmailDns}, concurrency=${maxConcurrency})`,
    );

    let index = 0;
    const worker = async () => {
        while (index < urls.length) {
            const current = urls[index++];
            try {
                const enriched = await enrichDomain(current, {
                    maxPagesPerDomain,
                    verifyEmailDns,
                });
                await chargeEventSafe('domain-enriched', 1);
                if (verifyEmailDns) {
                    await chargeEventSafe('mx-dns-check', 1);
                }
                await Actor.pushData(enriched);
            } catch (error) {
                const message = error instanceof Error ? error.message : String(error);
                log.warning(`Failed domain (not charged): ${current} -> ${message}`);
                await Actor.pushData({ domain: current, url: current, error: message });
            }
        }
    };

    const workers = Array.from({ length: Math.min(maxConcurrency, urls.length) }, () => worker());
    await Promise.all(workers);

    await Actor.exit();
}
}
