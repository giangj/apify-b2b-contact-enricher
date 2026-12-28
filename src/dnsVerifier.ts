import { resolveMx, resolveTxt } from 'node:dns/promises';
import { normalizeTargetUrl } from './security.js';

export interface MxRecord {
    exchange: string;
    priority: number;
}

export interface DnsResolver {
    resolveMx: (hostname: string) => Promise<MxRecord[]>;
    resolveTxt: (hostname: string) => Promise<string[][]>;
}

export type MxProvider =
    | 'Google Workspace'
    | 'Microsoft 365'
    | 'Zoho Mail'
    | 'Proton Mail'
    | 'Cloudflare Email'
    | 'Fastmail'
    | 'Mimecast'
    | 'Proofpoint'
    | 'Custom'
    | 'None';

export interface EmailDnsReport {
    domain: string;
    hasMx: boolean;
    mxRecords: string[];
    mxProvider: MxProvider;
    hasSpf: boolean;
    hasDmarc: boolean;
    deliverabilityReady: boolean;
}

const DEFAULT_DNS_TIMEOUT_MS = 5_000;

export const defaultDnsResolver: DnsResolver = {
    resolveMx: (hostname) => resolveMx(hostname),
    resolveTxt: (hostname) => resolveTxt(hostname),
};

function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
    return new Promise<T>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`DNS lookup timed out after ${timeoutMs}ms`)), timeoutMs);
        promise
            .then((val) => {
                clearTimeout(timer);
                resolve(val);
            })
            .catch((err) => {
                clearTimeout(timer);
                reject(err);
            });
    });
}

export function classifyMxProvider(exchanges: string[]): MxProvider {
    if (exchanges.length === 0) return 'None';
    const joined = exchanges.map((e) => e.toLowerCase()).join(' ');

    if (joined.includes('google.com') || joined.includes('googlemail.com')) return 'Google Workspace';
    if (joined.includes('protection.outlook.com') || joined.includes('olc.protection.outlook')) return 'Microsoft 365';
    if (joined.includes('zoho.')) return 'Zoho Mail';
    if (joined.includes('protonmail.')) return 'Proton Mail';
    if (joined.includes('cloudflare.net')) return 'Cloudflare Email';
    if (joined.includes('messagingengine.com')) return 'Fastmail';
    if (joined.includes('mimecast.')) return 'Mimecast';
    if (joined.includes('pphosted.')) return 'Proofpoint';
    return 'Custom';
}

export function extractRegistrableDomain(rawInput: string): string {
    const parsed = normalizeTargetUrl(rawInput);
    return parsed.hostname.toLowerCase().replace(/^www\./, '');
}

/**
 * Checks live MX, email provider, SPF, and DMARC records for a public domain.
 * Never throws on ENOTFOUND/ENODATA — returns structured negative signals instead.
 */
export async function verifyDomainEmailDns(
    rawInput: string,
    resolver: DnsResolver = defaultDnsResolver,
    timeoutMs: number = DEFAULT_DNS_TIMEOUT_MS,
): Promise<EmailDnsReport> {
    const domain = extractRegistrableDomain(rawInput);

    let mxExchanges: string[] = [];
    try {
        const records = await withTimeout(resolver.resolveMx(domain), timeoutMs);
        mxExchanges = records
            .filter((r) => Boolean(r.exchange))
            .sort((a, b) => a.priority - b.priority)
            .map((r) => r.exchange.replace(/\.$/, '').toLowerCase());
    } catch {
        mxExchanges = [];
    }

    let hasSpf = false;
    try {
        const txtRecords = await withTimeout(resolver.resolveTxt(domain), timeoutMs);
        hasSpf = txtRecords.some((chunks) => chunks.join('').toLowerCase().includes('v=spf1'));
    } catch {
        hasSpf = false;
    }

    let hasDmarc = false;
    try {
        const dmarcRecords = await withTimeout(resolver.resolveTxt(`_dmarc.${domain}`), timeoutMs);
        hasDmarc = dmarcRecords.some((chunks) => chunks.join('').toLowerCase().includes('v=dmarc1'));
    } catch {
        hasDmarc = false;
    }

    const hasMx = mxExchanges.length > 0;
    const mxProvider = classifyMxProvider(mxExchanges);

    return {
        domain,
        hasMx,
        mxRecords: mxExchanges.slice(0, 8),
        mxProvider,
        hasSpf,
        hasDmarc,
        deliverabilityReady: hasMx && hasSpf && hasDmarc,
    };
}
