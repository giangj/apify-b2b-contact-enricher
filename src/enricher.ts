import * as cheerio from 'cheerio';
import {
    defaultDnsResolver,
    verifyDomainEmailDns,
    type DnsResolver,
    type EmailDnsReport,
} from './dnsVerifier.js';
import { normalizeTargetUrl, safeFetchText, type SafeFetcher } from './security.js';

export interface CategorizedEmails {
    sales: string[];
    support: string[];
    hr: string[];
    general: string[];
    personal: string[];
}

export interface SocialLinks {
    linkedin: string | null;
    twitter: string | null;
    facebook: string | null;
    instagram: string | null;
    youtube: string | null;
    tiktok: string | null;
    github: string | null;
}

export interface EnrichedDomainResult {
    domain: string;
    url: string;
    companyName: string | null;
    description: string | null;
    address: string | null;
    foundingDate: string | null;
    language: string | null;
    primaryEmail: string | null;
    emails: string[];
    emailCount: number;
    categorizedEmails: CategorizedEmails;
    phones: string[];
    bookingLinks: string[];
    messagingLinks: string[];
    linkedin: string | null;
    socialLinks: SocialLinks;
    contactUrl: string | null;
    pricingUrl: string | null;
    careersUrl: string | null;
    docsUrl: string | null;
    blogUrl: string | null;
    isHiring: boolean;
    techStack: string[];
    pagesCrawled: number;
    crawledUrls: string[];
    dnsChecked: boolean;
    hasMx: boolean | null;
    mxProvider: string | null;
    hasSpf: boolean | null;
    hasDmarc: boolean | null;
    deliverabilityReady: boolean | null;
    mxRecords: string[];
    error: null;
}

export interface EnrichOptions {
    maxPagesPerDomain?: number;
    verifyEmailDns?: boolean;
}

export interface EnrichDeps {
    fetcher?: SafeFetcher;
    dnsResolver?: DnsResolver;
}

const PRIORITY_PATH_RULES: Array<{ pattern: RegExp; weight: number }> = [
    { pattern: /\/(contact|contact-us|get-in-touch|reach-us)(\/|$)/i, weight: 100 },
    { pattern: /\/(about|about-us|company)(\/|$)/i, weight: 85 },
    { pattern: /\/(team|leadership|people|founders)(\/|$)/i, weight: 80 },
    { pattern: /\/(impressum|legal|imprint)(\/|$)/i, weight: 75 },
    { pattern: /\/(pricing|plans)(\/|$)/i, weight: 65 },
    { pattern: /\/(careers|jobs|hiring|join-us)(\/|$)/i, weight: 60 },
    { pattern: /\/(support|help)(\/|$)/i, weight: 55 },
];

const JUNK_EMAIL_EXTENSIONS = /\.(png|jpe?g|gif|svg|webp|ico|css|js|mjs|cjs|woff2?|ttf|eot|pdf|zip|mp4|webm)$/i;
const JUNK_EMAIL_DOMAINS = new Set([
    'example.com',
    'example.org',
    'example.net',
    'sentry.io',
    'sentry-next.wixpress.com',
    'wixpress.com',
    'schema.org',
    'w3.org',
    'yourdomain.com',
    'domain.com',
    'email.com',
    'test.com',
    'localhost',
]);

const EMAIL_REGEX = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}/g;
const OBFUSCATED_EMAIL_REGEX =
    /([a-zA-Z0-9._%+-]+)\s*(?:\[at\]|\(at\)|\{at\})\s*([a-zA-Z0-9-]+(?:\s*(?:\[dot\]|\(dot\)|\{dot\}|\.)\s*[a-zA-Z0-9-]+)+)/gi;
const PHONE_CANDIDATE_REGEX = /(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?)?\d{2,4}[\s.-]\d{3,4}[\s.-]\d{3,4}/g;

const TECH_SIGNATURES: Array<{ name: string; pattern: RegExp }> = [
    // Ad pixels & analytics
    { name: 'Meta Pixel', pattern: /connect\.facebook\.net|fbq\s*\(/i },
    { name: 'Google Analytics 4', pattern: /gtag\s*\(|googletagmanager\.com\/gtag\/js|G-[A-Z0-9]{6,}/i },
    { name: 'Google Tag Manager', pattern: /googletagmanager\.com\/gtm\.js|GTM-[A-Z0-9]+/i },
    { name: 'LinkedIn Insight', pattern: /snap\.licdn\.com|_linkedin_partner_id/i },
    { name: 'TikTok Pixel', pattern: /analytics\.tiktok\.com|ttq\.load/i },
    { name: 'Hotjar', pattern: /static\.hotjar\.com|hj\s*\(\s*['"]init/i },
    { name: 'PostHog', pattern: /posthog\.com|app\.posthog|us\.i\.posthog/i },
    { name: 'Segment', pattern: /cdn\.segment\.com|analytics\.load/i },
    // Payments & commerce
    { name: 'Stripe', pattern: /js\.stripe\.com|checkout\.stripe\.com/i },
    { name: 'Paddle', pattern: /cdn\.paddle\.com|paddle\.js/i },
    { name: 'Shopify', pattern: /cdn\.shopify\.com|Shopify\.theme/i },
    { name: 'WooCommerce', pattern: /woocommerce|wc-blocks/i },
    // CRM, support & marketing
    { name: 'HubSpot', pattern: /js\.hs-scripts\.com|hsforms\.net|hubspot/i },
    { name: 'Salesforce', pattern: /salesforceliveagent|force\.com\/embeddedservice|pardot\.com/i },
    { name: 'Intercom', pattern: /widget\.intercom\.io|intercomSettings/i },
    { name: 'Crisp', pattern: /client\.crisp\.chat|\$crisp/i },
    { name: 'Zendesk', pattern: /static\.zdassets\.com|zendesk\.com/i },
    { name: 'Drift', pattern: /js\.driftt\.com|drift\.load/i },
    { name: 'Calendly', pattern: /assets\.calendly\.com|calendly\.com\//i },
    { name: 'Typeform', pattern: /embed\.typeform\.com|typeform\.com\/to\//i },
    { name: 'Mailchimp', pattern: /chimpstatic\.com|list-manage\.com/i },
    { name: 'Klaviyo', pattern: /static\.klaviyo\.com|klaviyo/i },
    // Infrastructure, CMS & frameworks
    { name: 'Cloudflare', pattern: /cloudflareinsights\.com|cdn-cgi\/|__cf_bm/i },
    { name: 'Vercel', pattern: /_vercel\/insights|vercel\.app|x-vercel-id/i },
    { name: 'Netlify', pattern: /netlify\.app|netlify-identity/i },
    { name: 'Webflow', pattern: /assets\.website-files\.com|data-wf-site|webflow\.com/i },
    { name: 'WordPress', pattern: /\/wp-content\/|\/wp-includes\/|generator"[^>]*WordPress/i },
    { name: 'Next.js', pattern: /\/_next\/static\/|__NEXT_DATA__/i },
    { name: 'React', pattern: /data-reactroot|react-dom|__REACT_DEVTOOLS/i },
    { name: 'Vue', pattern: /__VUE__|data-v-[a-f0-9]{8}|vue\.runtime/i },
    { name: 'Tailwind CSS', pattern: /tailwindcss|class="[^"]*\b(?:sm|md|lg):(?:flex|grid|px-)/i },
    { name: 'Sentry', pattern: /browser\.sentry-cdn\.com|sentry\.io\/api/i },
];

const ROLE_PREFIXES = {
    sales: /^(sales|revenue|biz|bizdev|business|partners|partnerships|growth|deals|enterprise|demos?|quotes?)@/i,
    support: /^(support|help|helpdesk|care|cs|success|service|ticket|billing|orders?)@/i,
    hr: /^(hr|jobs|careers|talent|recruiting|recruitment|people|hiring)@/i,
    general: /^(info|hello|hi|contact|team|office|admin|press|media|pr|legal|privacy|security|founder|enquiries|inquiries|mail|office)@/i,
};

function isValidCleanEmail(raw: string): boolean {
    const email = raw.trim().toLowerCase().replace(/^mailto:/, '').split('?')[0].replace(/[.,;:)>\]'"]+$/, '');
    if (!email || email.length < 6 || email.length > 120) return false;
    const parts = email.split('@');
    if (parts.length !== 2) return false;
    const [local, domain] = parts;
    if (!local || !domain || !domain.includes('.')) return false;
    if (JUNK_EMAIL_EXTENSIONS.test(email)) return false;
    if (JUNK_EMAIL_EXTENSIONS.test(local)) return false;
    if (/^\d+x\d+/.test(domain)) return false;
    if (JUNK_EMAIL_DOMAINS.has(domain)) return false;
    if (domain.endsWith('.sentry.io') || domain.endsWith('.wixpress.com')) return false;
    if (local.includes('..') || domain.includes('..')) return false;
    return /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}$/.test(email);
}

function normalizeEmail(raw: string): string | null {
    const cleaned = raw
        .trim()
        .toLowerCase()
        .replace(/^mailto:/, '')
        .split('?')[0]
        .replace(/%40/g, '@')
        .replace(/[.,;:)>\]'"]+$/, '');
    return isValidCleanEmail(cleaned) ? cleaned : null;
}

function extractVisibleText(html: string): string {
    const clone = cheerio.load(html);
    clone('script, style, noscript, svg').remove();
    return clone('body').text();
}

export function decodeCloudflareEmail(hex: string): string | null {
    const clean = hex.trim();
    if (clean.length < 4 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
        return null;
    }
    const key = Number.parseInt(clean.slice(0, 2), 16);
    if (!Number.isFinite(key)) return null;
    let out = '';
    for (let i = 2; i < clean.length; i += 2) {
        const byte = Number.parseInt(clean.slice(i, i + 2), 16);
        out += String.fromCharCode(byte ^ key);
    }
    return normalizeEmail(out);
}

function extractEmailsFromPage($: cheerio.CheerioAPI, visibleText: string): string[] {
    const found = new Set<string>();

    // 1. Explicit mailto: links
    $('a[href^="mailto:" i]').each((_, el) => {
        const href = $(el).attr('href') ?? '';
        const email = normalizeEmail(href);
        if (email) found.add(email);
    });

    // 2. Cloudflare data-cfemail & email-protection hrefs
    $('[data-cfemail]').each((_, el) => {
        const email = decodeCloudflareEmail($(el).attr('data-cfemail') ?? '');
        if (email) found.add(email);
    });
    $('a[href*="/cdn-cgi/l/email-protection#" i]').each((_, el) => {
        const href = $(el).attr('href') ?? '';
        const hashIdx = href.indexOf('#');
        if (hashIdx !== -1) {
            const email = decodeCloudflareEmail(href.slice(hashIdx + 1));
            if (email) found.add(email);
        }
    });

    // 3. Visible text emails

    for (const m of visibleText.matchAll(EMAIL_REGEX)) {
        const email = normalizeEmail(m[0]);
        if (email) found.add(email);
    }

    // 3. De-obfuscated emails: "name [at] domain [dot] com" / "name (at) domain.com"
    for (const m of visibleText.matchAll(OBFUSCATED_EMAIL_REGEX)) {
        const local = m[1];
        const domain = m[2].replace(/\s*(?:\[dot\]|\(dot\)|\{dot\})\s*/gi, '.').replace(/\s+/g, '');
        const email = normalizeEmail(`${local}@${domain}`);
        if (email) found.add(email);
    }

    // 4. JSON-LD email & contactPoint.email fields
    $('script[type="application/ld+json"]').each((_, el) => {
        const raw = $(el).html();
        if (!raw) return;
        for (const m of raw.matchAll(EMAIL_REGEX)) {
            const email = normalizeEmail(m[0]);
            if (email) found.add(email);
        }
    });

    return Array.from(found);
}

export function classifyEmails(emails: string[]): CategorizedEmails {
    const buckets: CategorizedEmails = {
        sales: [],
        support: [],
        hr: [],
        general: [],
        personal: [],
    };
    for (const email of emails) {
        if (ROLE_PREFIXES.sales.test(email)) buckets.sales.push(email);
        else if (ROLE_PREFIXES.support.test(email)) buckets.support.push(email);
        else if (ROLE_PREFIXES.hr.test(email)) buckets.hr.push(email);
        else if (ROLE_PREFIXES.general.test(email)) buckets.general.push(email);
        else buckets.personal.push(email);
    }
    return buckets;
}

function pickPrimaryEmail(categorized: CategorizedEmails, domain: string): string | null {
    const allOrdered = [
        ...categorized.sales,
        ...categorized.general,
        ...categorized.personal,
        ...categorized.support,
        ...categorized.hr,
    ];
    if (allOrdered.length === 0) return null;
    const sameDomain = allOrdered.find((e) => {
        const eDomain = e.split('@')[1] ?? '';
        return eDomain === domain || eDomain.endsWith(`.${domain}`);
    });
    return sameDomain ?? allOrdered[0];
}

function normalizePhone(raw: string): string | null {
    const cleaned = raw.replace(/^tel:/i, '').trim().replace(/\s+/g, ' ');
    const digits = cleaned.replace(/\D/g, '');
    if (digits.length < 8 || digits.length > 15) return null;
    if (/^(\d)\1+$/.test(digits)) return null;
    // Reject obvious ISO dates (e.g. 2026-12-28) and version numbers
    if (/^\d{4}-\d{2}-\d{2}$/.test(cleaned)) return null;
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(cleaned)) return null;
    return cleaned;
}

function extractPhones($: cheerio.CheerioAPI, visibleText: string): string[] {
    const phones = new Set<string>();
    $('a[href^="tel:" i]').each((_, el) => {
        const norm = normalizePhone($(el).attr('href') ?? '');
        if (norm) phones.add(norm);
    });
    for (const m of visibleText.matchAll(PHONE_CANDIDATE_REGEX)) {
        const norm = normalizePhone(m[0]);
        if (norm) phones.add(norm);
    }
    return Array.from(phones).slice(0, 10);
}

function extractJsonLdOrg($: cheerio.CheerioAPI): {
    companyName: string | null;
    description: string | null;
    address: string | null;
    foundingDate: string | null;
} {
    let companyName: string | null = null;
    let description: string | null = null;
    let address: string | null = null;
    let foundingDate: string | null = null;

    const inspectNode = (node: unknown) => {
        if (!node || typeof node !== 'object') return;
        if (Array.isArray(node)) {
            for (const item of node) inspectNode(item);
            return;
        }
        const obj = node as Record<string, unknown>;
        if (obj['@graph']) inspectNode(obj['@graph']);
        const typeVal = String(obj['@type'] ?? '').toLowerCase();
        if (typeVal.includes('organization') || typeVal.includes('localbusiness') || typeVal.includes('corporation')) {
            if (!companyName && typeof obj.name === 'string' && obj.name.trim()) {
                companyName = obj.name.trim();
            }
            if (!description && typeof obj.description === 'string' && obj.description.trim()) {
                description = obj.description.trim().slice(0, 300);
            }
            if (!foundingDate && typeof obj.foundingDate === 'string' && obj.foundingDate.trim()) {
                foundingDate = obj.foundingDate.trim();
            }
            if (!address && obj.address) {
                if (typeof obj.address === 'string') {
                    address = obj.address.trim();
                } else if (typeof obj.address === 'object') {
                    const addr = obj.address as Record<string, unknown>;
                    const parts = [
                        addr.streetAddress,
                        addr.addressLocality,
                        addr.addressRegion,
                        addr.postalCode,
                        addr.addressCountry,
                    ]
                        .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
                        .map((v) => v.trim());
                    if (parts.length > 0) address = parts.join(', ');
                }
            }
        }
    };

    $('script[type="application/ld+json"]').each((_, el) => {
        try {
            const parsed = JSON.parse($(el).html() ?? '');
            inspectNode(parsed);
        } catch {
            // ignore malformed JSON-LD blocks
        }
    });

    return { companyName, description, address, foundingDate };
}

function detectTechStack(html: string, headers: Record<string, string>): string[] {
    const headerBlob = Object.entries(headers)
        .map(([k, v]) => `${k}: ${v}`)
        .join('\n');
    const haystack = `${headerBlob}\n${html}`;
    const detected: string[] = [];
    for (const sig of TECH_SIGNATURES) {
        if (sig.pattern.test(haystack)) {
            detected.push(sig.name);
        }
    }
    return detected;
}

function resolveSafeHttpUrl(href: string, baseUrl: string): string | null {
    try {
        const parsed = new URL(href, baseUrl);
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
        parsed.hash = '';
        return parsed.toString();
    } catch {
        return null;
    }
}

function discoverInternalPriorityPages(
    $: cheerio.CheerioAPI,
    baseUrl: string,
    rootDomain: string,
    limit: number,
): string[] {
    if (limit <= 0) return [];
    const scored = new Map<string, number>();
    const normalizedBase = new URL(baseUrl);
    normalizedBase.hash = '';

    $('a[href]').each((_, el) => {
        const href = $(el).attr('href');
        if (!href) return;
        const resolved = resolveSafeHttpUrl(href, baseUrl);
        if (!resolved) return;
        const target = new URL(resolved);
        const targetDomain = target.hostname.toLowerCase().replace(/^www\./, '');
        if (targetDomain !== rootDomain) return;
        if (target.pathname === normalizedBase.pathname && target.search === normalizedBase.search) return;

        for (const rule of PRIORITY_PATH_RULES) {
            if (rule.pattern.test(target.pathname)) {
                const prev = scored.get(resolved) ?? 0;
                if (rule.weight > prev) scored.set(resolved, rule.weight);
            }
        }
    });

    return Array.from(scored.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, limit)
        .map(([url]) => url);
}

function isSocialShareUrl(lowerUrl: string): boolean {
    return /linkedin\.com\/(?:sharearticle|sharing\/)|(?:twitter\.com|x\.com)\/(?:intent\/|share\b)|facebook\.com\/sharer(?:\.php)?/i.test(
        lowerUrl,
    );
}

function mergeSocialAndBusinessLinks(
    $: cheerio.CheerioAPI,
    baseUrl: string,
    socials: SocialLinks,
    booking: Set<string>,
    messaging: Set<string>,
    urls: {
        contactUrl: string | null;
        pricingUrl: string | null;
        careersUrl: string | null;
        docsUrl: string | null;
        blogUrl: string | null;
    },
) {
    $('a[href]').each((_, el) => {
        const href = $(el).attr('href');
        if (!href) return;
        const resolved = resolveSafeHttpUrl(href, baseUrl);
        if (!resolved) return;
        const lower = resolved.toLowerCase();

        // Social links (ignore share buttons; prefer /company/ for LinkedIn)
        if (!isSocialShareUrl(lower)) {
            if (lower.includes('linkedin.com/')) {
                if (!socials.linkedin || (!socials.linkedin.toLowerCase().includes('/company/') && lower.includes('/company/'))) {
                    socials.linkedin = resolved;
                }
            } else if (!socials.twitter && (lower.includes('twitter.com/') || lower.includes('x.com/'))) socials.twitter = resolved;
            else if (!socials.facebook && lower.includes('facebook.com/')) socials.facebook = resolved;
            else if (!socials.instagram && lower.includes('instagram.com/')) socials.instagram = resolved;
            else if (!socials.youtube && lower.includes('youtube.com/')) socials.youtube = resolved;
            else if (!socials.tiktok && lower.includes('tiktok.com/')) socials.tiktok = resolved;
            else if (!socials.github && lower.includes('github.com/')) socials.github = resolved;
        }

        // Booking & messaging links
        if (/calendly\.com\/|cal\.com\/|meetings\.hubspot\.com\//i.test(lower)) booking.add(resolved);
        if (/wa\.me\/|api\.whatsapp\.com\/|t\.me\//i.test(lower)) messaging.add(resolved);

        // Key company pages
        const pathname = new URL(resolved).pathname.toLowerCase();
        if (!urls.contactUrl && /\/(contact|contact-us)(\/|$)/.test(pathname)) urls.contactUrl = resolved;
        if (!urls.pricingUrl && /\/(pricing|plans)(\/|$)/.test(pathname)) urls.pricingUrl = resolved;
        if (!urls.careersUrl && /\/(careers|jobs|hiring|join-us)(\/|$)/.test(pathname)) urls.careersUrl = resolved;
        if (!urls.docsUrl && (/\/(docs|documentation|api-reference)(\/|$)/.test(pathname) || lower.startsWith('https://docs.'))) {
            urls.docsUrl = resolved;
        }
        if (!urls.blogUrl && /\/(blog|articles|insights|news)(\/|$)/.test(pathname)) urls.blogUrl = resolved;
    });
}

/**
 * Crawls a public domain's homepage + high-value contact/about/team/legal pages
 * to extract emails, phones, socials, booking links, firmographics, tech/ad pixels,
 * and optional live DNS MX/SPF/DMARC deliverability signals.
 * Throws if the homepage fails so callers never charge on unreachable domains.
 */
export async function enrichDomain(
    rawUrl: string,
    options: EnrichOptions = {},
    deps: EnrichDeps = {},
): Promise<EnrichedDomainResult> {
    const fetcher = deps.fetcher ?? safeFetchText;
    const dnsResolver = deps.dnsResolver ?? defaultDnsResolver;
    const maxPages = Math.min(8, Math.max(1, options.maxPagesPerDomain ?? 4));
    const shouldVerifyDns = options.verifyEmailDns ?? true;

    const normalized = normalizeTargetUrl(rawUrl);
    const homeRes = await fetcher(normalized.toString());
    if (!homeRes.ok) {
        throw new Error(`Homepage fetch failed with HTTP ${homeRes.status} for ${normalized.toString()}`);
    }

    const finalUrl = homeRes.url;
    const rootDomain = new URL(finalUrl).hostname.toLowerCase().replace(/^www\./, '');
    const $home = cheerio.load(homeRes.body);

    const jsonLd = extractJsonLdOrg($home);
    const ogSiteName = $home('meta[property="og:site_name"]').attr('content')?.trim() || null;
    const metaDesc = $home('meta[name="description"]').attr('content')?.trim() || null;
    const pageTitle = $home('title').text().trim() || null;
    const language = $home('html').attr('lang')?.trim() || null;

    const companyName = jsonLd.companyName ?? ogSiteName ?? (pageTitle ? pageTitle.split(/[|–—-]/)[0].trim() : null);
    const description = jsonLd.description ?? (metaDesc ? metaDesc.slice(0, 300) : null);

    const homeVisibleText = extractVisibleText(homeRes.body);
    const emailSet = new Set<string>(extractEmailsFromPage($home, homeVisibleText));
    const phoneSet = new Set<string>(extractPhones($home, homeVisibleText));
    const bookingSet = new Set<string>();
    const messagingSet = new Set<string>();
    const techSet = new Set<string>(detectTechStack(homeRes.body, homeRes.headers));
    const socials: SocialLinks = {
        linkedin: null,
        twitter: null,
        facebook: null,
        instagram: null,
        youtube: null,
        tiktok: null,
        github: null,
    };
    const keyUrls = {
        contactUrl: null as string | null,
        pricingUrl: null as string | null,
        careersUrl: null as string | null,
        docsUrl: null as string | null,
        blogUrl: null as string | null,
    };

    mergeSocialAndBusinessLinks($home, finalUrl, socials, bookingSet, messagingSet, keyUrls);

    const crawledUrls: string[] = [finalUrl];
    const subPages = discoverInternalPriorityPages($home, finalUrl, rootDomain, maxPages - 1);

    for (const subUrl of subPages) {
        try {
            const subRes = await fetcher(subUrl);
            if (!subRes.ok) continue;
            crawledUrls.push(subRes.url);
            const $sub = cheerio.load(subRes.body);
            const subVisibleText = extractVisibleText(subRes.body);
            for (const e of extractEmailsFromPage($sub, subVisibleText)) emailSet.add(e);
            for (const p of extractPhones($sub, subVisibleText)) phoneSet.add(p);
            for (const t of detectTechStack(subRes.body, subRes.headers)) techSet.add(t);
            mergeSocialAndBusinessLinks($sub, subRes.url, socials, bookingSet, messagingSet, keyUrls);
        } catch {
            // Subpage errors are non-fatal; keep homepage + successful subpages
        }
    }

    const emails = Array.from(emailSet).sort();
    const categorizedEmails = classifyEmails(emails);
    const primaryEmail = pickPrimaryEmail(categorizedEmails, rootDomain);

    let dnsReport: EmailDnsReport | null = null;
    if (shouldVerifyDns) {
        dnsReport = await verifyDomainEmailDns(rootDomain, dnsResolver);
    }

    return {
        domain: rootDomain,
        url: finalUrl,
        companyName,
        description,
        address: jsonLd.address,
        foundingDate: jsonLd.foundingDate,
        language,
        primaryEmail,
        emails,
        emailCount: emails.length,
        categorizedEmails,
        phones: Array.from(phoneSet).slice(0, 10),
        bookingLinks: Array.from(bookingSet).slice(0, 5),
        messagingLinks: Array.from(messagingSet).slice(0, 5),
        linkedin: socials.linkedin,
        socialLinks: socials,
        contactUrl: keyUrls.contactUrl,
        pricingUrl: keyUrls.pricingUrl,
        careersUrl: keyUrls.careersUrl,
        docsUrl: keyUrls.docsUrl,
        blogUrl: keyUrls.blogUrl,
        isHiring: Boolean(keyUrls.careersUrl),
        techStack: Array.from(techSet).sort(),
        pagesCrawled: crawledUrls.length,
        crawledUrls,
        dnsChecked: Boolean(dnsReport),
        hasMx: dnsReport ? dnsReport.hasMx : null,
        mxProvider: dnsReport ? dnsReport.mxProvider : null,
        hasSpf: dnsReport ? dnsReport.hasSpf : null,
        hasDmarc: dnsReport ? dnsReport.hasDmarc : null,
        deliverabilityReady: dnsReport ? dnsReport.deliverabilityReady : null,
        mxRecords: dnsReport ? dnsReport.mxRecords : [],
        error: null,
    };
}
