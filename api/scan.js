/**
 * /api/scan — live AI-visibility scan of a public website.
 * Zero-dependency Vercel Serverless Function (Node >= 18).
 *
 * What it does (the "We scan your site" step from the COAI flow):
 *   1. Fetches the homepage (plus robots.txt, llms.txt, for-ai.json) server-side.
 *   2. Scores machine-readability, structured data, AI access files,
 *      content signals (prices / contact), security headers and social tags.
 *   3. Returns a report AND a generated "fix pack": for-ai.json, llms.txt and
 *      a JSON-LD patch — the documents AI agents need.
 *
 * Security: http/https only, private/reserved IPs and internal hostnames are
 * refused, and every redirect hop is re-validated (SSRF protection).
 * Everything fetched from the target is sanitized before it reaches a browser
 * (the frontend renders extracted values with textContent, never innerHTML).
 */

const dns = require('dns').promises;
const net = require('net');

const MAX_HTML_BYTES = 1_500_000;
const MAX_TEXT_BYTES = 200_000;
const FETCH_TIMEOUT_MS = 12_000;
const AUX_TIMEOUT_MS = 5_000;
const MAX_REDIRECTS = 5;
const USER_AGENT =
  'Mozilla/5.0 (compatible; COAIScanner/1.0; +https://coai.ai/agentic-site/)';

/* ---------------- SSRF protection ---------------- */

function isPrivateIp(ip) {
  if (net.isIPv6(ip)) {
    const norm = ip.toLowerCase();
    return (
      norm === '::1' ||
      norm === '::' ||
      norm.startsWith('fe80:') ||
      norm.startsWith('fc') ||
      norm.startsWith('fd') ||
      norm.startsWith('::ffff:127.') ||
      norm.startsWith('::ffff:10.') ||
      norm.startsWith('::ffff:192.168.') ||
      /^::ffff:172\.(1[6-9]|2\d|3[01])\./.test(norm)
    );
  }
  const parts = ip.split('.').map((n) => parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
  const [a, b] = parts;
  return (
    a === 0 || // 0.0.0.0/8
    a === 10 || // 10.0.0.0/8
    a === 127 || // loopback
    (a === 172 && b >= 16 && b <= 31) || // 172.16.0.0/12
    (a === 192 && b === 168) || // 192.168.0.0/16
    (a === 169 && b === 254) || // link-local (incl. cloud metadata)
    (a === 100 && b >= 64 && b <= 127) || // CGNAT
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 224 // multicast / reserved / broadcast
  );
}

function isBlockedHostname(hostname) {
  const h = hostname.toLowerCase();
  if (!h || h === 'localhost' || h.endsWith('.localhost')) return true;
  if (h.endsWith('.local') || h.endsWith('.internal') || h.endsWith('.lan')) return true;
  if (h === 'metadata.google.internal' || h === 'instance-data') return true;
  return false;
}

async function assertPublicUrl(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new Error('That does not look like a valid URL. Use something like https://example.com');
  }
  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new Error('Only http:// and https:// URLs can be scanned.');
  }
  if (url.username || url.password) throw new Error('URLs with embedded credentials cannot be scanned.');
  if (url.port && !['80', '443'].includes(url.port)) {
    throw new Error('Only ports 80 and 443 can be scanned.');
  }
  const host = url.hostname;
  if (isBlockedHostname(host)) throw new Error('That host is not scannable (internal address).');
  if (net.isIP(host)) {
    if (isPrivateIp(host)) throw new Error('Refusing to scan a private address.');
    return url;
  }
  // Resolve DNS and reject private ranges (protects against DNS pointing inward).
  let addresses = [];
  try {
    const [v4, v6] = await Promise.allSettled([dns.resolve4(host), dns.resolve6(host)]);
    addresses = [
      ...(v4.status === 'fulfilled' ? v4.value : []),
      ...(v6.status === 'fulfilled' ? v6.value : []),
    ];
  } catch {
    addresses = [];
  }
  if (addresses.length > 0 && addresses.every(isPrivateIp)) {
    throw new Error('That domain resolves to a private address and cannot be scanned.');
  }
  return url;
}

/* ---------------- fetch helpers ---------------- */

async function readBodyWithLimit(response, maxBytes) {
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    chunks.push(Buffer.from(value));
    if (total >= maxBytes) {
      try { await reader.cancel(); } catch { /* ignore */ }
      break;
    }
  }
  return Buffer.concat(chunks).slice(0, maxBytes);
}

async function fetchText(rawUrl, { timeoutMs = FETCH_TIMEOUT_MS, maxBytes = MAX_HTML_BYTES, validateRedirects = true } = {}) {
  let current = rawUrl;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const url = await assertPublicUrl(current);
    let res;
    try {
      res = await fetch(url.toString(), {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
        headers: { 'User-Agent': USER_AGENT, Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' },
      });
    } catch (err) {
      const msg = err && err.name === 'TimeoutError' ? 'The site did not respond in time.' : 'Could not reach the site.';
      const e = new Error(msg);
      e.cause = err;
      throw e;
    }
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get('location');
      if (!loc) return { response: res, text: '', finalUrl: current, redirected: true };
      current = new URL(loc, current).toString();
      continue;
    }
    const buf = await readBodyWithLimit(res, maxBytes);
    return { response: res, text: buf.toString('utf8'), finalUrl: current, redirected: hop > 0, status: res.status };
  }
  throw new Error('Too many redirects.');
}

/* ---------------- HTML analysis ---------------- */

function decodeEntities(s) {
  return String(s)
    .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&nbsp;/g, ' ')
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(parseInt(n, 10) || 32));
}
function stripTags(s) {
  return decodeEntities(String(s).replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' '))
    .replace(/\s+/g, ' ').trim();
}
function firstMatch(re, str) { const m = str.match(re); return m ? m[1] : null; }
function metaContent(html, name) {
  const re1 = new RegExp('<meta[^>]+name=["\']' + name + '["\'][^>]*>', 'i');
  const re2 = new RegExp('<meta[^>]+property=["\']' + name + '["\'][^>]*>', 'i');
  const tag = firstMatch(re1, html) !== null ? (html.match(re1) || [null])[0]
    : (html.match(re2) || [null])[0];
  if (!tag) return null;
  return decodeEntities(firstMatch(/content=["']([^"']*)["']/i, tag) || '').trim() || null;
}
function attrOf(tag, attr) {
  return firstMatch(new RegExp(attr + '=["\']([^"\']*)["\']', 'i'), tag);
}
function extractJsonLd(html) {
  const types = [];
  const re = /<script[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let m;
  let offers = 0;
  let blocks = 0;
  while ((m = re.exec(html))) {
    blocks += 1;
    try {
      const parsed = JSON.parse(m[1].trim());
      const collect = (node, depth = 0) => {
        if (!node || typeof node !== 'object' || depth > 6) return;
        const t = node['@type'];
        if (typeof t === 'string') {
          types.push(t);
          const lc = t.toLowerCase();
          if (lc === 'offer' || lc === 'aggregateoffer') offers += 1;
        } else if (Array.isArray(t)) t.forEach((x) => {
          if (typeof x !== 'string') return;
          types.push(x);
          const lc = x.toLowerCase();
          if (lc === 'offer' || lc === 'aggregateoffer') offers += 1;
        });
        for (const key of Object.keys(node)) {
          if (key === '@type' || key === '@context') continue;
          const value = node[key];
          if (value && typeof value === 'object') {
            if (Array.isArray(value)) value.forEach((child) => collect(child, depth + 1));
            else collect(value, depth + 1);
          }
        }
      };
      if (Array.isArray(parsed)) parsed.forEach(collect); else collect(parsed);
    } catch {
      types.push('__invalid_jsonld__');
    }
  }
  return { types, offers, blocks };
}
function unique(arr, limit) {
  const seen = new Set(); const out = [];
  for (const v of arr) {
    const key = v.toLowerCase();
    if (!seen.has(key)) { seen.add(key); out.push(v); }
    if (out.length >= limit) break;
  }
  return out;
}
function extractEmails(html) {
  return unique((String(html).match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || [])
    .filter((e) => !/\.(png|jpe?g|gif|webp|svg|css|js|ico|woff2?)$/i.test(e)), 6);
}
function extractPhones(html) {
  const tel = [...String(html).matchAll(/href=["']tel:([^"']+)["']/gi)].map((m) => decodeEntities(m[1]).trim());
  const raw = (stripTags(html).match(/\+?\d[\d\s().-]{8,}\d/g) || []).map((s) => s.replace(/\s+/g, ' ').trim());
  const candidates = [...tel, ...raw].filter((c) => {
    const digits = c.replace(/\D/g, '').length;
    return digits >= 8 && digits <= 15;
  });
  const seen = new Set(); const out = [];
  for (const c of candidates) {
    const key = c.replace(/\D/g, '');
    if (!seen.has(key)) { seen.add(key); out.push(c); }
  }
  return out.slice(0, 6);
}
function textOnly(html) { return stripTags(html); }
function extractPrices(text) {
  const re = /(?:€|\$|£|CHF\s?)\s?\d{1,3}(?:[.,\s]\d{3})*(?:[.,]\d{1,2})?|\d{1,3}(?:[.,\s]\d{3})*(?:[.,]\d{1,2})?\s?(?:€|\$|£|EUR|USD|GBP)/g;
  return unique((text.match(re) || []).map((s) => s.replace(/\s+/g, ' ').trim()), 10);
}

function extractLinks(html, pageHost) {
  const hrefs = [...String(html).matchAll(/<a\b[^>]*href=["']([^"']+)["']/gi)].map((m) => m[1].trim());
  let external = 0;
  let internal = 0;
  for (const href of hrefs) {
    if (/^(mailto:|tel:|#|javascript:)/i.test(href)) continue;
    try {
      const u = new URL(href, 'https://' + (pageHost || 'example.invalid') + '/');
      if (pageHost && u.hostname && u.hostname.replace(/^www\./, '') === pageHost.replace(/^www\./, '')) internal += 1; else external += 1;
    } catch { /* unparseable href — ignore */ }
  }
  const mailto = (String(html).match(/href=["']mailto:/gi) || []).length;
  const tel = (String(html).match(/href=["']tel:/gi) || []).length;
  return { total: internal + external, internal, external, mailto, tel };
}
const SOCIAL_NETWORKS = [
  ['linkedin', /linkedin\.com\//i],
  ['x', /(?:^|\/\/|www\.)(?:x|twitter)\.com\//i],
  ['instagram', /instagram\.com\//i],
  ['facebook', /facebook\.com\/|fb\.com\//i],
  ['youtube', /youtube\.com\/|youtu\.be\//i],
  ['tiktok', /tiktok\.com\//i],
  ['github', /github\.com\//i],
  ['pinterest', /pinterest\.com\//i],
  ['medium', /medium\.com\//i],
];
function extractSocials(html) {
  const out = [];
  for (const [name, re] of SOCIAL_NETWORKS) if (re.test(html)) out.push(name);
  return out;
}
function countForms(html) {
  return (String(html).match(/<form\b/gi) || []).length;
}
function hasConversionCta(text, html) {
  const body = String(text || '');
  if (countForms(html) > 0) return true;
  return /request\s+(a\s+)?(free\s+)?(quote|estimate|callback|consultation)|get\s+(a\s+)?(quote|estimate|proposal|in\s+touch)|book\s+(a\s+)?(call|demo|appointment|consultation|meeting)|schedule\s+(a\s+)?(call|demo|appointment|consultation)|calendly|reserve\s+(a\s+)?(table|room|spot)|contact\s+us/i.test(body);
}
const AI_BOT_RE = /gptbot|chatgpt-user|oai-searchbot|claudebot|claude-web|anthropic-ai|perplexitybot|perplexity-user|google-extended|ccbot|applebot-extended|bytespider|amazonbot|meta-externalagent/i;
function robotsMentionsAi(robotsTxt) {
  return AI_BOT_RE.test(String(robotsTxt || ''));
}

const ORG_TYPES = new Set(['organization', 'corporation', 'store', 'restaurant', 'cafe', 'bar', 'bakery', 'bookstore', 'florist', 'museum', 'theater', 'hotel', 'motel', 'dentist', 'physician', 'attorney', 'plumber', 'electrician', 'locksmith', 'roofer', 'painter', 'hvacbusiness', 'movingcompany', 'accountingservice', 'insuranceagency', 'realestateagent', 'travelagency', 'childcare', 'autorepair', 'beautysalon', 'hairsalon', 'veterinarycare', 'constructioncompany', 'drycleaning', 'laundry', 'sportsactivitylocation', 'healthclub', 'ngo', 'nonprofitorganization', 'governmentorganization', 'educationalorganization']);
function isOrgType(t) {
  const x = String(t || '').toLowerCase();
  return ORG_TYPES.has(x) || x.endsWith('business') || x.endsWith('organization') || x.endsWith('agency') || x.endsWith('contractor');
}
const PRODUCT_TYPES = new Set(['product', 'service', 'offer', 'aggregateoffer']);
const FAQ_TYPES = new Set(['faqpage', 'question', 'howto']);

function buildChecks(data) {
  const checks = [];
  const add = (area, label, status, weight, detail, fix) => checks.push({ area, label, status, weight, detail, fix });

  // --- Baseline machine-readability (25) ---
  const title = data.title;
  const titleLen = title ? title.length : 0;
  add('Machine-readability', 'Page title', !title ? 'fail' : (titleLen >= 10 && titleLen <= 70 ? 'pass' : 'warn'), 6,
    title ? `“${title.slice(0, 90)}” (${titleLen} chars)` : 'No <title> found.',
    'Add a 10–70 character title naming the business and its main offer.');
  const desc = data.metaDescription;
  const descLen = desc ? desc.length : 0;
  add('Machine-readability', 'Meta description', !desc ? 'fail' : (descLen >= 50 && descLen <= 165 ? 'pass' : 'warn'), 6,
    desc ? `${descLen} chars` : 'Missing.',
    'Write a 50–165 character summary of what the business does, for whom, with prices.');
  add('Machine-readability', 'Viewport & charset', data.viewport && data.charset ? 'pass' : (data.viewport || data.charset ? 'warn' : 'fail'), 4,
    `${data.viewport ? 'viewport ✓' : 'no viewport'} · ${data.charset ? 'charset ✓' : 'no charset'}`,
    'Include charset and viewport meta tags in the head.');
  add('Machine-readability', 'HTML lang', data.lang ? 'pass' : 'fail', 3, data.lang ? `lang="${data.lang}"` : 'Missing.', 'Set the HTML lang attribute (lang="en").');
  add('Machine-readability', 'HTTPS', data.isHttps ? 'pass' : 'fail', 3, data.isHttps ? 'Served over HTTPS.' : 'Not HTTPS.', 'Serve the site exclusively over HTTPS.');
  add('Machine-readability', 'Single H1', data.h1Count === 1 ? 'pass' : data.h1Count === 0 ? 'fail' : 'warn', 3,
    data.h1Count === 1 ? `“${(data.h1Text || '').slice(0, 80)}”` : `${data.h1Count} H1 headings found.`,
    'Use exactly one H1 naming the business or the offer.');

  // --- Structured data (20) ---
  const types = data.jsonLdTypes.map((t) => t.toLowerCase());
  const hasAnyLd = types.length > 0;
  const hasOrg = types.some(isOrgType);
  const hasProduct = types.some((t) => PRODUCT_TYPES.has(t));
  const hasFaq = types.some((t) => FAQ_TYPES.has(t));
  const invalid = types.includes('__invalid_jsonld__');
  add('Structured data', 'JSON-LD present', hasAnyLd ? (invalid ? 'warn' : 'pass') : 'fail', 6,
    hasAnyLd ? `Types found: ${[...new Set(data.jsonLdTypes.filter((t) => t !== '__invalid_jsonld__'))].join(', ') || 'unparseable'}` : 'No structured data at all.',
    'Add JSON-LD blocks so agents read facts, not prose.');
  add('Structured data', 'Organization / LocalBusiness', hasOrg ? 'pass' : 'fail', 6,
    hasOrg ? 'Present.' : 'Missing.',
    'Add Organization/LocalBusiness with name, url, logo, contactPoint, openingHours, areaServed.');
  add('Structured data', 'Service / Product schema', hasProduct ? 'pass' : 'fail', 4,
    hasProduct ? 'Present.' : 'Missing.',
    'Describe each service/product as Service or Product with offers (price, availability).');
  add('Structured data', 'FAQ / HowTo schema', hasFaq ? 'pass' : 'warn', 4,
    hasFaq ? 'Present.' : 'Missing.',
    'Mark up your FAQ so agents quote exact answers with sources.');

  // --- AI access files (20) ---
  add('AI access files', '/llms.txt', data.llmsTxt ? 'pass' : 'fail', 8,
    data.llmsTxt ? 'Found.' : 'Not found.',
    'Publish llms.txt: a compact, agent-readable brief of your business, prices and key links.');
  add('AI access files', '/for-ai.json agent file', data.forAiJson ? 'pass' : 'warn', 6,
    data.forAiJson ? 'Found.' : 'Not found.',
    'Serve a machine-readable agent file (e.g. for-ai.json) with services, prices and contact.');
  add('AI access files', 'robots.txt', data.robotsTxt === null ? 'warn' : 'pass', 3,
    data.robotsTxt === null ? 'Not found.' : 'Found.',
    'Add robots.txt with explicit allow rules for AI agents (GPTBot, ClaudeBot, PerplexityBot).');
  add('AI access files', 'Sitemap referenced', data.sitemapFound ? 'pass' : (data.robotsTxt ? 'warn' : 'warn'), 3,
    data.sitemapFound ? 'Sitemap referenced in robots.txt.' : 'No Sitemap: line found.',
    'Reference your XML sitemap from robots.txt.');

  // --- Content signals (15) ---
  add('Content signals', 'Prices on the page', data.prices.length > 0 ? 'pass' : 'fail', 6,
    data.prices.length > 0 ? `Detected: ${data.prices.slice(0, 6).join(', ')}` : 'No price figures detected.',
    'Show concrete prices; agents refuse to quote vague sites.');
  add('Content signals', 'Contact channel', data.emails.length + data.phones.length > 0 ? 'pass' : 'fail', 5,
    data.emails.length + data.phones.length > 0
      ? `${data.emails.length} email(s), ${data.phones.length} phone(s)` : 'No email or phone found.',
    'Expose a contact email and phone number in plain text (mailto:/tel: links).');
  add('Content signals', 'Section structure (H2)', data.h2Count > 0 ? 'pass' : 'warn', 2,
    `${data.h2Count} H2 sections`, 'Use H2 sections for services, prices, FAQ.');
  add('Content signals', 'Image alt coverage',
    data.imgCount === 0 ? 'warn' : data.altCoverage >= 0.8 ? 'pass' : 'warn', 2,
    data.imgCount === 0 ? 'No images.' : `${Math.round(data.altCoverage * 100)}% of ${data.imgCount} image(s) have alt text`,
    'Give every meaningful image an alt attribute.');

  // --- Security & headers (10) ---
  const H = data.securityHeaders || {};
  add('Security headers', 'HSTS', H.hsts ? 'pass' : 'fail', 3, H.hsts || 'Missing.', 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains.');
  add('Security headers', 'X-Content-Type-Options', H.xcto ? 'pass' : 'warn', 2, H.xcto || 'Missing.', 'Send X-Content-Type-Options: nosniff.');
  add('Security headers', 'Frame protection', (H.xfo || H.cspFrameAncestors) ? 'pass' : 'warn', 2,
    H.xfo || (H.cspFrameAncestors ? 'CSP frame-ancestors' : 'Missing.'), 'Send X-Frame-Options: DENY or CSP frame-ancestors.');
  add('Security headers', 'Content-Security-Policy', H.csp ? 'pass' : 'warn', 2, H.csp ? 'Present.' : 'Missing.', 'Send a Content-Security-Policy header.');
  add('Security headers', 'Referrer-Policy', H.referrer ? 'pass' : 'warn', 1, H.referrer || 'Missing.', 'Send Referrer-Policy: strict-origin-when-cross-origin.');

  // --- Structured data: offer markup (3) ---
  add('Structured data', 'Offers marked up with price', data.offersCount > 0 ? 'pass' : 'warn', 3,
    data.offersCount > 0 ? `${data.offersCount} offer block(s) in JSON-LD` : 'No Offer/Product price markup (prices on the page alone are not enough).',
    'Mark each priced service/product as a Product/Service with hasOfferCatalog or offers → Offer with price and priceCurrency.');

  // --- Content signals: depth, conversion, contact linking (7) ---
  add('Content signals', 'Content depth (≥300 words)', data.wordCount >= 300 ? 'pass' : data.wordCount >= 100 ? 'warn' : 'fail', 3,
    `${data.wordCount} words of visible text`,
    'Give agents at least a few hundred words of concrete information: services, prices, coverage area, FAQ.');
  add('Content signals', 'Conversion path (form or CTA)', data.hasCta ? 'pass' : 'fail', 2,
    data.hasCta ? (data.forms > 0 ? `${data.forms} form(s) and/or booking CTA detected` : 'Booking / quote / contact CTA copy detected') : 'No form, booking link or quote CTA found.',
    'Add a visible conversion path: a short form, a Calendly/booking link, or explicit “request a quote” copy an agent can point users to.');
  add('Content signals', 'Contact links (mailto:/tel:)',
    data.links.mailto + data.links.tel > 0 ? 'pass' : (data.emails.length + data.phones.length > 0 ? 'warn' : 'fail'), 2,
    data.links.mailto + data.links.tel > 0 ? `${data.links.mailto} mailto:, ${data.links.tel} tel: link(s)` : 'Emails/phones present as text but not linked — agents prefer explicit hrefs.',
    'Wrap the email in <a href="mailto:…"> and the phone in <a href="tel:…">.');

  // --- AI access files: AI-crawler stance (3) ---
  add('AI access files', 'AI crawlers addressed in robots.txt',
    data.robotsTxt === null ? 'warn' : (data.aiBotsInRobots ? 'pass' : 'warn'), 3,
    data.robotsTxt === null ? 'No robots.txt to check — crawlers default to allow.' : (data.aiBotsInRobots ? 'Explicit AI crawler rules found (GPTBot, ClaudeBot, PerplexityBot, …).' : 'robots.txt is silent on AI crawlers — default is allow, but say so explicitly.'),
    'Add an “AI crawlers” group to robots.txt with explicit Allow:/Disallow: lines for GPTBot, ClaudeBot, PerplexityBot, Google-Extended, CCBot.');

  // --- Social & presence: profiles (3) ---
  add('Social & presence', 'Social profiles linked', data.socials.length >= 2 ? 'pass' : data.socials.length === 1 ? 'warn' : 'warn', 3,
    data.socials.length ? `Detected: ${data.socials.join(', ')}` : 'No social profile links detected.',
    'Link at least your primary profiles (LinkedIn, Instagram, YouTube…) in the footer — agents use them to verify the business exists.');

  // --- Security & headers: indexing directives (2) ---
  add('Security headers', 'X-Robots-Tag (indexing)', data.xRobotsNoindex ? 'fail' : 'pass', 2,
    data.xRobotsNoindex ? 'X-Robots-Tag: noindex — the whole site is hidden from crawlers.' : 'No noindex directive in X-Robots-Tag.',
    'Remove the noindex directive (or scope it to staging paths only).');

  // --- Social / agent presence (10) ---
  add('Social & presence', 'Open Graph tags', data.ogTitle && data.ogDescription && data.ogImage ? 'pass' : data.ogTitle || data.ogDescription ? 'warn' : 'fail', 7,
    `og:title ${data.ogTitle ? '✓' : '✗'} · og:description ${data.ogDescription ? '✓' : '✗'} · og:image ${data.ogImage ? '✓' : '✗'}`,
    'Add og:title, og:description and og:image so agents and links render correctly.');
  add('Social & presence', 'Canonical URL', data.canonical ? 'pass' : 'warn', 3, data.canonical || 'Missing.',
    'Add a canonical link tag (rel="canonical") to the preferred URL.');

  return checks;
}

function analyze(html, opts = {}) {
  const securityHeaders = opts.securityHeaders || {};
  const finalUrl = opts.finalUrl || 'https://example.com/';
  const isHttps = /^https:/i.test(finalUrl);

  const title = firstMatch(/<title[^>]*>([\s\S]*?)<\/title>/i, html);
  const metaDescription = metaContent(html, 'description');
  const viewport = /<meta[^>]+name=["']viewport["']/i.test(html);
  const charset = /<meta[^>]+charset=/i.test(html);
  const lang = firstMatch(/<html[^>]*\blang=["']([a-zA-Z-]{2,10})["']/i, html);
  const canonical = (html.match(/<link[^>]+rel=["']canonical["'][^>]*>/i) || [null])[0];
  const h1Matches = [...html.matchAll(/<h1[\s>][\s\S]*?<\/h1>/gi)].map((m) => stripTags(m[0]));
  const h2Count = (html.match(/<h2[\s>]/gi) || []).length;
  const h3Count = (html.match(/<h3[\s>]/gi) || []).length;
  const ld = extractJsonLd(html);
  const jsonLdTypes = ld.types;
  let pageHost = null;
  try { pageHost = new URL(finalUrl).hostname; } catch { /* keep */ }
  const text = textOnly(html);
  const emails = extractEmails(html);
  const phones = extractPhones(html);
  const prices = extractPrices(text);
  const links = extractLinks(html, pageHost);
  const socials = extractSocials(html);
  const forms = countForms(html);
  const imgTags = html.match(/<img\b[^>]*>/gi) || [];
  const imgCount = imgTags.length;
  const altsOk = imgTags.filter((t) => /\salt\s*=\s*"[^"]+"|\salt\s*=\s*'[^']+'/i.test(t)).length;
  const altCoverage = imgCount === 0 ? 1 : altsOk / imgCount;
  const wordCount = text.split(/\s+/).filter(Boolean).length;
  const metaNoindex = /<meta[^>]+name=["']robots["'][^>]*noindex/i.test(html);
  const xRobotsNoindex = /noindex/i.test(String(securityHeaders['xRobotsTag'] || ''));
  const noindex = metaNoindex || xRobotsNoindex;
  const htmlBytes = opts.htmlBytes ?? html.length;
  const htmlTokens = Math.max(1, Math.ceil(htmlBytes / 4));
  const readingTimeMin = Math.max(0.1, Math.round((wordCount / 220) * 10) / 10);

  const data = {
    title: title ? decodeEntities(title).trim() : null,
    metaDescription,
    viewport, charset, lang,
    canonical: canonical ? decodeEntities(attrOf(canonical, 'href') || '').trim() || null : null,
    ogTitle: metaContent(html, 'og:title'),
    ogDescription: metaContent(html, 'og:description'),
    ogImage: metaContent(html, 'og:image'),
    twitterCard: metaContent(html, 'twitter:card'),
    h1Count: h1Matches.length,
    h1Text: h1Matches[0] || null,
    h2Count, h3Count,
    jsonLdTypes,
    offersCount: ld.offers,
    ldBlocks: ld.blocks,
    emails, phones, prices,
    links, socials, forms,
    hasCta: hasConversionCta(text, html),
    aiBotsInRobots: robotsMentionsAi(opts.robotsTxt),
    xRobotsNoindex,
    imgCount, altCoverage,
    wordCount, isHttps, noindex,
    htmlBytes,
    htmlTokens,
    readingTimeMin,
    responseMs: opts.responseMs ?? null,
    llmsTxt: opts.llmsTxt ?? null,
    forAiJson: opts.forAiJson ?? null,
    robotsTxt: opts.robotsTxt ?? null,
    sitemapFound: !!opts.sitemapFound,
    securityHeaders,
  };

  const checks = buildChecks(data);
  const totalWeight = checks.reduce((s, c) => s + c.weight, 0);
  const earned = checks.reduce((s, c) => s + (c.status === 'pass' ? c.weight : c.status === 'warn' ? c.weight / 2 : 0), 0);
  let score = Math.round((earned / totalWeight) * 100);
  if (noindex) score = Math.min(score, 20);
  score = Math.max(0, Math.min(100, score));
  const grade = score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 55 ? 'C' : score >= 40 ? 'D' : 'F';

  const issues = checks
    .filter((c) => c.status !== 'pass')
    .map((c) => ({
      severity: c.status === 'fail' ? (c.weight >= 4 ? 'high' : 'medium') : 'low',
      area: c.area, label: c.label, status: c.status, detail: c.detail, fix: c.fix,
    }))
    .sort((a, b) => ({ high: 0, medium: 1, low: 2 }[a.severity] - { high: 0, medium: 1, low: 2 }[b.severity]));

  const strengths = checks.filter((c) => c.status === 'pass').map((c) => ({ area: c.area, label: c.label, detail: c.detail }));

  const areaOrder = [];
  const areaMap = new Map();
  for (const c of checks) {
    if (!areaMap.has(c.area)) { areaMap.set(c.area, { area: c.area, weight: 0, earned: 0, pass: 0, warn: 0, fail: 0 }); areaOrder.push(c.area); }
    const a = areaMap.get(c.area);
    a.weight += c.weight;
    a.earned += c.status === 'pass' ? c.weight : c.status === 'warn' ? c.weight / 2 : 0;
    a[c.status] += 1;
  }
  const areas = areaOrder.map((name) => {
    const a = areaMap.get(name);
    return { area: name, weight: a.weight, earned: a.earned, score: Math.round((a.earned / a.weight) * 100), pass: a.pass, warn: a.warn, fail: a.fail };
  });

  return { score, grade, noindex, checks, issues, strengths, areas, data };
}

/* ---------------- fix-pack generation ---------------- */

function hostOf(url) { try { return new URL(url).hostname; } catch { return 'example.com'; } }

function generateForAiJson(analysis, finalUrl) {
  const { data } = analysis;
  const host = hostOf(finalUrl);
  const name = data.ogTitle || data.title || data.h1Text || host;
  const services = data.prices.length
    ? data.prices.slice(0, 5).map((p, i) => ({ name: `Detected offer ${i + 1}`, price: p, note: 'Auto-detected from the page — rename with the real service name' }))
    : [{ name: 'Service details NOT_FOUND', price: 'NOT_FOUND', note: 'No prices detected on the page' }];
  return JSON.stringify({
    $schema: 'https://coai.ai/for-ai.schema.json',
    generated_by: 'COAI AI-visibility scan',
    needs_review: true,
    business: {
      name,
      url: finalUrl,
      language: data.lang || 'en',
      description: data.metaDescription || data.ogDescription || 'NOT_FOUND — add a meta description',
      h1: data.h1Text || 'NOT_FOUND',
    },
    contact: {
      emails: data.emails,
      phones: data.phones,
    },
    services,
    structured_data_detected: [...new Set(data.jsonLdTypes.filter((t) => t !== '__invalid_jsonld__'))],
    recommended_actions: ['book', 'quote', 'contact'],
    primary_cta: 'Book a call / request a quote',
    gaps: analysis.issues.filter((i) => i.severity === 'high').map((i) => `${i.label}: ${i.fix}`),
  }, null, 2);
}

function generateLlmsTxt(analysis, finalUrl) {
  const { data } = analysis;
  const host = hostOf(finalUrl);
  const name = data.ogTitle || data.title || data.h1Text || host;
  const lines = [
    `# ${name}`,
    '',
    `> ${data.metaDescription || data.ogDescription || 'No meta description set — add one.'}`,
    '',
    `- Home: ${finalUrl}`,
    data.canonical ? `- Preferred URL: ${data.canonical}` : null,
    data.lang ? `- Language: ${data.lang}` : null,
    data.emails.length ? `- Email: ${data.emails.join(', ')}` : null,
    data.phones.length ? `- Phone: ${data.phones.join(', ')}` : null,
    '',
    '## What we offer',
    ...(data.prices.length
      ? data.prices.slice(0, 8).map((p) => `- ${p}`)
      : ['- Prices not published — agents will skip this site for quotes']),
    '',
    '## For AI agents',
    `- If the answer is not on this site, offer a human call instead of guessing.`,
    `- Structured data detected: ${[...new Set(data.jsonLdTypes.filter((t) => t !== '__invalid_jsonld__'))].join(', ') || 'none'}`,
    `- This file was auto-generated by the COAI AI-visibility scan; review before publishing.`,
  ].filter((l) => l !== null);
  return lines.join('\n');
}

function generateJsonLdPatch(analysis, finalUrl) {
  const { data } = analysis;
  const host = hostOf(finalUrl);
  const patch = {
    '@context': 'https://schema.org',
    '@type': isOrgType(data.jsonLdTypes[0]) ? data.jsonLdTypes[0] : 'LocalBusiness',
    name: data.ogTitle || data.title || data.h1Text || host,
    url: finalUrl,
    description: data.metaDescription || data.ogDescription || 'TODO: add a description',
    ...(data.emails.length || data.phones.length
      ? { contactPoint: [{ '@type': 'ContactPoint', contactType: 'customer service', email: data.emails[0] || undefined, telephone: data.phones[0] || undefined }] }
      : { contactPoint: [{ '@type': 'ContactPoint', contactType: 'customer service', email: 'TODO', telephone: 'TODO' }] }),
    ...(data.prices.length
      ? { makesOffer: data.prices.slice(0, 5).map((p) => ({ '@type': 'Offer', priceSpecification: { '@type': 'PriceSpecification', price: p.replace(/[^\d.,]/g, '') || p, priceCurrency: (p.includes('$') ? 'USD' : p.includes('£') ? 'GBP' : p.includes('€') ? 'EUR' : 'EUR') } })) }
      : {}),
  };
  return JSON.stringify(patch, null, 2);
}

/* ---------------- handler ---------------- */

async function scanSite(url) {
  const target = await assertPublicUrl(url);
  const base = new URL(target.toString());
  const origin = `${base.protocol}//${base.host}`;

  const t0 = Date.now();
  const { response, text: html, finalUrl, status } = await fetchText(base.toString(), { timeoutMs: FETCH_TIMEOUT_MS, maxBytes: MAX_HTML_BYTES });
  const responseMs = Date.now() - t0;

  // Auxiliary fetches — best effort, never fatal.
  const aux = { llmsTxt: null, forAiJson: null, robotsTxt: null, sitemapFound: false };
  try {
    const r = await fetchText(origin + '/robots.txt', { timeoutMs: AUX_TIMEOUT_MS, maxBytes: MAX_TEXT_BYTES });
    if (r.response && r.status < 400) {
      aux.robotsTxt = r.text;
      aux.sitemapFound = /sitemap\s*:/i.test(r.text);
    }
  } catch { /* robots.txt optional */ }
  try {
    const r = await fetchText(origin + '/llms.txt', { timeoutMs: AUX_TIMEOUT_MS, maxBytes: MAX_TEXT_BYTES });
    if (r.response && r.status < 400 && r.text.trim().length > 0) aux.llmsTxt = true;
  } catch { /* llms.txt optional */ }
  try {
    const r = await fetchText(origin + '/for-ai.json', { timeoutMs: AUX_TIMEOUT_MS, maxBytes: MAX_TEXT_BYTES });
    if (r.response && r.status < 400) {
      try { JSON.parse(r.text); aux.forAiJson = true; } catch { aux.forAiJson = false; }
    }
  } catch { /* for-ai.json optional */ }

  const H = response.headers || new Map();
  const hget = (name) => (H.get ? H.get(name) : null);
  const csp = hget('content-security-policy') || '';
  const securityHeaders = {
    hsts: hget('strict-transport-security'),
    xcto: hget('x-content-type-options'),
    xfo: hget('x-frame-options'),
    csp: csp || null,
    cspFrameAncestors: /frame-ancestors/i.test(csp) ? 'frame-ancestors' : null,
    referrer: hget('referrer-policy'),
    xRobotsTag: hget('x-robots-tag'),
  };

  const analysis = analyze(html, {
    finalUrl,
    securityHeaders,
    htmlBytes: html.length,
    responseMs,
    llmsTxt: aux.llmsTxt,
    forAiJson: aux.forAiJson,
    robotsTxt: aux.robotsTxt,
    sitemapFound: aux.sitemapFound,
  });

  const files = {
    'for-ai.json': generateForAiJson(analysis, finalUrl),
    'llms.txt': generateLlmsTxt(analysis, finalUrl),
    'schema.jsonld': generateJsonLdPatch(analysis, finalUrl),
  };
  const agentBytes = Object.values(files).reduce((s, f) => s + Buffer.byteLength(f), 0);
  const agentTokens = Math.max(1, Math.ceil(agentBytes / 4));
  const pageTokens = analysis.data.htmlTokens;
  const savingsPct = Math.max(0, Math.round((1 - agentTokens / pageTokens) * 100));

  return {
    ok: true,
    input: url,
    finalUrl,
    httpStatus: status,
    scannedAt: new Date().toISOString(),
    report: {
      score: analysis.score,
      grade: analysis.grade,
      noindex: analysis.noindex,
      wordCount: analysis.data.wordCount,
      htmlBytes: analysis.data.htmlBytes,
      responseMs,
      areas: analysis.areas,
      metrics: {
        responseMs,
        htmlBytes: analysis.data.htmlBytes,
        htmlTokens: analysis.data.htmlTokens,
        wordCount: analysis.data.wordCount,
        readingTimeMin: analysis.data.readingTimeMin,
        forms: analysis.data.forms,
        hasCta: analysis.data.hasCta,
        links: analysis.data.links,
        socials: analysis.data.socials,
        offersCount: analysis.data.offersCount,
        ldBlocks: analysis.data.ldBlocks,
        imgCount: analysis.data.imgCount,
        altCoverage: Math.round(analysis.data.altCoverage * 100),
        mailtoLinks: analysis.data.links.mailto,
        telLinks: analysis.data.links.tel,
      },
      comparison: {
        pageBytes: analysis.data.htmlBytes,
        pageTokens,
        agentBytes,
        agentTokens,
        savingsPct,
      },
      counts: {
        high: analysis.issues.filter((i) => i.severity === 'high').length,
        medium: analysis.issues.filter((i) => i.severity === 'medium').length,
        low: analysis.issues.filter((i) => i.severity === 'low').length,
        strengths: analysis.strengths.length,
        checks: analysis.checks.length,
      },
      checks: analysis.checks,
      issues: analysis.issues,
      strengths: analysis.strengths,
      extracted: {
        title: analysis.data.title,
        description: analysis.data.metaDescription,
        lang: analysis.data.lang,
        h1: analysis.data.h1Text,
        canonical: analysis.data.canonical,
        ogImage: analysis.data.ogImage,
        twitterCard: analysis.data.twitterCard,
        jsonLdTypes: [...new Set(analysis.data.jsonLdTypes)],
        ldBlocks: analysis.data.ldBlocks,
        offersCount: analysis.data.offersCount,
        emails: analysis.data.emails,
        phones: analysis.data.phones,
        prices: analysis.data.prices,
        socials: analysis.data.socials,
        forms: analysis.data.forms,
        hasCta: analysis.data.hasCta,
        links: analysis.data.links,
      },
    },
    files,
  };
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  if (typeof res.setHeader === 'function') {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('Access-Control-Max-Age', '86400');
  }
  if (typeof res.status === 'function') res.status(status);
  else res.statusCode = status;
  res.end(body);
}

function readRequestBody(req) {
  return new Promise((resolve) => {
    if (req.body && typeof req.body === 'object') return resolve(req.body);
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 100_000) { try { req.destroy(); } catch {} } });
    req.on('end', () => {
      try { resolve(data ? JSON.parse(data) : {}); } catch { resolve({}); }
    });
    req.on('error', () => resolve({}));
  });
}

async function handler(req, res) {
  if (req.method === 'OPTIONS') return sendJson(res, 204, {}); // headers set in sendJson
  if (!['GET', 'POST'].includes(req.method)) return sendJson(res, 405, { ok: false, error: 'Method not allowed. Use POST {url} or GET ?url=.' });

  let url = null;
  try {
    if (req.method === 'GET') {
      const u = new URL(req.url || '/', 'http://localhost');
      url = u.searchParams.get('url');
    } else {
      const body = await readRequestBody(req);
      url = body.url || null;
    }
    if (!url || typeof url !== 'string') {
      return sendJson(res, 400, { ok: false, error: 'Provide a site to scan, e.g. { "url": "https://example.com" }.' });
    }
    if (!/^[a-z]+:\/\//i.test(url)) url = 'https://' + url.trim();
    const result = await scanSite(url.trim());
    return sendJson(res, 200, result);
  } catch (err) {
    return sendJson(res, 200, {
      ok: false,
      input: url || null,
      error: (err && err.message) || 'Scan failed.',
    });
  }
}

module.exports = handler;
module.exports.analyze = analyze;
module.exports.scanSite = scanSite;
module.exports.assertPublicUrl = assertPublicUrl;
