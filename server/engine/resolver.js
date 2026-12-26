/** DNS enrichment and bounded, public-address-only HTTP redirect previews. */
import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';

const DNS_TIMEOUT_MS = 3500;
const REQUEST_TIMEOUT_MS = 3500;
const MAX_HOPS = 5;

// Fail closed for anything we cannot positively classify as public unicast.
export function isPrivateIp(input) {
  const ip = typeof input === 'string' ? input.replace(/^\[|\]$/g, '') : '';
  const family = isIP(ip);
  if (family === 4) {
    const [a, b, c] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99))) ||
      (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
      (a === 203 && b === 0 && c === 113);
  }
  if (family === 6) {
    // The URL parser canonicalizes equivalent spellings before classification.
    const canonical = new URL('http://[' + ip + ']/').hostname.slice(1, -1);
    const [first, second = '0'] = canonical.split(':');
    const a = parseInt(first, 16), b = parseInt(second, 16);
    // Includes rejection of IPv4-mapped, loopback, ULA, multicast, and link-local.
    if (a < 0x2000 || a > 0x3fff || !Number.isFinite(a)) return true;
    // Special-purpose, documentation, and transition ranges.
    return (a === 0x2001 && (b <= 0x1ff || b === 0xdb8)) ||
      a === 0x2002 || (a === 0x3fff && b <= 0x0fff);
  }
  return true;
}

async function boundedLookup(hostname, lookup) {
  const cleanHost = hostname.replace(/^\[|\]$/g, '');
  const family = isIP(cleanHost);
  if (family) return [{ address: cleanHost, family }];
  let timer;
  try {
    return await Promise.race([
      Promise.resolve().then(() => lookup(cleanHost, { all: true, order: 'verbatim' })),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('DNS lookup timed out.')), DNS_TIMEOUT_MS);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

export async function resolveDns(hostname, lookup = dns.lookup) {
  if (typeof hostname !== 'string' || !hostname) return { resolved: false, error: 'Empty hostname' };
  try {
    const records = await boundedLookup(hostname, lookup);
    if (!Array.isArray(records) || !records.length) return { resolved: false, error: 'No DNS addresses.' };
    const addresses = records.map(record => record.address);
    return { resolved: true, records: addresses, primaryIp: addresses[0], isPrivateRange: addresses.some(isPrivateIp), ttl: null };
  } catch (err) {
    return { resolved: false, error: err.code || 'DNS lookup failed.', isNonExistent: err.code === 'ENOTFOUND' };
  }
}

/** Request uses the already-validated address, never a second DNS resolution. */
function requestPinned(url, record) {
  const client = url.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const req = client.request(url, {
      method: 'HEAD',
      agent: false,
      family: record.family,
      autoSelectFamily: false,
      lookup: (_hostname, options, callback) => {
        if (options?.all) callback(null, [record]);
        else callback(null, record.address, record.family);
      },
      headers: { 'User-Agent': 'LinkGuard-Security-Inspector/1.0' },
    }, res => {
      res.resume();
      resolve({ statusCode: res.statusCode, headers: res.headers });
    });
    const timer = setTimeout(() => req.destroy(new Error('Request timed out.')), REQUEST_TIMEOUT_MS);
    req.once('response', () => clearTimeout(timer));
    req.once('close', () => clearTimeout(timer));
    req.once('error', err => { clearTimeout(timer); reject(err); });
    req.end();
  });
}

export async function unshortenUrl(targetUrl, maxHops = 3, {
  lookup = dns.lookup,
  request = requestPinned,
} = {}) {
  const hops = [];
  let currentUrl = targetUrl;
  const limit = Number.isInteger(maxHops) && maxHops > 0 ? Math.min(maxHops, MAX_HOPS) : 3;
  for (let step = 0; step < limit; step++) {
    try {
      const parsed = new URL(currentUrl);
      if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.port) {
        return { success: false, error: 'Only HTTP(S) URLs with standard ports and no credentials can be previewed.', hops };
      }
      const addresses = await boundedLookup(parsed.hostname, lookup);
      if (!Array.isArray(addresses) || !addresses.length ||
          addresses.some(record => !record || isIP(record.address) !== record.family || isPrivateIp(record.address))) {
        return { success: false, error: 'Destination does not resolve exclusively to public addresses.', hops };
      }
      // Pass the same vetted address to the request; preserve the original URL
      // hostname for the Host header and normal HTTPS certificate validation.
      const response = await request(parsed, addresses[0]);
      const statusCode = response.statusCode;
      const location = response.headers?.location || null;
      hops.push({ from: currentUrl, statusCode, location });
      if (statusCode >= 300 && statusCode < 400 && location) {
        currentUrl = new URL(location, currentUrl).href;
      } else {
        return { success: true, originalUrl: targetUrl, finalUrl: currentUrl, hopsCount: hops.length, hops };
      }
    } catch {
      return { success: false, error: 'Redirect preview could not be completed safely.', originalUrl: targetUrl, lastUrl: currentUrl, hops };
    }
  }
  // A pending redirect has not been inspected: do not report a successful preview.
  return { success: false, error: 'Redirect limit reached.', originalUrl: targetUrl, lastUrl: currentUrl, hopsCount: hops.length, hops, maxHopsReached: true };
}
