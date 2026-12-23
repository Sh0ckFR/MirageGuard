#!/usr/bin/env node
/**
 * Refreshes official published IP ranges for major legitimate crawlers & CDNs
 * (Cloudflare, Googlebot, Bingbot) into feed/official-safelist.json so they can
 * never enter MirageGuard's collective blocklist.
 *
 * Fail-safe: if any upstream list is unreachable, preserves existing data.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_PATH = path.resolve(__dirname, '../feed/official-safelist.json');

async function fetchWithTimeout(url, timeoutMs = 5000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      headers: { 'User-Agent': 'MirageGuard-SafelistSync/0.2' },
      signal: controller.signal,
    });
    if (!res.ok) return null;
    return res;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function main() {
  const ipv4Cidrs = new Set();
  const sourcesLoaded = [];

  // 1. Cloudflare IPv4
  const cfRes = await fetchWithTimeout('https://www.cloudflare.com/ips-v4');
  if (cfRes) {
    const text = await cfRes.text();
    for (const line of text.split(/\r?\n/)) {
      const c = line.trim();
      if (/^\d+\.\d+\.\d+\.\d+\/\d+$/.test(c)) ipv4Cidrs.add(c);
    }
    sourcesLoaded.push('cloudflare');
  }

  // 2. Googlebot official JSON
  const gRes = await fetchWithTimeout(
    'https://developers.google.com/search/apis/ipranges/googlebot.json',
  );
  if (gRes) {
    try {
      const data = await gRes.json();
      for (const p of data.prefixes || []) {
        if (typeof p.ipv4Prefix === 'string') ipv4Cidrs.add(p.ipv4Prefix);
      }
      sourcesLoaded.push('googlebot');
    } catch {
      // Ignore malformed JSON
    }
  }

  // 3. Bingbot official JSON
  const bRes = await fetchWithTimeout('https://www.bing.com/toolbox/bingbot.json');
  if (bRes) {
    try {
      const data = await bRes.json();
      for (const p of data.prefixes || []) {
        if (typeof p.ipv4Prefix === 'string') ipv4Cidrs.add(p.ipv4Prefix);
      }
      sourcesLoaded.push('bingbot');
    } catch {
      // Ignore malformed JSON
    }
  }

  if (ipv4Cidrs.size === 0) {
    console.log('[MirageGuard Safelist] No official ranges fetched (offline/unreachable); keeping existing file.');
    return;
  }

  const payload = {
    updatedAt: new Date().toISOString(),
    sources: sourcesLoaded,
    ipv4Cidrs: Array.from(ipv4Cidrs).sort(),
  };

  fs.writeFileSync(OUT_PATH, JSON.stringify(payload, null, 2) + '\n', 'utf8');
  console.log(
    `[MirageGuard Safelist] Synced ${payload.ipv4Cidrs.length} official IPv4 CIDRs from: ${sourcesLoaded.join(', ')}`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(0); // Never break feed build on transient external fetch errors
});
