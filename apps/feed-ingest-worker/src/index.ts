/**
 * MirageGuard Stateless Collective Feed Relay (0-Server, Free-Tier Cloudflare Worker)
 *
 * Security controls:
 * 1. Anti-Sybil Source Hashing: derives `reporterSourceHash = SHA-256(caller_subnet + INGEST_SALT)`
 *    so a single attacker cannot forge multiple companies from the same host/subnet.
 * 2. Strict input schema & confidence validation (>= 75).
 * 3. Rejects self-reports where reported IP equals the caller IP.
 * 4. Relays sanitized anonymized metadata to GitHub Actions `repository_dispatch`.
 */

export interface Env {
  GITHUB_REPO: string;
  GITHUB_DISPATCH_TOKEN: string;
  INGEST_SALT?: string;
}

const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
const IPV6_RE = /^[0-9a-fA-F:]+$/;

function maskToSubnet(ip: string): string {
  if (IPV4_RE.test(ip)) {
    const parts = ip.split('.');
    return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
  }
  if (IPV6_RE.test(ip)) {
    const parts = ip.split(':').slice(0, 3);
    return `${parts.join(':')}::/48`;
  }
  return 'unknown';
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(input),
  );
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .slice(0, 24);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method !== 'POST') {
      return new Response(
        JSON.stringify({ service: 'mirageguard-feed-ingest', method: 'POST required' }),
        { status: 405, headers: { 'Content-Type': 'application/json' } },
      );
    }

    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      return new Response(JSON.stringify({ error: 'invalid_json' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    const ip = typeof body.ip === 'string' ? body.ip.trim() : '';
    const confidence = Number(body.confidence ?? 0);
    const reporterInstanceId =
      typeof body.reporterInstanceId === 'string'
        ? body.reporterInstanceId.trim().slice(0, 64)
        : '';

    const callerIp = request.headers.get('cf-connecting-ip')?.trim() || '0.0.0.0';

    if (
      (!IPV4_RE.test(ip) && !IPV6_RE.test(ip)) ||
      ip === callerIp ||
      Number.isNaN(confidence) ||
      confidence < 75 ||
      confidence > 100 ||
      !reporterInstanceId
    ) {
      return new Response(JSON.stringify({ error: 'invalid_report_payload' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    if (!env.GITHUB_REPO || !env.GITHUB_DISPATCH_TOKEN) {
      return new Response(JSON.stringify({ error: 'relay_not_configured' }), {
        status: 503,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    const callerSubnet = maskToSubnet(callerIp);
    const reporterSourceHash = await sha256Hex(
      `${callerSubnet}:${env.INGEST_SALT || 'mirageguard-default-salt'}`,
    );

    const sanitizedPayload = {
      ip,
      confidence,
      classification: 'CONFIRMED_AI_AGENT',
      patterns: Array.isArray(body.patterns)
        ? body.patterns.filter((x): x is string => typeof x === 'string').slice(0, 8)
        : [],
      adaptiveChains: Number(body.adaptiveChains ?? 0) || 0,
      honeytokenReuses: Number(body.honeytokenReuses ?? 0) || 0,
      reporterInstanceId,
      reporterSourceHash,
    };

    const ghRes = await fetch(
      `https://api.github.com/repos/${env.GITHUB_REPO}/dispatches`,
      {
        method: 'POST',
        headers: {
          Accept: 'application/vnd.github+json',
          Authorization: `Bearer ${env.GITHUB_DISPATCH_TOKEN}`,
          'User-Agent': 'MirageGuard-Feed-Ingest/0.2',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          event_type: 'mirageguard_report',
          client_payload: sanitizedPayload,
        }),
      },
    );

    if (!ghRes.ok) {
      return new Response(JSON.stringify({ error: 'upstream_dispatch_failed' }), {
        status: 502,
        headers: { 'Content-Type': 'application/json' },
      });
    }

    return new Response(JSON.stringify({ accepted: true, ttlDays: 21 }), {
      status: 202,
      headers: { 'Content-Type': 'application/json' },
    });
  },
};
