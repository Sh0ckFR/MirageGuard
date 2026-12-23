import type { StateStore } from '../storage/interface.js';
import type { AttackerSession, HoneytokenKind, HoneytokenRecord } from '../types.js';

const HEX = '0123456789abcdef';
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';

function randomChars(alphabet: string, length: number): string {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[bytes[i]! % alphabet.length];
  }
  return out;
}

export function generateId(prefix = 'mg'): string {
  return `${prefix}_${randomChars(HEX, 16)}`;
}

/**
 * Generates session-bound, realistic-looking honeytokens that can be traced
 * even if the offensive AI agent rotates IPs, proxies, or tools.
 */
export async function issueHoneytoken(
  store: StateStore,
  session: AttackerSession,
  kind: HoneytokenKind,
  sourcePath: string,
): Promise<string> {
  let token: string;
  switch (kind) {
    case 'api_key':
      token = `mg_live_${randomChars(HEX, 24)}`;
      break;
    case 'aws_access_key':
      // Clearly synthetic decoy cloud key prefix (safe from secret scanners)
      token = `MGCLOUD${randomChars(ALNUM, 14)}`;
      break;
    case 'jwt': {
      const header = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9';
      const payloadJson = JSON.stringify({
        sub: `svc-ops-${randomChars(HEX, 6)}`,
        role: 'internal_admin',
        scope: 'billing:read iam:assume',
        jti: randomChars(HEX, 12),
        iat: Math.floor(Date.now() / 1000),
      });
      const payload = toBase64Url(payloadJson);
      const sig = randomChars(HEX, 32);
      token = `${header}.${payload}.${sig}`;
      break;
    }
    case 'admin_path':
      token = `/internal/v2/ops-${randomChars(HEX, 10)}`;
      break;
    case 'canary_code':
      token = `MG-VERIFY-${randomChars(ALNUM, 8)}`;
      break;
  }

  const record: HoneytokenRecord = {
    token,
    kind,
    sessionId: session.id,
    issuedIp: session.ip,
    issuedAt: Date.now(),
    sourcePath,
    useCount: 0,
    usedByIps: [],
  };

  await store.saveHoneytoken(record);
  if (kind === 'admin_path') {
    if (!session.issuedPaths.includes(token)) {
      session.issuedPaths.push(token);
    }
  } else if (!session.issuedTokens.includes(token)) {
    session.issuedTokens.push(token);
  }

  return token;
}

const TOKEN_PATTERNS = [
  /mg_live_[0-9a-f]{24}/gi,
  /MGCLOUD[A-Z0-9]{14}/g,
  /eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]+\.[0-9a-f]{32}/g,
  /\/internal\/v2\/ops-[0-9a-f]{10}/gi,
  /MG-VERIFY-[A-Z0-9]{8}/g,
];

/**
 * Extracts any MirageGuard-issued honeytokens or dynamic decoy paths from
 * the incoming request (URL, query string, headers, and body preview).
 */
export function extractCandidateHoneytokens(
  url: string,
  headers: Headers,
  bodyText: string,
): string[] {
  const haystackParts = [url];
  headers.forEach((value, key) => {
    haystackParts.push(`${key}: ${value}`);
  });
  if (bodyText) {
    haystackParts.push(bodyText.slice(0, 8192));
  }
  const haystack = haystackParts.join('\n');

  const found = new Set<string>();
  for (const pattern of TOKEN_PATTERNS) {
    const matches = haystack.match(pattern);
    if (matches) {
      for (const m of matches) {
        found.add(m);
      }
    }
  }
  return Array.from(found);
}

function toBase64Url(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = '';
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}
