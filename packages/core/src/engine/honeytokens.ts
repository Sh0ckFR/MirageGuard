import type { StateStore } from '../storage/interface.js';
import type { AttackerSession, HoneytokenKind, HoneytokenRecord } from '../types.js';
import type { DeceptionProfile } from './polymorph.js';

const HEX = '0123456789abcdef';
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const MAX_SESSION_ISSUED_TOKENS = 32;
const MAX_SESSION_ISSUED_PATHS = 32;
const MAX_CANDIDATE_TOKENS = 16;

function randomChars(alphabet: string, length: number): string {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[bytes[i]! % alphabet.length];
  }
  return out;
}

export function generateId(prefix = 'id'): string {
  return `${prefix}_${randomChars(HEX, 16)}`;
}

function escapeRegex(input: string): string {
  return input.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Generates session-bound, polymorphic honeytokens derived from the deployment's
 * secret `DeceptionProfile` so no static fingerprint exists across installations.
 */
export async function issueHoneytoken(
  store: StateStore,
  session: AttackerSession,
  kind: HoneytokenKind,
  sourcePath: string,
  profile: DeceptionProfile,
): Promise<string> {
  let token: string;
  switch (kind) {
    case 'api_key':
      token = `${profile.apiKeyPrefix}${randomChars(HEX, 24)}`;
      break;
    case 'aws_access_key':
      token = `${profile.cloudKeyPrefix}${randomChars(ALNUM, 16)}`;
      break;
    case 'jwt': {
      const header = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9';
      const payloadJson = JSON.stringify({
        sub: `svc-${randomChars(HEX, 8)}`,
        role: 'internal_service',
        scope: 'records:read sync:status',
        jti: randomChars(HEX, 12),
        iat: Math.floor(Date.now() / 1000),
      });
      const payload = toBase64Url(payloadJson);
      const sig = randomChars(HEX, 32);
      token = `${header}.${payload}.${sig}`;
      break;
    }
    case 'admin_path':
      token = `${profile.dynamicPathBase}${randomChars(HEX, 10)}`;
      break;
    case 'canary_code':
      token = `${profile.canaryPrefix}${randomChars(ALNUM, 8)}`;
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
      if (session.issuedPaths.length > MAX_SESSION_ISSUED_PATHS) {
        session.issuedPaths = session.issuedPaths.slice(-MAX_SESSION_ISSUED_PATHS);
      }
    }
  } else if (!session.issuedTokens.includes(token)) {
    session.issuedTokens.push(token);
    if (session.issuedTokens.length > MAX_SESSION_ISSUED_TOKENS) {
      session.issuedTokens = session.issuedTokens.slice(-MAX_SESSION_ISSUED_TOKENS);
    }
  }

  return token;
}

const JWT_TOKEN_PATTERN =
  /eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]+\.[0-9a-f]{32}/g;

/**
 * Extracts any deployment-specific honeytokens or polymorphic dynamic paths
 * from the incoming request (URL, query string, headers, and body preview).
 */
export function extractCandidateHoneytokens(
  url: string,
  headers: Headers,
  bodyText: string,
  profile: DeceptionProfile,
): string[] {
  const haystackParts = [url];
  headers.forEach((value, key) => {
    haystackParts.push(`${key}: ${value}`);
  });
  if (bodyText) {
    haystackParts.push(bodyText.slice(0, 8192));
  }
  const haystack = haystackParts.join('\n');

  const patterns = [
    new RegExp(`${escapeRegex(profile.apiKeyPrefix)}[0-9a-f]{24}`, 'gi'),
    new RegExp(`${escapeRegex(profile.cloudKeyPrefix)}[A-Z0-9]{16}`, 'g'),
    new RegExp(`${escapeRegex(profile.canaryPrefix)}[A-Z0-9]{8}`, 'g'),
    new RegExp(`${escapeRegex(profile.dynamicPathBase)}[0-9a-f]{10}`, 'gi'),
    JWT_TOKEN_PATTERN,
  ];

  const found = new Set<string>();
  for (const pattern of patterns) {
    const matches = haystack.match(pattern);
    if (matches) {
      for (const m of matches) {
        found.add(m);
        if (found.size >= MAX_CANDIDATE_TOKENS) {
          return Array.from(found);
        }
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
