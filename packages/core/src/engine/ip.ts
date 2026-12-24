/**
 * Strict IPv4 / IPv6 validation and private/reserved range classification
 * (WinterCG-compatible, zero Node dependencies).
 */

export function normalizeIp(raw: string): string {
  let trimmed = raw.trim();
  // Strip optional brackets around IPv6 (e.g. "[::1]")
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    trimmed = trimmed.slice(1, -1);
  }
  // Normalize IPv4-mapped IPv6 addresses (e.g. ::ffff:203.0.113.10 -> 203.0.113.10)
  if (trimmed.toLowerCase().startsWith('::ffff:')) {
    const mapped = trimmed.slice(7);
    if (isValidIpv4(mapped)) return mapped;
  }
  return trimmed;
}

export function isValidIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

export function isValidIpv6(ip: string): boolean {
  if (!ip.includes(':') || ip.length > 45) return false;
  // Reject multiple '::' compressions or invalid characters
  const doubleColons = ip.split('::');
  if (doubleColons.length > 2) return false;
  if (!/^[0-9a-fA-F:]+$/.test(ip)) return false;

  const left = doubleColons[0] ? doubleColons[0].split(':') : [];
  const right = doubleColons[1] ? doubleColons[1].split(':') : [];
  const allGroups = [...left, ...right];

  if (doubleColons.length === 1 && allGroups.length !== 8) return false;
  if (doubleColons.length === 2 && allGroups.length > 7) return false;

  for (const g of allGroups) {
    if (g.length < 1 || g.length > 4) return false;
  }
  return true;
}

export function isValidIp(raw: string): boolean {
  if (!raw || raw.length > 64) return false;
  const ip = normalizeIp(raw);
  return isValidIpv4(ip) || isValidIpv6(ip);
}

/**
 * Returns true for RFC1918 private networks, loopback, link-local, CGNAT,
 * multicast, unspecified, and reserved IP ranges (both IPv4 and IPv6).
 * Used to ensure private/internal infrastructure IPs are never blocked,
 * reported to the collective feed, or exported in blocklists.
 */
export function isPrivateOrReservedIp(raw: string): boolean {
  const ip = normalizeIp(raw).toLowerCase();
  if (isValidIpv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    if (a === undefined || b === undefined) return true;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8 (RFC1918)
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
    if (a === 127) return true; // 127.0.0.0/8 (loopback)
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC1918)
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC1918)
    if (a >= 224) return true; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
    return false;
  }

  if (isValidIpv6(ip)) {
    if (ip === '::' || ip === '::1') return true;
    // fc00::/7 (Unique Local Address: fc.. / fd..)
    if (ip.startsWith('fc') || ip.startsWith('fd')) return true;
    // fe80::/10 (link-local: fe80..febf)
    if (/^fe[89ab][0-9a-f]:/i.test(ip) || ip === 'fe80::') return true;
    // ff00::/8 (multicast)
    if (ip.startsWith('ff')) return true;
    return false;
  }

  return true;
}

/**
 * Returns true if the TCP peer IP is loopback or private/link-local
 * (i.e. a local reverse proxy, load balancer, or ingress controller).
 */
export function isPrivateOrLoopbackPeer(raw: string): boolean {
  return isPrivateOrReservedIp(raw);
}
