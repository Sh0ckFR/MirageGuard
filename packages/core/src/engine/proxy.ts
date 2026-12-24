import type { MirageGuardConfig } from '../types.js';
import {
  buildDecoyResponseHeaders,
  ROBOTS_DECOY_ENTRIES,
} from './lures.js';

const MAX_BREADCRUMB_BUFFER_BYTES = 512 * 1024; // Never buffer >512KB responses

/**
 * Fail-open reverse proxy that forwards legitimate requests to the upstream
 * enterprise application while optionally injecting zero-friction breadcrumbs
 * (invisible HTML comments, decoy robots.txt entries, and subtle headers).
 */
export async function proxyToUpstream(
  request: Request,
  config: MirageGuardConfig,
): Promise<Response> {
  if (!config.upstreamUrl) {
    if (!config.passthroughOrigin) {
      return renderStandalonePortal(request, config);
    }
    // Multi-domain platform pass-through (e.g. Cloudflare Workers Routes):
    // forward original request transparently to each domain's configured DNS origin.
    const incomingUrl = new URL(request.url);
    const fetcher = config.originFetch ?? fetch;
    try {
      const originRes = await fetcher(request);
      return await decorateLegitimateResponse(originRes, incomingUrl.pathname, config);
    } catch {
      return new Response(
        JSON.stringify({
          error: 'upstream_unreachable',
          message: 'Upstream gateway timeout or service unavailable.',
        }),
        {
          status: 502,
          headers: { 'Content-Type': 'application/json; charset=utf-8' },
        },
      );
    }
  }

  const incomingUrl = new URL(request.url);
  const upstreamBase = new URL(config.upstreamUrl);

  // Prevent SSRF via protocol-relative paths like "//other-host/x"
  const targetUrl = new URL(upstreamBase.toString());
  const basePath = upstreamBase.pathname.replace(/\/+$/, '');
  const normalizedPath = `/${incomingUrl.pathname.replace(/^\/+/, '')}`;
  targetUrl.pathname = `${basePath}${normalizedPath}`;
  targetUrl.search = incomingUrl.search;
  if (targetUrl.origin !== upstreamBase.origin) {
    return new Response(
      JSON.stringify({ error: 'bad_request', message: 'Invalid request path.' }),
      {
        status: 400,
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
      },
    );
  }

  const forwardHeaders = new Headers(request.headers);
  forwardHeaders.set('host', upstreamBase.host);
  if (config.injectBreadcrumbs) {
    forwardHeaders.delete('accept-encoding');
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), config.upstreamTimeoutMs);

  const init: RequestInit & { duplex?: 'half' } = {
    method: request.method,
    headers: forwardHeaders,
    redirect: 'manual',
    signal: controller.signal,
  };
  if (request.method !== 'GET' && request.method !== 'HEAD' && request.body !== null) {
    init.body = request.body;
    init.duplex = 'half';
  }

  try {
    const upstreamRes = await fetch(targetUrl.toString(), init);
    clearTimeout(timer);
    return await decorateLegitimateResponse(upstreamRes, incomingUrl.pathname, config);
  } catch {
    clearTimeout(timer);
    return new Response(
      JSON.stringify({
        error: 'upstream_unreachable',
        message: 'Upstream gateway timeout or service unavailable.',
      }),
      {
        status: 502,
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
      },
    );
  }
}

async function decorateLegitimateResponse(
  res: Response,
  pathname: string,
  config: MirageGuardConfig,
): Promise<Response> {
  const headers = new Headers(res.headers);
  // Fetch transparently decompresses gzip/deflate/br bodies; forwarding Content-Encoding
  // or the compressed Content-Length would corrupt client decoding.
  if (headers.has('content-encoding')) {
    headers.delete('content-encoding');
    headers.delete('content-length');
  }

  if (config.injectBreadcrumbs) {
    for (const [k, v] of Object.entries(buildDecoyResponseHeaders(config.profile))) {
      if (!headers.has(k)) {
        headers.set(k, v);
      }
    }
  }

  const contentType = headers.get('content-type') ?? '';
  const contentLength = Number(headers.get('content-length') ?? '0');

  // Stream large responses untouched to keep memory flat
  if (contentLength > MAX_BREADCRUMB_BUFFER_BYTES) {
    return new Response(res.body, {
      status: res.status,
      statusText: res.statusText,
      headers,
    });
  }

  if (config.injectBreadcrumbs && pathname === '/robots.txt' && res.ok) {
    const original = await res.text();
    const combined = `${original.trimEnd()}\n\n${ROBOTS_DECOY_ENTRIES}\n`;
    headers.delete('content-length');
    return new Response(combined, {
      status: res.status,
      statusText: res.statusText,
      headers,
    });
  }

  if (config.injectBreadcrumbs && contentType.includes('text/html') && res.ok) {
    const html = await res.text();
    const breadcrumb = config.profile.htmlBreadcrumbComment;
    const injected = html.includes('</head>')
      ? html.replace('</head>', `${breadcrumb}\n</head>`)
      : `${html}\n${breadcrumb}`;
    headers.delete('content-length');
    return new Response(injected, {
      status: res.status,
      statusText: res.statusText,
      headers,
    });
  }

  return new Response(res.body, {
    status: res.status,
    statusText: res.statusText,
    headers,
  });
}

/**
 * Default landing page when MirageGuard runs in Standalone Canary mode (no upstreamUrl).
 */
function renderStandalonePortal(request: Request, config: MirageGuardConfig): Response {
  const pathname = new URL(request.url).pathname;

  if (pathname === '/robots.txt') {
    return new Response(`User-agent: *\nAllow: /\n\n${ROBOTS_DECOY_ENTRIES}\n`, {
      status: 200,
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        ...buildDecoyResponseHeaders(config.profile),
      },
    });
  }

  if (pathname === '/health') {
    return new Response(JSON.stringify({ status: 'ok', service: 'edge-gateway' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
    });
  }

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${config.decoyOrgName} — Portal</title>
  ${config.injectBreadcrumbs ? config.profile.htmlBreadcrumbComment : ''}
</head>
<body style="font-family:system-ui,-apple-system,sans-serif;background:#0b1120;color:#e2e8f0;display:grid;place-items:center;min-height:100vh;margin:0;">
  <main style="max-width:560px;padding:2.5rem;border:1px solid #1e293b;border-radius:16px;background:#0f172a;">
    <div style="font-size:.8rem;letter-spacing:.12em;text-transform:uppercase;color:#38bdf8;">${config.decoyOrgName}</div>
    <h1 style="margin:.4rem 0 1rem;font-size:1.75rem;">Enterprise Service Gateway</h1>
    <p style="color:#94a3b8;line-height:1.6;">
      All public web portals are operational. Authenticated partner API traffic is routed through our edge gateway.
    </p>
    <p style="margin-top:1.5rem;font-size:.85rem;color:#64748b;">
      Status: <strong style="color:#4ade80;">Operational</strong> &middot; Region: <code>${config.profile.envRegion}</code>
    </p>
  </main>
</body>
</html>`;

  return new Response(html, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      ...(config.injectBreadcrumbs ? buildDecoyResponseHeaders(config.profile) : {}),
    },
  });
}
