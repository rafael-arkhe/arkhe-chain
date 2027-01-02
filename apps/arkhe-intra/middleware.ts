import { NextResponse, type NextRequest } from 'next/server';

const TURNSTILE_ORIGIN = 'https://challenges.cloudflare.com';
const LOCALHOST_HOSTNAMES = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
const RFC6761_LOCALHOST_SUBDOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+localhost$/;

/**
 * Ressalva normativa SA-I13 (RFC 6761 + W3C Secure Contexts):
 * Browsers resolvem subdomínios `*.localhost` nativamente em loopback com Secure Context
 * (isolando `localStorage`, `IndexedDB` e `CORS` por workspace). Ferramentas OS/CLI em
 * Linux/Docker (`curl`, Node, Rust, Python) dependem do resolver do sistema operacional
 * (`systemd-resolved` / `/etc/hosts`).
 */
export const SA_I13_OS_CLI_RESOLVER_CAVEAT_PT_BR =
  'RFC 6761 / SA-I13: browsers resolvem *.localhost nativamente em loopback; CLI/OS em Linux/Docker dependem de systemd-resolved ou /etc/hosts.' as const;

/**
 * Prefixos de proxy same-origin proibidos sob SA-I13 (vetor OpenHands#16492):
 * proxying de IDE/extensões/code-server na mesma origem do Canvas expõe `localStorage`
 * e chaves de sessão a scripts de superfícies auxiliares.
 */
export const FORBIDDEN_SAME_ORIGIN_PROXY_PREFIXES: readonly string[] = Object.freeze([
  '/vscode',
  '/code-server',
  '/ide-proxy',
  '/jupyter',
  '/rstudio',
  '/ide',
  '/third-party',
  '/proxy',
  '/_proxy',
]);

export function isLocalhostHostname(hostname: string | undefined): boolean {
  if (!hostname) return false;
  const normalized = hostname.trim().toLowerCase();
  return LOCALHOST_HOSTNAMES.has(normalized) || RFC6761_LOCALHOST_SUBDOMAIN_RE.test(normalized);
}

export function isWorkspaceSubdomainHost(hostname: string | undefined): boolean {
  if (!hostname) return false;
  return RFC6761_LOCALHOST_SUBDOMAIN_RE.test(hostname.trim().toLowerCase());
}

export function isForbiddenSameOriginProxyPath(pathname: string | undefined): boolean {
  if (typeof pathname !== 'string' || pathname.trim().length === 0) return false;
  let decoded = pathname.trim();
  try {
    decoded = decodeURIComponent(decoded);
  } catch {
    return true;
  }
  const normalized = `/${decoded.replace(/^\/+/, '').replace(/\/+/g, '/').toLowerCase()}`;
  return FORBIDDEN_SAME_ORIGIN_PROXY_PREFIXES.some(
    prefix => normalized === prefix || normalized.startsWith(`${prefix}/`),
  );
}

export interface WorkspaceOriginScope {
  readonly host: string;
  readonly isWorkspaceSubdomain: boolean;
  readonly isolationHeaderValue: string;
}

export function resolveWorkspaceOriginScope(requestUrl: string): WorkspaceOriginScope {
  let host = 'unknown';
  try {
    host = new URL(requestUrl).hostname.toLowerCase();
  } catch {
    host = 'unknown';
  }
  const isSubdomain = isWorkspaceSubdomainHost(host);
  const scopeToken = isSubdomain ? `workspace-origin=${host}` : `host=${host}`;
  return {
    host,
    isWorkspaceSubdomain: isSubdomain,
    isolationHeaderValue: `strict; ${scopeToken}; storage-shared=blocked; sa-i13=enforced`,
  };
}

function isTurnstileEnabledForCsp(env = process.env): boolean {
  const rawFlag = (env.ARKHE_TURNSTILE_ENABLED || '').trim().toLowerCase();
  const hasKeys = Boolean(
    (env.ARKHE_TURNSTILE_SECRET_KEY || '').trim() ||
    (env.ARKHE_TURNSTILE_SITE_KEY || '').trim() ||
    (env.NEXT_PUBLIC_TURNSTILE_SITE_KEY || '').trim(),
  );
  if (rawFlag === '1' || rawFlag === 'true' || rawFlag === 'yes' || rawFlag === 'on' || rawFlag === 'enforced') {
    return true;
  }
  if (rawFlag && rawFlag !== '0' && rawFlag !== 'false' && rawFlag !== 'no' && rawFlag !== 'off' && rawFlag !== 'disabled') {
    return true;
  }
  if (hasKeys) return true;
  if (env.NODE_ENV === 'production') {
    const origin = (env.ARKHE_INTRA_ORIGIN || 'http://127.0.0.1:3003').trim();
    try {
      const host = new URL(origin).hostname.toLowerCase();
      return !isLocalhostHostname(host);
    } catch {
      return true;
    }
  }
  return false;
}

export function generateNonce(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function buildCsp(
  nonce: string,
  isDev = process.env.NODE_ENV === 'development',
  turnstileEnabled = isTurnstileEnabledForCsp(),
): string {
  const scriptSrc = [
    "'self'",
    `'nonce-${nonce}'`,
    "'strict-dynamic'",
    "'wasm-unsafe-eval'",
    "'report-sample'",
    ...(isDev ? ["'unsafe-eval'"] : []),
  ].join(' ');

  // SA-I13: connect-src permanece estrito em 'self' (vinculado à origem exata do workspace *.localhost,
  // sem wildcard *.localhost) para impedir vazamento entre workspaces ou exfiltração.
  const connectSrc = turnstileEnabled ? `'self' ${TURNSTILE_ORIGIN}` : "'self'";
  // SA-I13: frame-src nunca inclui 'self', bloqueando iframes/proxies same-origin não autorizados.
  const frameSrc = turnstileEnabled ? `frame-src ${TURNSTILE_ORIGIN}` : "frame-src 'none'";

  return [
    "default-src 'self'",
    `script-src ${scriptSrc}`,
    "script-src-attr 'none'",
    "object-src 'none'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    `connect-src ${connectSrc}`,
    frameSrc,
    "font-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "require-trusted-types-for 'script'",
    "trusted-types nextjs nextjs#bundler app-html",
    "report-to csp-endpoint",
    "report-uri /api/csp-report",
  ].join('; ');
}

export function middleware(request: NextRequest) {
  const nonce = generateNonce();
  const csp = buildCsp(nonce);
  const workspaceScope = resolveWorkspaceOriginScope(request.url);

  if (isForbiddenSameOriginProxyPath(request.nextUrl.pathname)) {
    return NextResponse.json(
      {
        error: 'FORBIDDEN_SAME_ORIGIN_PROXY',
        invariant: 'SA-I13',
        reason:
          'Proxy same-origin de superfície auxiliar bloqueado em modo fail-closed (OpenHands#16492): utilize subdomínio *.localhost dedicado.',
        osCliResolverNote: SA_I13_OS_CLI_RESOLVER_CAVEAT_PT_BR,
      },
      {
        status: 403,
        headers: {
          'Content-Security-Policy': csp,
          'Cache-Control': 'no-store',
          'Cross-Origin-Opener-Policy': 'same-origin',
          'Cross-Origin-Resource-Policy': 'same-origin',
          'X-Arkhe-Workspace-Origin-Isolation': workspaceScope.isolationHeaderValue,
        },
      },
    );
  }

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set('x-nonce', nonce);
  requestHeaders.set('Content-Security-Policy', csp);
  requestHeaders.set('x-arkhe-workspace-origin', workspaceScope.host);

  const response = NextResponse.next({
    request: {
      headers: requestHeaders,
    },
  });

  response.headers.set('Content-Security-Policy', csp);
  response.headers.set('Cross-Origin-Opener-Policy', 'same-origin');
  response.headers.set('Cross-Origin-Resource-Policy', 'same-origin');
  response.headers.set('X-Arkhe-Workspace-Origin-Isolation', workspaceScope.isolationHeaderValue);
  if (!request.nextUrl.pathname.startsWith('/api/')) {
    response.headers.set('Cache-Control', 'no-store');
    response.headers.set('Vary', 'Cookie, Authorization');
  }

  return response;
}

export const config = {
  matcher: [
    {
      source: '/((?!_next/static|_next/image|favicon\\.ico|sw\\.js|manifest\\.webmanifest|offline(?:/|$)|verifier(?:/|$)).*)',
      missing: [
        { type: 'header', key: 'next-router-prefetch' },
        { type: 'header', key: 'purpose', value: 'prefetch' },
      ],
    },
  ],
};
