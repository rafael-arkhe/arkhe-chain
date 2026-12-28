import { NextResponse, type NextRequest } from 'next/server';

const TURNSTILE_ORIGIN = 'https://challenges.cloudflare.com';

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
      const loopback = host === 'localhost' || host.endsWith('.localhost') || host === '127.0.0.1' || host === '::1' || host === '[::1]';
      return !loopback;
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

  const connectSrc = turnstileEnabled ? `'self' ${TURNSTILE_ORIGIN}` : "'self'";

  return [
    "default-src 'self'",
    `script-src ${scriptSrc}`,
    "script-src-attr 'none'",
    "object-src 'none'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    `connect-src ${connectSrc}`,
    ...(turnstileEnabled ? [`frame-src 'self' ${TURNSTILE_ORIGIN}`] : []),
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

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set('x-nonce', nonce);
  requestHeaders.set('Content-Security-Policy', csp);

  const response = NextResponse.next({
    request: {
      headers: requestHeaders,
    },
  });

  response.headers.set('Content-Security-Policy', csp);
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
