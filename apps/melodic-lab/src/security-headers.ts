import { randomBytes } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

const NONCE_PATTERN = /^[0-9a-f]{32}$/;

function buildMelodicLabCsp(nonce?: string): string {
  const scriptSrc = nonce ? `script-src 'self' 'nonce-${nonce}'` : "script-src 'self'";
  return [
    "default-src 'self'",
    scriptSrc,
    "script-src-attr 'none'",
    "style-src 'self' 'unsafe-inline'",
    "font-src 'self'",
    "img-src 'self' data: blob:",
    "media-src 'self' blob:",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "object-src 'none'",
    "form-action 'self'",
  ].join('; ');
}

export const OFFLINE_CSP = buildMelodicLabCsp();

export function generateCspNonce(): string {
  return randomBytes(16).toString('hex');
}

export function buildRequestCsp(nonce: string): string {
  if (!NONCE_PATTERN.test(nonce)) {
    throw new Error('Nonce CSP inválido: esperado hexadecimal de 32 caracteres.');
  }
  return buildMelodicLabCsp(nonce);
}

export function securityHeadersMiddleware(_req: Request, res: Response, next: NextFunction): void {
  const nonce = generateCspNonce();
  if (res.locals && typeof res.locals === 'object') {
    res.locals['cspNonce'] = nonce;
  }
  res.setHeader('Content-Security-Policy', buildRequestCsp(nonce));
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Vary', 'Cookie, Authorization');
  next();
}
