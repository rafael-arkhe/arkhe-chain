import { randomBytes } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import {
  buildOfflineCsp,
  buildTrustedTypesReportOnlyCsp,
} from '@arkhe/offline-web-policy';

export const OFFLINE_CSP = buildOfflineCsp({
  allowInlineStyle: true,
  allowLocalhostConnect: false,
});

export const TRUSTED_TYPES_REPORT_ONLY_CSP = buildTrustedTypesReportOnlyCsp();

export function generateCspNonce(): string {
  return randomBytes(16).toString('hex');
}

export function buildRequestCsp(nonce: string): string {
  return buildOfflineCsp({
    scriptNonce: nonce,
    allowInlineStyle: true,
    allowLocalhostConnect: false,
  });
}

export function securityHeadersMiddleware(_req: Request, res: Response, next: NextFunction): void {
  const nonce = generateCspNonce();
  if (res.locals && typeof res.locals === 'object') {
    res.locals['cspNonce'] = nonce;
  }
  res.setHeader('Content-Security-Policy', buildRequestCsp(nonce));
  res.setHeader('Content-Security-Policy-Report-Only', TRUSTED_TYPES_REPORT_ONLY_CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Vary', 'Cookie, Authorization');
  next();
}
