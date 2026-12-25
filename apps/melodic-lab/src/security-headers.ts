import { randomBytes } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import {
  DEFAULT_TRUSTED_TYPES_POLICIES,
  REPORTING_ENDPOINT_GROUP,
  REPORT_URI,
  buildOfflineCsp,
  buildReportingEndpointsHeader,
  buildTrustedTypesReportOnlyCsp,
} from '@arkhe/offline-web-policy';

export const OFFLINE_CSP = buildOfflineCsp({
  allowInlineStyle: true,
  allowLocalhostConnect: false,
});

export const TRUSTED_TYPES_REPORT_ONLY_CSP = buildTrustedTypesReportOnlyCsp({
  reportUri: REPORT_URI,
  reportTo: REPORTING_ENDPOINT_GROUP,
});

export const REPORTING_ENDPOINTS_HEADER = buildReportingEndpointsHeader(
  REPORTING_ENDPOINT_GROUP,
  REPORT_URI,
);

export const ENFORCE_TRUSTED_TYPES_POLICIES: readonly string[] = [
  ...DEFAULT_TRUSTED_TYPES_POLICIES,
  'angular#components',
];

export type TrustedTypesPhase = 'report-only' | 'enforce';

export function resolveTrustedTypesPhase(env: NodeJS.ProcessEnv = process.env): TrustedTypesPhase {
  const raw = env['ARKHE_TRUSTED_TYPES_PHASE']?.trim().toLowerCase();
  return raw === 'enforce' ? 'enforce' : 'report-only';
}

export function generateCspNonce(): string {
  return randomBytes(16).toString('hex');
}

export function buildRequestCsp(
  nonce: string,
  options: { readonly enforceTrustedTypes?: boolean } = {},
): string {
  return buildOfflineCsp({
    scriptNonce: nonce,
    allowInlineStyle: true,
    allowLocalhostConnect: false,
    enforceTrustedTypes: options.enforceTrustedTypes === true,
    trustedTypesPolicies: ENFORCE_TRUSTED_TYPES_POLICIES,
  });
}

export function securityHeadersMiddleware(_req: Request, res: Response, next: NextFunction): void {
  const nonce = generateCspNonce();
  const enforceTrustedTypes = resolveTrustedTypesPhase() === 'enforce';
  if (res.locals && typeof res.locals === 'object') {
    res.locals['cspNonce'] = nonce;
  }
  res.setHeader('Content-Security-Policy', buildRequestCsp(nonce, { enforceTrustedTypes }));
  if (!enforceTrustedTypes) {
    res.setHeader('Content-Security-Policy-Report-Only', TRUSTED_TYPES_REPORT_ONLY_CSP);
  }
  res.setHeader('Reporting-Endpoints', REPORTING_ENDPOINTS_HEADER);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Vary', 'Cookie, Authorization');
  next();
}
