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

export interface RequestCspOptions {
  readonly enforceTrustedTypes?: boolean;
}

export const OFFLINE_CSP = buildOfflineCsp({
  allowInlineStyle: true,
  allowLocalhostConnect: false,
});

export const TRUSTED_TYPES_POLICIES = [
  ...DEFAULT_TRUSTED_TYPES_POLICIES,
  'angular#components',
] as const;

export const TRUSTED_TYPES_REPORT_ONLY_CSP = buildTrustedTypesReportOnlyCsp({
  policies: TRUSTED_TYPES_POLICIES,
  reportUri: REPORT_URI,
  reportTo: REPORTING_ENDPOINT_GROUP,
});

export const REPORTING_ENDPOINTS_HEADER = buildReportingEndpointsHeader(
  REPORTING_ENDPOINT_GROUP,
  REPORT_URI,
);

export function generateCspNonce(): string {
  return randomBytes(16).toString('hex');
}

export function buildRequestCsp(nonce: string, options: RequestCspOptions = {}): string {
  return buildOfflineCsp({
    scriptNonce: nonce,
    allowInlineStyle: true,
    allowLocalhostConnect: false,
    trustedTypes: options.enforceTrustedTypes
      ? {
          enforce: true,
          policies: TRUSTED_TYPES_POLICIES,
          reportUri: REPORT_URI,
          reportTo: REPORTING_ENDPOINT_GROUP,
        }
      : undefined,
  });
}

export function securityHeadersMiddleware(_req: Request, res: Response, next: NextFunction): void {
  const nonce = generateCspNonce();
  if (res.locals && typeof res.locals === 'object') {
    res.locals['cspNonce'] = nonce;
  }
  res.setHeader('Content-Security-Policy', buildRequestCsp(nonce));
  res.setHeader('Content-Security-Policy-Report-Only', TRUSTED_TYPES_REPORT_ONLY_CSP);
  res.setHeader('Reporting-Endpoints', REPORTING_ENDPOINTS_HEADER);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Vary', 'Cookie, Authorization');
  next();
}
