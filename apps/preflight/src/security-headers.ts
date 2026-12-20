import type { NextFunction, Request, Response } from 'express';
import { buildOfflineCsp } from '@arkhe/offline-web-policy';

export const OFFLINE_CSP = buildOfflineCsp({
  allowInlineScript: true,
  allowInlineStyle: true,
  allowLocalhostConnect: true,
});

export function securityHeadersMiddleware(_req: Request, res: Response, next: NextFunction): void {
  res.setHeader('Content-Security-Policy', OFFLINE_CSP);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
}
