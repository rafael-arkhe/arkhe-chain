import type express from 'express';

const STANDARD_HTTP_BUCKETS = [
  0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];
const ALLOWED_METHODS = new Set([
  'GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'CONNECT', 'OPTIONS', 'TRACE', 'PATCH',
]);

interface HistogramState {
  buckets: number[];
  sum: number;
  count: number;
}

export function createPrometheusMetrics(service: string, allowedRoutes: ReadonlySet<string>) {
  const counters = new Map<string, number>();
  const histograms = new Map<string, HistogramState>();

  function normalizeMethod(method: string): string {
    const upper = (method || '').toUpperCase();
    return ALLOWED_METHODS.has(upper) ? upper : '_OTHER';
  }

  function normalizePath(req: express.Request): string {
    const routePath = typeof req.route?.path === 'string'
      ? `${req.baseUrl || ''}${req.route.path}`
      : '';
    if (routePath && allowedRoutes.has(routePath)) {
      return routePath;
    }
    const cleanPath = (req.path || '').split('?')[0] || '';
    if (allowedRoutes.has(cleanPath)) {
      return cleanPath;
    }
    return 'unmatched';
  }

  function middleware(req: express.Request, res: express.Response, next: express.NextFunction): void {
    const startNs = process.hrtime.bigint();
    res.on('finish', () => {
      const durationSec = Number(process.hrtime.bigint() - startNs) / 1e9;
      const method = normalizeMethod(req.method);
      const path = normalizePath(req);
      const status = String(res.statusCode || 500);
      const key = `service="${service}",method="${method}",path="${path}",status="${status}"`;

      counters.set(key, (counters.get(key) ?? 0) + 1);
      let hist = histograms.get(key);
      if (!hist) {
        hist = { buckets: STANDARD_HTTP_BUCKETS.map(() => 0), sum: 0, count: 0 };
        histograms.set(key, hist);
      }
      hist.count += 1;
      hist.sum += durationSec;
      for (let i = 0; i < STANDARD_HTTP_BUCKETS.length; i += 1) {
        if (durationSec <= STANDARD_HTTP_BUCKETS[i]) {
          hist.buckets[i] += 1;
        }
      }
    });
    next();
  }

  function render(): string {
    const lines: string[] = [
      '# HELP http_requests_total Total HTTP requests served, labeled by service, method, matched path, and status code.',
      '# TYPE http_requests_total counter',
    ];
    for (const [labels, count] of counters.entries()) {
      lines.push(`http_requests_total{${labels}} ${count}`);
    }
    lines.push(
      '# HELP http_request_duration_seconds HTTP request latency in seconds, labeled by service, method, matched path, and status code.',
      '# TYPE http_request_duration_seconds histogram',
    );
    for (const [labels, hist] of histograms.entries()) {
      for (let i = 0; i < STANDARD_HTTP_BUCKETS.length; i += 1) {
        lines.push(`http_request_duration_seconds_bucket{${labels},le="${STANDARD_HTTP_BUCKETS[i]}"} ${hist.buckets[i]}`);
      }
      lines.push(`http_request_duration_seconds_bucket{${labels},le="+Inf"} ${hist.count}`);
      lines.push(`http_request_duration_seconds_sum{${labels}} ${hist.sum.toFixed(6)}`);
      lines.push(`http_request_duration_seconds_count{${labels}} ${hist.count}`);
    }
    return `${lines.join('\n')}\n`;
  }

  function handler(_req: express.Request, res: express.Response): void {
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.status(200).send(render());
  }

  return { middleware, handler, render };
}
