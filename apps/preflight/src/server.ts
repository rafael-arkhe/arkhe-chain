import {
  AngularNodeAppEngine,
  createNodeRequestHandler,
  isMainModule,
  writeResponseToNodeResponse,
} from '@angular/ssr/node';
import express from 'express';
import preflightScriptContent from '../../../verification/preflight/arkhe_preflight.py';
import preflightVersionManifest from '../../../verification/preflight/version.json';
import { preflightApi } from './preflight-api';
import { OFFLINE_CSP as CONTENT_SECURITY_POLICY, securityHeadersMiddleware } from './security-headers';
import { solanaApi } from './solana-api';
import { createPrometheusMetrics } from './metrics';
import { REPORT_URI, createCspReportHandler } from '@arkhe/offline-web-policy';
import {join} from 'node:path';

const browserDistFolder = join(import.meta.dirname, '../browser');

const app = express();
const angularApp = new AngularNodeAppEngine({ allowedHosts: ['127.0.0.1', 'localhost'] });
const prometheusMetrics = createPrometheusMetrics('arkhe-preflight', new Set([
  '/',
  '/metrics',
  '/api/health',
  '/api/csp-report',
  '/api/verify',
  '/api/preflight',
  '/api/c2pa/inspect',
  '/api/c2pa/status',
  '/api/solana/rpc',
]));

export { CONTENT_SECURITY_POLICY };

app.use((req, res, next) => {
  const host = (req.hostname || '').toLowerCase();
  if (!['127.0.0.1', 'localhost', '[::1]', '::1'].includes(host)) {
    res.status(403).json({ error: 'Host não permitido.' }); return;
  }
  next();
});

app.use(securityHeadersMiddleware);
app.use(prometheusMetrics.middleware);
app.get('/metrics', prometheusMetrics.handler);

const cspReportDbPath =
  process.env['ARKHE_CSP_REPORT_DB_PATH']?.trim() ||
  join(process.cwd(), '.data', 'preflight-csp-reports.sqlite');

app.post(
  REPORT_URI,
  createCspReportHandler({
    appScope: 'preflight',
    storePath: cspReportDbPath,
  }),
);

app.use(express.json({limit: '25mb'}));

app.use('/api', preflightApi({
  browserDistFolder,
  moduleDir: import.meta.dirname,
  scriptContent: preflightScriptContent,
  metadata: preflightVersionManifest,
}));

app.use('/api', solanaApi(process.env['ARKHE_SOLANA_RPC_ALLOWLIST']));

app.use('/api', (_req, res) => { res.status(404).json({ error: 'Endpoint não encontrado.' }); });
app.use((error: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  void _next;
  const status = (error as { status?: number }).status;
  res.status(status === 413 ? 413 : status === 400 ? 400 : 500).json({ error: status === 413 ? 'Requisição excede o limite.' : status === 400 ? 'JSON inválido.' : 'Não foi possível concluir a operação.' });
});

/**
 * Serve static files from /browser
 */
app.use(
  express.static(browserDistFolder, {
    maxAge: '1y',
    index: false,
    redirect: false,
  }),
);

/**
 * Handle all other requests by rendering the Angular application.
 */
app.use((req, res, next) => {
  const cspNonce = typeof res.locals['cspNonce'] === 'string' ? res.locals['cspNonce'] : undefined;
  angularApp
    .handle(req, { cspNonce })
    .then((response) =>
      response ? writeResponseToNodeResponse(response, res) : next(),
    )
    .catch(next);
});

/**
 * Start the server if this module is the main entry point, or it is ran via PM2.
 * The server listens on the port defined by the `PORT` environment variable, or defaults to 4000.
 */
if (isMainModule(import.meta.url) || process.env['pm_id']) {
  const port = process.env['PORT'] || 3000;
  app.listen(Number(port), '127.0.0.1', (error) => {
    if (error) {
      throw error;
    }

    console.log(`Node Express server listening on http://localhost:${port}`);
  });
}

/**
 * Request handler used by the Angular CLI (for dev-server and during build) or Firebase Cloud Functions.
 */
export const reqHandler = createNodeRequestHandler(app);
