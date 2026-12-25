import {
  AngularNodeAppEngine,
  createNodeRequestHandler,
  isMainModule,
  writeResponseToNodeResponse,
} from '@angular/ssr/node';
import express from 'express';
import { reportApi } from './report-api';
import {
  CSRF_HEADER_NAME,
  analyzeApi,
  createCsrfGuard,
  getCredentialStatus,
} from './analyze-api';
import { createPrometheusMetrics } from './metrics';
import { OFFLINE_CSP as CONTENT_SECURITY_POLICY, securityHeadersMiddleware } from './security-headers';
import { REPORT_URI, createCspReportHandler } from '@arkhe/offline-web-policy';
import { join } from 'node:path';
import { readFileSync, existsSync } from 'node:fs';

const browserDistFolder = join(import.meta.dirname, '../browser');

const app = express();
const angularApp = new AngularNodeAppEngine({ allowedHosts: ['127.0.0.1', 'localhost'] });
const prometheusMetrics = createPrometheusMetrics('arkhe-melodic-lab', new Set([
  '/',
  '/metrics',
  '/api/health',
  '/api/csp-report',
  '/api/credentials/status',
  '/api/script',
  '/api/reports',
  '/api/analyze/upload',
  '/api/analyze/jobs/:id',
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
  join(process.cwd(), '.data', 'melodic-lab-csp-reports.sqlite');

app.post(
  REPORT_URI,
  createCspReportHandler({
    appScope: 'melodic-lab',
    storePath: cspReportDbPath,
  }),
);

const csrfGuard = createCsrfGuard();

app.use('/api/analyze', analyzeApi({ csrfGuard }));

app.use(express.json({ limit: '2mb' }));

app.use('/api/reports', reportApi(process.env['ARKHE_MELODIC_REPORT_DIR'] || join(process.cwd(), '.data', 'reports'), { csrfGuard }));

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', version: '11', integrations: credentialStatus() });
});
function credentialStatus() {
  return getCredentialStatus(process.env);
}
app.get('/api/credentials/status', (_req, res) => res.json(credentialStatus()));

app.get('/api/script', (req, res) => {
  const scriptPath = join(process.cwd(), 'arkhe_melodic_pipeline.py');
  if (existsSync(scriptPath)) {
    const content = readFileSync(scriptPath, 'utf-8');
    res.setHeader('Content-Type', 'text/x-python; charset=utf-8');
    res.send(content);
  } else {
    res.status(404).json({ error: 'Arquivo arkhe_melodic_pipeline.py não encontrado no sistema de arquivos.' });
  }
});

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
  const csrfToken = csrfGuard.ensureSessionToken(req, res);
  res.setHeader(CSRF_HEADER_NAME, csrfToken);
  angularApp
    .handle(req, { cspNonce, csrfToken })
    .then((response) =>
      response ? writeResponseToNodeResponse(response, res) : next(),
    )
    .catch(next);
});

/**
 * Start the server if this module is the main entry point, or it is ran via PM2.
 */
if (isMainModule(import.meta.url) || process.env['pm_id']) {
  const port = process.env['PORT'] || 3001;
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
