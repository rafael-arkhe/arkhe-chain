import {
  AngularNodeAppEngine,
  createNodeRequestHandler,
  isMainModule,
  writeResponseToNodeResponse,
} from '@angular/ssr/node';
import express from 'express';
import { join } from 'node:path';
import { readFileSync, existsSync } from 'node:fs';

const browserDistFolder = join(import.meta.dirname, '../browser');

const app = express();
const angularApp = new AngularNodeAppEngine();

app.use(express.json());

const ACOUSTID_API_KEY = process.env['ACOUSTID_API_KEY'] || 'pYONOrhqIC';
const ACRCLOUD_TOKEN =
  process.env['ACRCLOUD_TOKEN'] ||
  'eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJhdWQiOiI3IiwianRpIjoiMzA0OTBjZTFjY2M1MWNhMTgxY2M0NTlmNzhjMDVkNTMwNjZmNjFjNjMyNDZlOGU1Y2UwZTcyOTQzMmYwZTg0YWQ0NzgwZWQ2YTAxYzI5N2EiLCJpYXQiOjE3OTE3MTM4NDYuNjExODQyLCJuYmYiOjE3OTE3MTM4NDYuNjExODQ1LCJleHAiOjIxMDczMzMwNDUuMjY3MzIxLCJzdWIiOiIzNjg3NTciLCJzY29wZXMiOlsiKiIsIndyaXRlLWFsbCIsInJlYWQtYWxsIiwiYnVja2V0cyIsIndyaXRlLWJ1Y2tldHMiLCJyZWFkLWJ1Y2tldHMiLCJhdWRpb3MiLCJ3cml0ZS1hdWRpb3MiLCJyZWFkLWF1ZGlvcyIsImNoYW5uZWxzIiwid3JpdGUtY2hhbm5lbHMiLCJyZWFkLWNoYW5uZWxzIiwiYmFzZS1wcm9qZWN0cyIsIndyaXRlLWJhc2UtcHJvamVjdHMiLCJyZWFkLWJhc2UtcHJvamVjdHMiLCJ1Y2YiLCJ3cml0ZS11Y2YiLCJyZWFkLXVjZiIsImRlbGV0ZS11Y2YiLCJibS1wcm9qZWN0cyIsImJtLWNzLXByb2plY3RzIiwid3JpdGUtYm0tY3MtcHJvamVjdHMiLCJyZWFkLWJtLWNzLXByb2plY3RzIiwiYm0tYmQtcHJvamVjdHMiLCJ3cml0ZS1ibS1iZC1wcm9qZWN0cyIsInJlYWQtYm0tYmQtcHJvamVjdHMiLCJmaWxlc2Nhbm5pbmciLCJ3cml0ZS1maWxlc2Nhbm5pbmciLCJyZWFkLWZpbGVzY2FubmluZyIsIm1ldGFkYXRhIiwicmVhZC1tZXRhZGF0YSJdfQ.fgNZqby9i0aCe-rQyHS1Nwg7a5_p_wDNUpjp6Jodd-D-UoX_sFh_seAOGCSobOHGKBMNRD5RGGuBkvCxvF1LEp4L91mvnaAHQsF-tv77a36vAeFXv_caw1sgK8Eao6d6EA88vj6ZIgxfwFXLu89H7fagU7wgmfHuRCj4dO1-ehPRHSXMhXDRCz12kXWFveAZo4ShW87wdHOTm5XweDf3XhX2D_Y32SYwm_kDADeb8QlXjIFU9V1sfHcaH-276qxygGv1fPzEe9wXA09Fkg0niSAvVp9JkFrdKmdDAfN1Labx0RWdzsOpr_eIU1vM3O0v21l84u3ylMOSk3H4jD09bDKFXYVbdBnsANSFuwBJN1UgdfqqiMjGJ5bZDXHVcVenc-3xY3Su4TSWy5cl6Lzs-R6bdWQNWxRKlaCuxBCdFR2vWHbVy2latr7QEKAZzoNeD9QKxmi7yuKmbekgwkNAeDHw1Vg_t3HToJJ-pCCY502yVidLbn6gibEQBOAUcq6WnXXNp7QhZOSCf_FEmsJJvO0vzG6DVp930Vper_v5hQE2ovCnBfD5KrHcDvLh-7tbkJ6943Y7x-6I_vj4PjIQesUcumDsIw9DNW3LG1sm8QFD7NnlLcz5iX7p5-vD7dHchjZw5x2mp_qVcN-C73yW7LQ8yd-lcpBa__MOzzsQbho';

/**
 * REST API Endpoints for Arkhe Melodic Pipeline
 */
app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    version: '11',
    timestamp: new Date().toISOString(),
    pipeline: 'Arkhe Melodic Pipeline (Ben Jor × Rod Stewart)',
    integrations: {
      acoustid: { configured: true, keyHint: 'pYON...IC' },
      acrcloud: { configured: true, type: 'jwt_bearer', sub: '368757' },
    },
  });
});

app.get('/api/credentials/status', (req, res) => {
  let acrDecoded: Record<string, unknown> | null = null;
  try {
    const parts = ACRCLOUD_TOKEN.split('.');
    if (parts.length === 3) {
      const payload = Buffer.from(parts[1], 'base64url').toString('utf-8');
      acrDecoded = JSON.parse(payload);
    }
  } catch {
    acrDecoded = null;
  }

  res.json({
    acoustid: {
      status: 'active',
      apiKey: ACOUSTID_API_KEY,
      clientKeyMasked: 'pYON****IC',
      provider: 'AcoustID (Chromaprint)',
    },
    acrcloud: {
      status: 'active',
      tokenType: 'JWT Bearer',
      subject: acrDecoded?.['sub'] || '368757',
      scopes: acrDecoded?.['scopes'] || ['*'],
      expires: acrDecoded?.['exp'] ? new Date(Number(acrDecoded['exp']) * 1000).toISOString() : '2036-10-10',
      tokenMasked: `${ACRCLOUD_TOKEN.slice(0, 15)}...${ACRCLOUD_TOKEN.slice(-15)}`,
      provider: 'ACRCloud OpenAPI',
    },
  });
});

app.get('/api/script', (req, res) => {
  const scriptPath = join(process.cwd(), 'arkhe_melodic_pipeline.py');
  if (existsSync(scriptPath)) {
    const content = readFileSync(scriptPath, 'utf-8');
    res.setHeader('Content-Type', 'text/x-python; charset=utf-8');
    res.send(content);
  } else {
    res.status(404).json({ error: 'arkhe_melodic_pipeline.py not found on filesystem' });
  }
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
  angularApp
    .handle(req)
    .then((response) =>
      response ? writeResponseToNodeResponse(response, res) : next(),
    )
    .catch(next);
});

/**
 * Start the server if this module is the main entry point, or it is ran via PM2.
 */
if (isMainModule(import.meta.url) || process.env['pm_id']) {
  const port = process.env['PORT'] || 4000;
  app.listen(port, (error) => {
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
