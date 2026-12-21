import { ingestCspPayload, trackPendingReport } from '../../../lib/csp-report.mjs';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const ACCEPTED_MEDIA_TYPES = new Set([
  'application/csp-report',
  'application/reports+json',
]);

function resolveSelfOrigin(request: Request): string {
  try {
    return new URL(request.url).origin;
  } catch {
    return '';
  }
}

export async function POST(request: Request): Promise<Response> {
  const contentType = (request.headers.get('content-type') || '')
    .split(';')[0]
    .trim()
    .toLowerCase();
  if (!ACCEPTED_MEDIA_TYPES.has(contentType)) {
    return new Response('Unsupported Media Type', { status: 415 });
  }

  const selfOrigin = resolveSelfOrigin(request);
  const userAgent = request.headers.get('user-agent') || '';
  const now = Date.now();

  // Processamento fire-and-forget; responde 204 imediatamente.
  const ingestion = request
    .json()
    .then((raw: unknown) => {
      ingestCspPayload(raw, selfOrigin, { now, userAgent });
    })
    .catch(() => {
      // Payloads malformados nunca devem bloquear ou falhar o coletor.
    });
  trackPendingReport(ingestion);

  return new Response(null, { status: 204 });
}
