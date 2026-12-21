import {
  MAX_CSP_REPORT_BYTES,
  ingestCspPayload,
  readBoundedJsonBody,
  trackPendingReport,
} from '../../../lib/csp-report.mjs';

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

  const parsed = await readBoundedJsonBody(request, MAX_CSP_REPORT_BYTES);
  if (!parsed.ok) {
    if (parsed.reason === 'PAYLOAD_TOO_LARGE') {
      return new Response('Payload Too Large', { status: 413 });
    }
    // Payloads malformados nunca devem bloquear ou falhar o coletor.
    return new Response(null, { status: 204 });
  }

  const selfOrigin = resolveSelfOrigin(request);
  const userAgent = request.headers.get('user-agent') || '';
  const now = Date.now();

  // Processamento fire-and-forget após leitura limitada; responde 204 imediatamente.
  const ingestion = Promise.resolve()
    .then(() => {
      ingestCspPayload(parsed.data, selfOrigin, { now, userAgent });
    })
    .catch(() => {
      // Payloads malformados nunca devem bloquear ou falhar o coletor.
    });
  trackPendingReport(ingestion);

  return new Response(null, { status: 204 });
}
