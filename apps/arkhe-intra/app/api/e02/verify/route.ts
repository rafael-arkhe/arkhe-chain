import { E02InputError, verifyE02 } from '../../../../lib/e02.mjs';
import { readBoundedJsonBody } from '../../../../lib/http.mjs';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const MAX_BODY_CHARS = 524288;

function json(value: unknown, status = 200) {
  return Response.json(value, { status, headers: { 'Cache-Control': 'no-store' } });
}

export async function POST(request: Request) {
  const expected = process.env.ARKHE_INTRA_ORIGIN || 'http://127.0.0.1:3003';
  if (request.headers.get('origin') !== expected) return json({ error: 'Origem inválida.' }, 403);
  if (request.headers.get('content-type')?.split(';')[0] !== 'application/json') {
    return json({ error: 'Envie JSON.' }, 415);
  }
  let body: unknown;
  try {
    body = await readBoundedJsonBody(request, MAX_BODY_CHARS);
  } catch (cause) {
    const status =
      cause && typeof cause === 'object' && 'status' in cause && typeof cause.status === 'number'
        ? cause.status
        : 400;
    const message =
      cause instanceof Error && cause.message
        ? cause.message
        : status === 413
          ? 'Requisição maior que 512 KiB.'
          : 'JSON inválido.';
    return json({ error: message }, status);
  }
  try {
    return json(verifyE02(body));
  } catch (cause) {
    if (cause instanceof E02InputError) return json({ error: cause.message }, 400);
    console.error('e02 verify failed', cause);
    return json({ error: 'Falha ao verificar os arquivos.' }, 500);
  }
}
