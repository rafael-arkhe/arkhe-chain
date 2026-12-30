import { session } from '../../../lib/auth.mjs';
import {
  allowedOrigins,
  cookie,
  readBoundedJsonBody,
  readBoundedResponseText,
  validateOutboundGatewayUrl,
} from '../../../lib/http.mjs';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const MAX_BODY_BYTES = 524_288;
const MAX_UPSTREAM_RESPONSE_BYTES = 2 * 1024 * 1024;
const UPSTREAM_TIMEOUT_MS = 15_000;

function json(value: unknown, status = 200) {
  return Response.json(value, {
    status,
    headers: {
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

function gatewayConfig(): { baseUrl: string; token: string } | null {
  const baseUrl = (process.env.ARKHE_SOLANA_SWAP_GATEWAY_URL || '').trim().replace(/\/+$/, '');
  const token = (process.env.ARKHE_SOLANA_SWAP_TOKEN || '').trim();
  if (!baseUrl || !token) return null;
  const validatedBaseUrl = validateOutboundGatewayUrl(baseUrl, {
    allowLoopback: process.env.ARKHE_ALLOW_LOOPBACK_UPSTREAMS === '1' || process.env.NODE_ENV !== 'production',
  });
  if (!validatedBaseUrl) return null;
  return { baseUrl: validatedBaseUrl, token };
}

function validateOrigin(request: Request): boolean {
  const origin = request.headers.get('origin');
  if (!origin) return false;
  return allowedOrigins().has(origin.replace(/\/+$/, ''));
}

const SAFE_ID = /^[A-Za-z0-9._-]{1,128}$/;

export async function POST(request: Request) {
  if (!validateOrigin(request)) {
    return json({ error: 'Origem inválida.' }, 403);
  }
  if (!session(cookie(request))) {
    return json({ error: 'Entre com sua conta para continuar.' }, 401);
  }
  let body: { action?: string; receiptId?: string; limit?: number; offset?: number; payload?: unknown };
  try {
    body = (await readBoundedJsonBody(request, MAX_BODY_BYTES)) as {
      action?: string;
      receiptId?: string;
      limit?: number;
      offset?: number;
      payload?: unknown;
    };
  } catch (err) {
    const status =
      typeof err === 'object' && err !== null && 'status' in err && typeof err.status === 'number'
        ? err.status
        : 400;
    const message =
      err instanceof Error && err.message
        ? err.message
        : status === 413
          ? 'Requisição maior que 512 KiB.'
          : 'JSON inválido.';
    return json({ error: message }, status);
  }

  const cfg = gatewayConfig();
  if (!cfg) {
    return json(
      {
        configured: false,
        error:
          'Gateway /v1/solana/swap/* não configurado no servidor (defina ARKHE_SOLANA_SWAP_GATEWAY_URL e ARKHE_SOLANA_SWAP_TOKEN). A verificação local via WASM continua 100% operacional offline.',
      },
      503,
    );
  }

  let method: 'GET' | 'POST' = 'GET';
  let path = '';
  let outboundBody: string | undefined;

  switch (body.action) {
    case 'health':
      path = '/v1/solana/swap/health';
      break;
    case 'public-keys':
      path = '/v1/solana/swap/public-keys';
      break;
    case 'policy':
      path = '/v1/solana/swap/policy';
      break;
    case 'checkpoint':
      path = '/v1/solana/swap/checkpoint';
      break;
    case 'receipts': {
      const limit = Math.min(Math.max(Number(body.limit ?? 25) || 25, 1), 200);
      const offset = Math.max(Number(body.offset ?? 0) || 0, 0);
      path = `/v1/solana/swap/receipts?limit=${limit}&offset=${offset}`;
      break;
    }
    case 'bundle': {
      const id = String(body.receiptId || '');
      if (!SAFE_ID.test(id)) return json({ error: 'receiptId inválido.' }, 400);
      path = `/v1/solana/swap/receipts/${encodeURIComponent(id)}/bundle`;
      break;
    }
    case 'confirmation': {
      const id = String(body.receiptId || '');
      if (!SAFE_ID.test(id)) return json({ error: 'receiptId inválido.' }, 400);
      path = `/v1/solana/swap/receipts/${encodeURIComponent(id)}/confirmation`;
      break;
    }
    case 'verify-bundle':
      method = 'POST';
      path = '/v1/solana/swap/verify-bundle';
      outboundBody = JSON.stringify(body.payload ?? {});
      break;
    default:
      return json({ error: 'Ação não permitida.' }, 400);
  }

  try {
    const upstream = await fetch(`${cfg.baseUrl}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${cfg.token}`,
        ...(outboundBody ? { 'Content-Type': 'application/json' } : {}),
      },
      body: outboundBody,
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
    const raw = await readBoundedResponseText(upstream, MAX_UPSTREAM_RESPONSE_BYTES);
    try {
      return json(JSON.parse(raw), upstream.status);
    } catch {
      return json({ status: upstream.status, body: raw }, upstream.status);
    }
  } catch (cause) {
    console.error('solana-swap upstream failed', {
      code: typeof cause === 'object' && cause !== null && 'code' in cause ? String(cause.code) : 'UPSTREAM_ERROR',
      name: cause instanceof Error ? cause.name : 'UnknownError',
    });
    return json(
      { error: 'Falha ao contatar gateway Solana Swap. Tente novamente mais tarde.' },
      502,
    );
  }
}
