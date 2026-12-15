import { createHash } from 'node:crypto';
import { demand, Fault } from './documents.mjs';
import { db, appendEvent } from './store.mjs';
import { normalizeCnpj } from './cnpj.mjs';
import {
  isPixGatewayConfigured,
  createPixGatewayClientFromEnv,
  validatePixVerifier,
} from './pix-gateway-client.mjs';

const sha256Hex = (value) => createHash('sha256').update(value).digest('hex');

export const pixEnabled = () => process.env.ARKHE_PIX_RECEIPTS === '1';

function readAuthenticatedTenantCnpj() {
  try {
    const row = db().prepare('SELECT value FROM enterprise_profile WHERE id=1').get();
    if (!row) return null;
    const profile = JSON.parse(row.value);
    return typeof profile?.cnpj === 'string' && profile.cnpj.length === 14 ? profile.cnpj : null;
  } catch {
    return null;
  }
}

export function pixPolicy(user) {
  demand(user?.id, 401, 'Entre com sua conta para continuar.');
  demand(pixEnabled(), 404, 'Módulo de recibos Pix desativado.');
  const tenantCnpj = readAuthenticatedTenantCnpj();
  const gatewayConfigured = isPixGatewayConfigured();
  return {
    enabled: true,
    profile: 'arkhe-pix-bcb-settlement@1',
    mode: 'live-gateway',
    gatewayConfigured,
    requireSettlement: true,
    storage: 'not-stored',
    organizationScope: tenantCnpj ? 'tenant-profile' : 'uninitialized',
    tenantIsolation: 'ENFORCED',
    tenantBound: Boolean(tenantCnpj),
    onboardingEligible: Boolean(tenantCnpj && gatewayConfigured),
  };
}

function extractReceiptFields(rawReceipt) {
  let parsed;
  try {
    parsed = JSON.parse(rawReceipt);
  } catch {
    throw new Fault(400, 'Recibo Pix deve ser um JSON válido.');
  }
  demand(parsed && typeof parsed === 'object' && !Array.isArray(parsed), 400, 'Recibo Pix deve ser um objeto JSON.');
  const inner = parsed.receipt && typeof parsed.receipt === 'object' ? parsed.receipt : parsed;
  const endToEndId = inner.endToEndId ?? inner.end_to_end_id;
  demand(
    typeof endToEndId === 'string' && /^E[A-Za-z0-9]{31}$/.test(endToEndId),
    400,
    'endToEndId Pix inválido. Informe 32 caracteres alfanuméricos iniciados por E.',
  );
  const rawTenant = inner.cnpj ?? inner.tenant_id ?? inner.payee_cnpj ?? null;
  const receiptTenantCnpj = rawTenant !== null ? normalizeCnpj(String(rawTenant)) : null;
  if (rawTenant !== null) {
    demand(Boolean(receiptTenantCnpj), 400, 'CNPJ do tenant no recibo Pix inválido.');
  }
  return { endToEndId, receiptTenantCnpj };
}

export async function evaluatePixReceipt(user, input, { verifier } = {}) {
  const policy = pixPolicy(user);
  demand(
    input && typeof input === 'object' && !Array.isArray(input) && Object.keys(input).length === 1 && typeof input.receipt === 'string',
    400,
    'Envie somente receipt como texto JSON.',
  );
  demand(Buffer.byteLength(input.receipt) <= 32768, 413, 'Recibo excede 32 KiB.');

  const tenantCnpj = readAuthenticatedTenantCnpj();
  demand(tenantCnpj, 409, 'Perfil empresarial confirmado obrigatório para isolamento de tenant Pix.');

  const { endToEndId, receiptTenantCnpj } = extractReceiptFields(input.receipt);
  const tenantScope = sha256Hex(`arkhe-pix-tenant:${tenantCnpj}`);
  const receiptDigest = sha256Hex(input.receipt);

  if (receiptTenantCnpj && receiptTenantCnpj !== tenantCnpj) {
    appendEvent(user.id, 'pix-receipt-evaluated', null, {
      profile: policy.profile,
      decision: 'REJECT_TENANT_MISMATCH',
      tenantScope,
    });
    throw new Fault(403, 'Recibo Pix pertence a outro tenant.');
  }

  const client = verifier ? validatePixVerifier(verifier) : createPixGatewayClientFromEnv();
  const settlement = await client.verifySettlement({ endToEndId, tenantId: tenantCnpj });

  let decision = 'REJECT_SETTLEMENT_UNVERIFIED';
  let paymentConfirmed = false;
  let onboardingEligible = false;

  if (settlement.refunded) {
    decision = 'REJECT_REFUNDED';
  } else if (settlement.settled) {
    decision = 'SETTLEMENT_CONFIRMED';
    paymentConfirmed = true;
    onboardingEligible = true;
  }

  // Retain only minimal audit digests — never raw receipts, PII, or upstream error text.
  appendEvent(user.id, 'pix-receipt-evaluated', null, {
    profile: policy.profile,
    decision,
    tenantScope,
    ...(paymentConfirmed ? { receiptDigest } : {}),
  });

  return {
    verification: {
      source: 'arkhe-pix-gateway',
      settled: Boolean(settlement.settled),
      refunded: Boolean(settlement.refunded),
      receiptDigest,
      ...(settlement.settled ? { settledAt: settlement.horario, amount: settlement.valor } : {}),
    },
    decision,
    paymentConfirmed,
    onboardingEligible,
    tenantIsolation: 'ENFORCED',
    tenantScope,
    storage: 'not-stored',
  };
}
