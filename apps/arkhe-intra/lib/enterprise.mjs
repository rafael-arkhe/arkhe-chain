import { createHash } from 'node:crypto';
import { db, transaction, appendEvent, runSchemaInitOnce } from './store.mjs';
import { demand } from './documents.mjs';
import { sectors, personas, integrations, suggestSector, enterpriseOperationalPolicies } from './enterprise-catalog.mjs';
import { verifyCnpjRegistry, cnpjRegistryConfigured } from './enterprise-cnpj.mjs';
import { normalizeCnpj, validCnpj } from './cnpj.mjs';
export { validCnpj } from './cnpj.mjs';
import { requireRepresentation, representationPolicy } from './enterprise-representation.mjs';
import { normalizeNowMs, purgeExpiredRecords } from './lgpd-retention.mjs';
import {
  createRuntimeClientFromEnv,
  validateRuntimeClient,
  verifyRuntimeReceiptWithWasm,
} from './runtime-client.mjs';

/**
 * Contrato de expurgo determinístico por TTL nas tabelas mutáveis do fluxo Enterprise
 * (`enterprise_preview_requests`, `enterprise_previews` e `enterprise_representation_challenges`).
 *
 * @typedef {{
 *   purgedAt: number,
 *   previewRequests: number,
 *   previews: number,
 *   representationChallenges: number,
 *   totalDeleted: number,
 * }} EnterprisePurgeResult
 */
export const ENTERPRISE_TTL_MS = 15 * 60 * 1000;

const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
/**
 * Contrato de inicialização idempotente de schema por conexão SQLite:
 * - Executa DDL (`CREATE TABLE`/`TRIGGER`/`INDEX`) apenas uma vez por instância
 *   `connection`, via `runSchemaInitOnce` (guarda condicionada a `!connection.isTransaction`).
 * - Conexões novas ou chamadas após `ROLLBACK` de transação inicializam o schema normalmente.
 *
 * @param {import('node:sqlite').DatabaseSync} [connection]
 */
export function enterpriseTables(connection = db()) {
  runSchemaInitOnce(connection, 'enterprise', conn => {
    conn.exec(`CREATE TABLE IF NOT EXISTS enterprise_profile(id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL);
      CREATE TRIGGER IF NOT EXISTS enterprise_profile_immutable_update BEFORE UPDATE ON enterprise_profile BEGIN SELECT RAISE(ABORT,'immutable enterprise profile'); END;
      CREATE TRIGGER IF NOT EXISTS enterprise_profile_immutable_delete BEFORE DELETE ON enterprise_profile BEGIN SELECT RAISE(ABORT,'immutable enterprise profile'); END;
      CREATE TABLE IF NOT EXISTS enterprise_preview_requests(user_id TEXT NOT NULL, request_key TEXT NOT NULL, input_hash TEXT NOT NULL, response TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(user_id,request_key));
      CREATE INDEX IF NOT EXISTS enterprise_preview_requests_expiry ON enterprise_preview_requests(expires);
      CREATE TABLE IF NOT EXISTS enterprise_personas(user_id TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS enterprise_previews(user_id TEXT PRIMARY KEY, hash TEXT NOT NULL, value TEXT NOT NULL, expires INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS enterprise_previews_expiry ON enterprise_previews(expires);
      CREATE TABLE IF NOT EXISTS enterprise_representation_challenges(user_id TEXT PRIMARY KEY, id TEXT NOT NULL, statement TEXT NOT NULL, expires INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS enterprise_representation_challenges_expiry ON enterprise_representation_challenges(expires);`);
  });
}
export { enterpriseTables as tables };
/**
 * Expurga deterministicamente registros vencidos nas tabelas mutáveis do fluxo Enterprise
 * (`enterprise_preview_requests`, `enterprise_previews` e `enterprise_representation_challenges`).
 *
 * @param {import('node:sqlite').DatabaseSync | number | string | Date} [connectionOrNow]
 * @param {number | string | Date} [nowMs]
 */
export function purgeExpiredEnterpriseRecords(connectionOrNow = db(), nowMs = Date.now()) {
  const hasConnection = connectionOrNow && typeof connectionOrNow.prepare === 'function';
  const connection = hasConnection ? connectionOrNow : db();
  const nowInput = hasConnection || connectionOrNow === undefined || connectionOrNow === null ? nowMs : connectionOrNow;
  if (connection === db()) enterpriseTables(connection);
  const now = normalizeNowMs(nowInput);
  return purgeExpiredRecords(connection, {
    scope: 'enterprise-operational',
    policyStatus: 'enforced',
    nowMs: now,
    cutoffMs: now,
    targets: [
      { table: 'enterprise_previews', whereSql: 'expires <= ?', params: [now], skipIfMissing: true },
      { table: 'enterprise_representation_challenges', whereSql: 'expires <= ?', params: [now], skipIfMissing: true },
      { table: 'enterprise_preview_requests', whereSql: 'expires <= ?', params: [now], skipIfMissing: true },
    ],
  });
}
function authenticated(user) { demand(user?.id, 401, 'Entre com sua conta para continuar.'); }
function owner(user) { authenticated(user); demand(user.role === 'owner', 403, 'A configuração da organização exige governança.'); }
function profile() { const row = db().prepare('SELECT value FROM enterprise_profile WHERE id=1').get(); return row ? JSON.parse(row.value) : null; }
function selection(value, catalog, label) {
  demand(Array.isArray(value) && value.length > 0 && value.length <= catalog.length && value.every(id => typeof id === 'string' && catalog.some(item => item.id === id)), 400, `${label} inválidos.`);
  return [...new Set(value)].sort();
}
function buildOnboardingReadiness(registryConfigured, policy) {
  const blockers = [];
  if (!registryConfigured) {
    blockers.push({
      code: 'serpro_unconfigured',
      title: 'Consulta cadastral Receita Federal (Serpro)',
      detail: 'Configure as credenciais Serpro no servidor para validar CNPJ, razão social e CNAE antes da confirmação do perfil.',
    });
  }
  if (!policy.gatewayConfigured) {
    blockers.push({
      code: 'gateway_unconfigured',
      title: 'Verificação ICP-Brasil (arkhe-pix-gateway)',
      detail: 'Configure o serviço arkhe-pix-gateway no servidor para validar o certificado e-CNPJ ou procuração ICP-Brasil e sua revogação.',
    });
  }
  if (!policy.custodyConfigured) {
    blockers.push({
      code: 'custody_unconfigured',
      title: 'Carimbo do tempo RFC 3161 (arkhe-custody)',
      detail: 'Configure o serviço arkhe-custody no servidor para selar o resumo da representação com carimbo do tempo externo RFC 3161.',
    });
  }
  const canCommit = blockers.length === 0;
  return {
    canCommit,
    mode: canCommit ? 'ready' : 'preview_only',
    blockers,
  };
}
export function enterpriseState(user) {
  authenticated(user); enterpriseTables();
  const retentionPurgeReceipt = purgeExpiredEnterpriseRecords(db(), Date.now());
  const row = db().prepare('SELECT value FROM enterprise_personas WHERE user_id=?').get(user.id);
  const currentProfile = profile();
  let pendingPreview = null;
  if (user.role === 'owner' && !currentProfile) {
    const previewRow = db().prepare('SELECT hash, value, expires FROM enterprise_previews WHERE user_id=?').get(user.id);
    if (previewRow && previewRow.expires > Date.now()) {
      const configuration = JSON.parse(previewRow.value);
      pendingPreview = { configuration, previewHash: previewRow.hash, expiresAt: previewRow.expires, suggestedSector: suggestSector(configuration.cnae) };
    }
  }
  const registryConfigured = cnpjRegistryConfigured();
  const policy = representationPolicy();
  return { sectors, personas, integrations, profile: currentProfile, pendingPreview, preferences: row ? JSON.parse(row.value) : { available: ['legal'], active: 'legal' }, canConfigure: user.role === 'owner', catalogStatus: 'unsigned-proposal', policyStatus: 'enforced', retentionPolicies: enterpriseOperationalPolicies, retentionPurgeReceipt, registryConfigured, representationPolicy: policy, onboardingReadiness: buildOnboardingReadiness(registryConfigured, policy) };
}
export function savePersonas(user, input) {
  authenticated(user); enterpriseTables();
  const available = selection(input.available, personas, 'Departamentos');
  demand(available.includes(input.active), 400, 'A persona ativa deve estar entre seus departamentos.');
  const value = { available, active: input.active };
  db().prepare('INSERT INTO enterprise_personas VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET value=excluded.value').run(user.id, JSON.stringify(value));
  return value;
}
export function previewEnterprise(user, input, requestKey) {
  owner(user); enterpriseTables(); demand(!profile(), 409, 'A organização já possui um perfil imutável.');
  demand(typeof input.company === 'string' && input.company.trim().length >= 2 && input.company.length <= 180, 400, 'Informe a razão social (2 a 180 caracteres).');
  const cnpj = normalizeCnpj(input.cnpj);
  demand(cnpj && validCnpj(cnpj), 400, 'CNPJ inválido. Informe 12 posições alfanuméricas e dois dígitos verificadores válidos.');
  demand(typeof input.cnae === 'string' && /^(?:\d{7}|\d{4}-\d\/\d{2})$/.test(input.cnae), 400, 'Informe o CNAE com 7 dígitos.');
  const sector = sectors.find(value => value.id === input.sectorId); demand(sector, 400, 'Setor inválido.');
  const departments = selection(input.departments, personas, 'Departamentos');
  demand(Array.isArray(input.integrations) && input.integrations.length <= integrations.length && input.integrations.every(id => integrations.some(item => item.id === id)), 400, 'Integrações inválidas.');
  const configuration = { company: input.company.trim(), cnpj, cnae: input.cnae.replace(/\D/g, ''), sectorId: sector.id, sectorVersion: sector.version, sectorHash: hash(sector), sectorSnapshot: sector, departments, integrations: [...new Set(input.integrations)].sort(), policyStatus: 'enforced' };
  demand(requestKey === undefined || typeof requestKey === 'string' && /^[A-Za-z0-9_-]{16,128}$/.test(requestKey), 400, 'Idempotency-Key inválida.');
  return transaction(() => {
  demand(!profile(), 409, 'A organização já possui um perfil imutável.');
  const now = Date.now();
  purgeExpiredEnterpriseRecords(db(), now);
  const prior = requestKey && db().prepare('SELECT * FROM enterprise_preview_requests WHERE user_id=? AND request_key=?').get(user.id, requestKey);
  if (prior) {
    demand(prior.input_hash === hash(configuration), 409, 'Idempotency-Key já utilizada com outros dados.');
    const current = db().prepare('SELECT hash,expires FROM enterprise_previews WHERE user_id=?').get(user.id);
    const response = JSON.parse(prior.response);
    demand(current?.hash === response.previewHash && current?.expires === response.expiresAt, 409, 'Preview substituído. Gere uma nova chave.');
    return response;
  }
  const previewHash = hash(configuration), expiresAt = now + ENTERPRISE_TTL_MS;
  db().prepare('INSERT INTO enterprise_previews VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET hash=excluded.hash,value=excluded.value,expires=excluded.expires').run(user.id, previewHash, JSON.stringify(configuration), expiresAt);
  const response = { configuration, previewHash, expiresAt, suggestedSector: suggestSector(input.cnae) };
  if (requestKey) db().prepare('INSERT INTO enterprise_preview_requests VALUES(?,?,?,?,?)').run(user.id,requestKey,hash(configuration),JSON.stringify(response),expiresAt);
  return response;
  });
}
export async function commitEnterprise(user, input, { runtimeClient } = {}) {
  owner(user); enterpriseTables(); purgeExpiredEnterpriseRecords(db(), Date.now()); demand(input.confirm === true, 400, 'Confirme explicitamente o preview.');
  demand(input.representation_basis === undefined, 403, 'A base de representação deve ser verificada pelo servidor.');
  demand(!profile(), 409, 'A organização já possui um perfil imutável.');
  const initial = db().prepare('SELECT * FROM enterprise_previews WHERE user_id=?').get(user.id);
  demand(initial && initial.expires > Date.now() && initial.hash === input.previewHash, 409, 'Preview ausente, divergente ou expirado. Revise novamente.');
  const initialConfiguration = JSON.parse(initial.value);
  requireRepresentation(user, initialConfiguration, input.representationId, initial.hash);
  const identityEvidence = await verifyCnpjRegistry(initialConfiguration, initial.hash);

  // Mediação obrigatória via arkhe-runtime-client (/v1 -> ContainmentGate -> WormGraph), fail-closed.
  const client = runtimeClient ? validateRuntimeClient(runtimeClient) : createRuntimeClientFromEnv();
  const runtimeReceipt = await client.submitProtectedTransition({
    app: 'arkhe-enterprise',
    intentType: 'EnterpriseProfileCommit',
    action: 'commit_enterprise',
    actorId: user.id,
    actorRole: user.role,
    resourceId: initialConfiguration.cnpj,
    digest: initial.hash,
    payload: {
      sectorId: initialConfiguration.sectorId,
      sectorVersion: initialConfiguration.sectorVersion,
      representationId: input.representationId,
      registrySource: identityEvidence.source,
      registryResponseHash: identityEvidence.responseHash,
    },
  });

  return transaction(() => {
    demand(!profile(), 409, 'A organização já possui um perfil imutável.');
    const row = db().prepare('SELECT * FROM enterprise_previews WHERE user_id=?').get(user.id);
    demand(row && row.expires > Date.now() && row.hash === input.previewHash && row.value === initial.value && row.expires === initial.expires, 409, 'Preview ausente, divergente ou expirado. Revise novamente.');
    const configuration = JSON.parse(row.value);
    const representation_basis = requireRepresentation(user, configuration, input.representationId, row.hash);
    const sector = sectors.find(value => value.id === configuration.sectorId);
    demand(sector && hash(sector) === configuration.sectorHash, 409, 'O catálogo mudou. Gere um novo preview.');
    const value = {
      ...configuration,
      identityEvidence,
      representation_basis,
      runtimeReceipt,
      confirmedBy: user.id,
      confirmedAt: new Date().toISOString(),
      previewHash: row.hash,
    };
    db().prepare('INSERT INTO enterprise_profile VALUES(1,?)').run(JSON.stringify(value));
    db().prepare('DELETE FROM enterprise_previews').run();
    appendEvent(user.id, 'enterprise-profile-confirmed', null, {
      sectorId: value.sectorId,
      version: value.sectorVersion,
      previewHash: row.hash,
      policyStatus: value.policyStatus,
      registrySource: identityEvidence.source,
      registryResponseHash: identityEvidence.responseHash,
      representation: representation_basis.assurance,
      powersVerified: representation_basis.powers_verified,
      externalTimestamp: representation_basis.external_timestamp,
      custodyReceiptId: representation_basis.custody.receipt_id,
      runtimeRecordHash: runtimeReceipt.record_hash,
    });
    return value;
  });
}

export function verifyEnterpriseProfileReceipt(user, { verifyWasm } = {}) {
  authenticated(user);
  enterpriseTables();
  const current = profile();
  demand(current?.runtimeReceipt, 422, 'Perfil Enterprise sem recibo de admissão do arkhe-runtime.');
  const report = verifyRuntimeReceiptWithWasm({
    receipt: current.runtimeReceipt,
    expectedPayload: {
      cnpj: current.cnpj,
      previewHash: current.previewHash,
      sectorId: current.sectorId,
    },
    wasm: verifyWasm,
  });
  return {
    ...report,
    cnpj: current.cnpj,
    previewHash: current.previewHash,
  };
}
