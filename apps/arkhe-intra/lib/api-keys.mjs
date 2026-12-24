import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { appendEvent, db, transaction } from './store.mjs';
import {
  assertSecretProviderContract,
  buildApiKeySecretName,
  resolveSecretProvider,
  SecretProviderError,
} from './secret-provider.mjs';

const ALLOWED_SCOPES = new Set(['verify:read', 'billing:read', 'billing:manage', 'keys:manage']);
const API_KEY_SECRET_RE = /^ark_(?:live|test)_[a-f0-9]{48}$/;
export const DEFAULT_GRACE_SECONDS = 900;
export const MAX_GRACE_SECONDS = 604800;

const sha256 = value => createHash('sha256').update(value).digest('hex');
const check = (condition, status, message) => {
  if (!condition) throw Object.assign(new Error(message), { status });
};
const requireOwner = user => {
  check(Boolean(user), 401, 'Entre com sua conta para continuar.');
  check(user.role === 'owner', 403, 'Chaves de API exigem o papel de governança.');
};
const tenantOf = user => (typeof user?.tenantId === 'string' && user.tenantId.trim() ? user.tenantId.trim() : 'local-tenant');

function generateSecret(environment) {
  const env = environment === 'test' ? 'test' : 'live';
  const secret = `ark_${env}_${randomBytes(24).toString('hex')}`;
  return {
    secret,
    keyPrefix: secret.slice(0, 13),
    secretHash: sha256(secret),
  };
}

function publicKeyRow(row) {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    seat: row.seat,
    name: row.display_name,
    keyPrefix: row.key_prefix,
    scopes: JSON.parse(row.scopes),
    status: row.status,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    graceExpiresAt: row.grace_expires_at,
    revokedAt: row.revoked_at,
    lastUsedAt: row.last_used_at,
    rotatedToKeyId: row.rotated_to_key_id,
  };
}

export function listApiKeys(user) {
  requireOwner(user);
  const tenantId = tenantOf(user);
  const rows = db()
    .prepare('SELECT id, tenant_id, seat, display_name, key_prefix, scopes, status, created_at, expires_at, grace_expires_at, revoked_at, last_used_at, rotated_to_key_id FROM api_keys WHERE tenant_id=? ORDER BY created_at DESC LIMIT 200')
    .all(tenantId);
  return rows.map(publicKeyRow);
}

export function createApiKey(user, input = {}) {
  requireOwner(user);
  const tenantId = tenantOf(user);
  const name = typeof input.name === 'string' ? input.name.trim() : '';
  check(name.length >= 1 && name.length <= 128, 400, 'Informe um nome para a chave (1 a 128 caracteres).');
  const seat = typeof input.seat === 'string' ? input.seat.trim() : '';
  check(/^[A-Za-z0-9_-]{1,64}$/.test(seat), 400, 'Informe um identificador de assento válido (letras, números, hífen ou sublinhado).');
  const environment = input.environment === undefined || input.environment === '' ? 'live' : String(input.environment).trim();
  check(environment === 'live' || environment === 'test', 400, 'Ambiente inválido. Use live ou test.');

  const rawScopes = Array.isArray(input.scopes) ? input.scopes : ['verify:read'];
  check(rawScopes.length > 0, 400, 'Selecione pelo menos um escopo.');
  const scopes = [];
  for (const scope of rawScopes) {
    const clean = String(scope).trim();
    check(ALLOWED_SCOPES.has(clean), 400, `Escopo inválido: ${clean}.`);
    if (!scopes.includes(clean)) scopes.push(clean);
  }

  let expiresAt = null;
  if (input.expiresInDays !== undefined && input.expiresInDays !== null && input.expiresInDays !== '') {
    const days = Number(input.expiresInDays);
    check(Number.isInteger(days) && days >= 1 && days <= 3650, 400, 'Expiração deve estar entre 1 e 3650 dias.');
    expiresAt = new Date(Date.now() + days * 86400000).toISOString();
  }

  return transaction(() => {
    const id = randomUUID();
    const createdAt = new Date().toISOString();
    const { secret, keyPrefix, secretHash } = generateSecret(environment);
    db()
      .prepare('INSERT INTO api_keys(id,tenant_id,seat,display_name,key_prefix,secret_hash,scopes,status,created_at,expires_at) VALUES(?,?,?,?,?,?,?,\'active\',?,?)')
      .run(id, tenantId, seat, name, keyPrefix, secretHash, JSON.stringify(scopes), createdAt, expiresAt);
    appendEvent(user.id, 'api-key-created', `api-key:${id}`, { tenantId, seat, keyPrefix, scopes, expiresAt });
    const row = db().prepare('SELECT * FROM api_keys WHERE id=?').get(id);
    return { key: publicKeyRow(row), secret };
  });
}

export function rotateApiKey(user, id, input = {}) {
  requireOwner(user);
  const tenantId = tenantOf(user);
  const graceSeconds = input.graceSeconds === undefined ? DEFAULT_GRACE_SECONDS : Number(input.graceSeconds);
  check(Number.isInteger(graceSeconds) && graceSeconds >= 0 && graceSeconds <= MAX_GRACE_SECONDS, 400, 'Janela de carência inválida.');

  return transaction(() => {
    const existing = db().prepare('SELECT * FROM api_keys WHERE id=? AND tenant_id=?').get(id, tenantId);
    check(existing, 404, 'Chave de API não encontrada.');
    check(existing.status !== 'revoked', 409, 'Não é possível rotacionar uma chave revogada.');

    const env = existing.key_prefix.startsWith('ark_test_') ? 'test' : 'live';
    const newId = randomUUID();
    const now = Date.now();
    const createdAt = new Date(now).toISOString();
    const graceExpiresAt = new Date(now + graceSeconds * 1000).toISOString();
    const { secret, keyPrefix, secretHash } = generateSecret(env);

    db()
      .prepare('INSERT INTO api_keys(id,tenant_id,seat,display_name,key_prefix,secret_hash,scopes,status,created_at,expires_at) VALUES(?,?,?,?,?,?,?,\'active\',?,?)')
      .run(newId, tenantId, existing.seat, existing.display_name, keyPrefix, secretHash, existing.scopes, createdAt, existing.expires_at);
    db()
      .prepare('UPDATE api_keys SET status=\'rotating\', grace_expires_at=?, rotated_to_key_id=? WHERE id=? AND tenant_id=?')
      .run(graceExpiresAt, newId, id, tenantId);
    appendEvent(user.id, 'api-key-rotated', `api-key:${id}`, { tenantId, newKeyId: newId, keyPrefix, graceExpiresAt });
    const createdRow = db().prepare('SELECT * FROM api_keys WHERE id=?').get(newId);
    return { rotatedKeyId: id, graceExpiresAt, key: publicKeyRow(createdRow), secret };
  });
}

export function revokeApiKey(user, id) {
  requireOwner(user);
  const tenantId = tenantOf(user);
  return transaction(() => {
    const existing = db().prepare('SELECT id, key_prefix FROM api_keys WHERE id=? AND tenant_id=?').get(id, tenantId);
    check(existing, 404, 'Chave de API não encontrada.');
    const revokedAt = new Date().toISOString();
    db()
      .prepare('UPDATE api_keys SET status=\'revoked\', revoked_at=?, grace_expires_at=NULL WHERE id=? AND tenant_id=?')
      .run(revokedAt, id, tenantId);
    appendEvent(user.id, 'api-key-revoked', `api-key:${id}`, { tenantId, keyPrefix: existing.key_prefix });
    return { revoked: true, id };
  });
}

/**
 * Verifica uma chave de API bruta contra o hash armazenado no SQLite em tempo
 * constante, aplicando revogação, expiração e janela de carência da rotação.
 * Nunca retorna o valor bruto nem o hash da chave.
 *
 * @param {unknown} rawSecret
 * @param {{ now?: number; requiredScope?: string; updateLastUsed?: boolean }} [options]
 */
export function verifyApiKey(rawSecret, options = {}) {
  if (typeof rawSecret !== 'string' || !API_KEY_SECRET_RE.test(rawSecret)) {
    return { valid: false, reason: 'malformed', key: null };
  }
  const candidateHash = sha256(rawSecret);
  const row = db()
    .prepare('SELECT * FROM api_keys WHERE secret_hash=?')
    .get(candidateHash);
  if (!row || typeof row.secret_hash !== 'string') {
    return { valid: false, reason: 'not_found', key: null };
  }

  const expectedBuf = Buffer.from(row.secret_hash, 'utf8');
  const candidateBuf = Buffer.from(candidateHash, 'utf8');
  if (expectedBuf.length !== candidateBuf.length || !timingSafeEqual(expectedBuf, candidateBuf)) {
    return { valid: false, reason: 'not_found', key: null };
  }

  const nowMs = typeof options.now === 'number' && Number.isFinite(options.now) ? options.now : Date.now();
  if (row.status === 'revoked') {
    return { valid: false, reason: 'revoked', key: null };
  }
  if (row.expires_at && Date.parse(row.expires_at) <= nowMs) {
    return { valid: false, reason: 'expired', key: null };
  }
  if (row.status === 'rotating') {
    if (!row.grace_expires_at || Date.parse(row.grace_expires_at) <= nowMs) {
      return { valid: false, reason: 'grace_expired', key: null };
    }
  }

  const scopes = JSON.parse(row.scopes);
  if (options.requiredScope && !scopes.includes(options.requiredScope)) {
    return { valid: false, reason: 'insufficient_scope', key: null };
  }

  let latestRow = row;
  if (options.updateLastUsed !== false) {
    const usedAt = new Date(nowMs).toISOString();
    db().prepare('UPDATE api_keys SET last_used_at=? WHERE id=?').run(usedAt, row.id);
    latestRow = db().prepare('SELECT * FROM api_keys WHERE id=?').get(row.id);
  }

  return {
    valid: true,
    reason: row.status === 'rotating' ? 'grace_window' : 'active',
    key: publicKeyRow(latestRow),
  };
}

/**
 * Retorna apenas metadados não sensíveis sobre o estado do provedor de segredos.
 *
 * @param {{ env?: Record<string, string | undefined>; secretProvider?: any; fetchImpl?: typeof fetch }} [options]
 */
export function getApiKeySecretProviderStatus(options = {}) {
  try {
    const provider = options.secretProvider
      ? assertSecretProviderContract(options.secretProvider)
      : resolveSecretProvider(options.env ?? process.env, options);
    return provider.health();
  } catch {
    return {
      provider: 'infisical',
      enabled: true,
      ready: false,
      failClosed: true,
      environment: null,
      secretPath: null,
    };
  }
}

function resolveProviderForApiKey(options = {}) {
  return options.secretProvider
    ? assertSecretProviderContract(options.secretProvider)
    : resolveSecretProvider(options.env ?? process.env, options);
}

/**
 * Cria uma chave de API e sincroniza o segredo no provedor configurado em modo
 * fail-closed (revoga/remove a entrada local caso a persistência externa falhe).
 */
export async function createApiKeyWithSecretSync(user, input = {}, options = {}) {
  requireOwner(user);
  const provider = resolveProviderForApiKey(options);
  const created = createApiKey(user, input);

  if (!provider.enabled) {
    return {
      ...created,
      secretSync: {
        provider: provider.name,
        synced: false,
        secretName: null,
        secretPath: null,
        environment: null,
      },
    };
  }

  const environment = created.key.keyPrefix.startsWith('ark_test_') ? 'test' : 'live';
  const secretName = buildApiKeySecretName({
    tenantId: created.key.tenantId,
    seat: created.key.seat,
    environment,
  });

  try {
    const secretSync = await provider.setSecret(secretName, created.secret, {
      tenantId: created.key.tenantId,
      seat: created.key.seat,
      keyId: created.key.id,
      keyPrefix: created.key.keyPrefix,
    });
    return { ...created, secretSync };
  } catch (cause) {
    // Fail-closed: nunca manter uma chave ativa local se a persistência no cofre falhou.
    transaction(() => {
      const revokedAt = new Date().toISOString();
      db()
        .prepare("UPDATE api_keys SET status='revoked', revoked_at=?, grace_expires_at=NULL WHERE id=? AND tenant_id=?")
        .run(revokedAt, created.key.id, created.key.tenantId);
      appendEvent(user.id, 'api-key-sync-rollback', `api-key:${created.key.id}`, {
        tenantId: created.key.tenantId,
        keyPrefix: created.key.keyPrefix,
        provider: provider.name,
      });
    });
    if (cause instanceof SecretProviderError) throw cause;
    throw new SecretProviderError(
      'FAIL_CLOSED: não foi possível sincronizar a nova chave de API com o provedor de segredos.',
      {
        code: 'SECRET_PROVIDER_SYNC_FAILED',
        status: 503,
        sensitiveValues: [created.secret],
      },
    );
  }
}

/**
 * Rotaciona uma chave de API com janela de carência ou expiração imediata e
 * sincroniza o novo segredo no provedor configurado em modo fail-closed.
 */
export async function rotateApiKeyWithSecretSync(user, id, input = {}, options = {}) {
  requireOwner(user);
  const provider = resolveProviderForApiKey(options);
  const rotated = rotateApiKey(user, id, input);

  if (!provider.enabled) {
    return {
      ...rotated,
      secretSync: {
        provider: provider.name,
        synced: false,
        secretName: null,
        secretPath: null,
        environment: null,
      },
    };
  }

  const environment = rotated.key.keyPrefix.startsWith('ark_test_') ? 'test' : 'live';
  const secretName = buildApiKeySecretName({
    tenantId: rotated.key.tenantId,
    seat: rotated.key.seat,
    environment,
  });

  try {
    const secretSync = await provider.rotateSecret(secretName, rotated.secret, {
      tenantId: rotated.key.tenantId,
      seat: rotated.key.seat,
      keyId: rotated.key.id,
      keyPrefix: rotated.key.keyPrefix,
    });
    return { ...rotated, secretSync };
  } catch (cause) {
    // Fail-closed: compensa a rotação local se o cofre externo falhar.
    transaction(() => {
      const revokedAt = new Date().toISOString();
      db()
        .prepare("UPDATE api_keys SET status='revoked', revoked_at=?, grace_expires_at=NULL WHERE id=? AND tenant_id=?")
        .run(revokedAt, rotated.key.id, rotated.key.tenantId);
      db()
        .prepare("UPDATE api_keys SET status='active', grace_expires_at=NULL, rotated_to_key_id=NULL WHERE id=? AND tenant_id=?")
        .run(id, rotated.key.tenantId);
      appendEvent(user.id, 'api-key-rotate-sync-rollback', `api-key:${id}`, {
        tenantId: rotated.key.tenantId,
        failedKeyId: rotated.key.id,
        provider: provider.name,
      });
    });
    if (cause instanceof SecretProviderError) throw cause;
    throw new SecretProviderError(
      'FAIL_CLOSED: não foi possível sincronizar a rotação da chave de API com o provedor de segredos.',
      {
        code: 'SECRET_PROVIDER_SYNC_FAILED',
        status: 503,
        sensitiveValues: [rotated.secret],
      },
    );
  }
}

/**
 * Revoga uma chave de API e remove o segredo do provedor externo quando a chave
 * não foi substituída por uma rotação ativa posterior.
 */
export async function revokeApiKeyWithSecretSync(user, id, options = {}) {
  requireOwner(user);
  const provider = resolveProviderForApiKey(options);
  const tenantId = tenantOf(user);
  const existing = db()
    .prepare('SELECT id, tenant_id, seat, key_prefix, rotated_to_key_id FROM api_keys WHERE id=? AND tenant_id=?')
    .get(id, tenantId);
  check(existing, 404, 'Chave de API não encontrada.');

  let secretSync = {
    provider: provider.name,
    synced: false,
    secretName: null,
    secretPath: null,
    environment: null,
  };

  if (provider.enabled && !existing.rotated_to_key_id) {
    const environment = existing.key_prefix.startsWith('ark_test_') ? 'test' : 'live';
    const secretName = buildApiKeySecretName({
      tenantId: existing.tenant_id,
      seat: existing.seat,
      environment,
    });
    secretSync = await provider.deleteSecret(secretName);
  }

  const revoked = revokeApiKey(user, id);
  return { ...revoked, secretSync };
}
