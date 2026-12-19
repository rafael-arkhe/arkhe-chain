import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { appendEvent, db, transaction } from './store.mjs';

const ALLOWED_SCOPES = new Set(['verify:read', 'billing:read', 'billing:manage', 'keys:manage']);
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
