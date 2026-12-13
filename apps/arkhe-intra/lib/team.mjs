import { randomBytes, randomUUID, createHash } from 'node:crypto';
import { accounts, publicUser } from './auth.mjs';
import { initialRoleHistory } from './account-state.mjs';
import { accountChallenge, executeAccountAction } from './account-management.mjs';
import { keyFingerprint } from './credentials.mjs';
import { db, transaction, appendEvent } from './store.mjs';

const sha256 = value => createHash('sha256').update(value).digest('hex');
const check = (condition, status, message) => {
  if (!condition) throw Object.assign(new Error(message), { status });
};
const owner = user => check(user?.role === 'owner', 403, 'Esta ação exige o papel de governança.');

function rateLimit(subject, max = 60, windowMs = 900000) {
  const now = Date.now();
  const row = db().prepare('SELECT * FROM login_attempts WHERE subject=?').get(subject);
  check(!(row && row.until_ms > now && row.count >= max), 429, 'Muitas operações administrativas em sequência. Aguarde alguns minutos.');
  const count = row && row.until_ms > now ? row.count + 1 : 1;
  db().prepare('INSERT OR REPLACE INTO login_attempts VALUES(?,?,?)').run(subject, count, now + windowMs);
}

function parsePositiveInt(raw, fallback, min, max, label) {
  if (raw === null || raw === undefined || raw === '') return fallback;
  check(/^\d+$/.test(String(raw)), 400, `Parâmetro ${label} inválido.`);
  const value = Number(raw);
  check(value >= min && value <= max, 400, `Parâmetro ${label} fora do intervalo permitido.`);
  return value;
}

function normalizeEmail(value) {
  if (typeof value !== 'string' || value.length > 254) return null;
  const email = value.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return null;
  return email;
}

export function listTeamMembers(user, searchParams = new URLSearchParams()) {
  owner(user);
  const q = (searchParams.get('q') || '').trim().toLowerCase();
  const role = (searchParams.get('role') || 'all').trim().toLowerCase();
  const status = (searchParams.get('status') || 'all').trim().toLowerCase();
  check(['all', 'owner', 'author', 'reviewer'].includes(role), 400, 'Filtro de papel inválido.');
  check(['all', 'active', 'revoked'].includes(status), 400, 'Filtro de status inválido.');
  const page = parsePositiveInt(searchParams.get('page'), 1, 1, 10000, 'page');
  const pageSize = parsePositiveInt(searchParams.get('pageSize'), 20, 1, 100, 'pageSize');

  const allAccounts = accounts();
  const actorNames = new Map(allAccounts.map(account => [account.id, account.name]));
  const now = Date.now();
  const pendingInvitations = db().prepare("SELECT COUNT(*) AS count FROM credential_invitations WHERE status='pending' AND consumed_at IS NULL AND expires_at > ?").get(now).count;
  const pendingActivations = db().prepare("SELECT COUNT(*) AS count FROM credential_requests WHERE status='pending'").get().count;
  const recoveryRequests = db().prepare("SELECT id, target_id AS targetId, revision, public_key AS publicKey, status FROM account_recovery_requests WHERE status='pending'").all().map(row => ({
    ...row,
    fingerprint: keyFingerprint(row.publicKey),
  }));

  const enriched = allAccounts.map(account => {
    const fingerprint = keyFingerprint(account.publicKey);
    const memberStatus = account.revoked ? 'revoked' : 'active';
    const roleHistory = initialRoleHistory(account).map(entry => ({
      role: entry.role,
      previousRole: entry.previousRole ?? null,
      validFrom: entry.validFrom ?? null,
      validUntil: entry.validUntil ?? null,
      actorId: entry.actorId ?? null,
      actorName: entry.actorId ? (actorNames.get(entry.actorId) || entry.actorId) : null,
      revision: entry.revision ?? 0,
    }));
    const keyHistory = (account.keyHistory || []).map(entry => ({
      publicKey: entry.publicKey,
      fingerprint: keyFingerprint(entry.publicKey),
      status: entry.status,
    }));
    return {
      ...publicUser(account),
      revision: account.revision,
      status: memberStatus,
      fingerprint,
      keyHistory,
      roleHistory,
    };
  });

  const filtered = enriched.filter(member => {
    if (role !== 'all' && member.role !== role) return false;
    if (status !== 'all' && member.status !== status) return false;
    if (q) {
      const hay = `${member.name} ${member.email} ${member.fingerprint}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const total = filtered.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(page, totalPages);
  const start = (safePage - 1) * pageSize;

  return {
    members: filtered.slice(start, start + pageSize),
    total,
    page: safePage,
    pageSize,
    totalPages,
    counts: {
      total: enriched.length,
      active: enriched.filter(m => m.status === 'active').length,
      revoked: enriched.filter(m => m.status === 'revoked').length,
      nonOwner: enriched.filter(m => m.role !== 'owner').length,
      pendingInvitations,
      pendingActivations,
      pendingRecoveries: recoveryRequests.length,
    },
    recoveryRequests,
  };
}

export function listTeamInvitations(user, searchParams = new URLSearchParams()) {
  owner(user);
  const q = (searchParams.get('q') || '').trim().toLowerCase();
  const status = (searchParams.get('status') || 'all').trim().toLowerCase();
  const role = (searchParams.get('role') || 'all').trim().toLowerCase();
  check(['all', 'pending', 'consumed', 'revoked', 'expired'].includes(status), 400, 'Filtro de status inválido.');
  check(['all', 'author', 'reviewer'].includes(role), 400, 'Filtro de papel inválido.');
  const page = parsePositiveInt(searchParams.get('page'), 1, 1, 10000, 'page');
  const pageSize = parsePositiveInt(searchParams.get('pageSize'), 20, 1, 100, 'pageSize');

  const actorNames = new Map(accounts().map(account => [account.id, account.name]));
  const now = Date.now();
  const rows = db().prepare(`
    SELECT id, email, role, status, created_by AS createdBy, created_at AS createdAt,
           expires_at AS expiresAt, consumed_at AS consumedAt, revoked_at AS revokedAt, revoked_by AS revokedBy
    FROM credential_invitations
    ORDER BY created_at DESC
  `).all().map(row => {
    const effectiveStatus = row.status === 'pending' && row.expiresAt <= now ? 'expired' : row.status;
    return {
      ...row,
      status: effectiveStatus,
      expiresAtIso: row.expiresAt > 0 ? new Date(row.expiresAt).toISOString() : null,
      createdByName: actorNames.get(row.createdBy) || row.createdBy,
      revokedByName: row.revokedBy ? (actorNames.get(row.revokedBy) || row.revokedBy) : null,
    };
  });

  const filtered = rows.filter(row => {
    if (status !== 'all' && row.status !== status) return false;
    if (role !== 'all' && row.role !== role) return false;
    if (q && !row.email.toLowerCase().includes(q)) return false;
    return true;
  });

  const total = filtered.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(page, totalPages);
  const start = (safePage - 1) * pageSize;

  return {
    invitations: filtered.slice(start, start + pageSize),
    total,
    page: safePage,
    pageSize,
    totalPages,
  };
}

export function createBatchInvitations(user, input) {
  owner(user);
  rateLimit('team-batch-invite:' + user.id, 30);
  check(Array.isArray(input?.items) && input.items.length >= 1 && input.items.length <= 50, 400, 'Informe entre 1 e 50 convites por lote.');

  const existingEmails = new Set(accounts().map(account => account.email.toLowerCase()));
  const seen = new Set();
  const validItems = [];
  const errors = [];

  for (const rawItem of input.items) {
    const rawEmail = typeof rawItem?.email === 'string' ? rawItem.email.trim() : '';
    const email = normalizeEmail(rawEmail);
    const role = rawItem?.role;
    if (!email) {
      errors.push({ email: rawEmail, role: role || '', error: 'E-mail inválido.' });
      continue;
    }
    if (!['author', 'reviewer'].includes(role)) {
      errors.push({ email, role: String(role || ''), error: 'Convites podem conceder somente autoria ou revisão.' });
      continue;
    }
    if (seen.has(email)) {
      errors.push({ email, role, error: 'E-mail duplicado no mesmo lote.' });
      continue;
    }
    seen.add(email);
    if (existingEmails.has(email)) {
      errors.push({ email, role, error: 'Já existe uma credencial para este e-mail.' });
      continue;
    }
    validItems.push({ email, role });
  }

  if (validItems.length === 0) {
    const conflictOnly = errors.every(err => err.error.includes('Já existe'));
    throw Object.assign(new Error(errors[0]?.error || 'Nenhum convite válido informado.'), {
      status: conflictOnly ? 409 : 400,
    });
  }

  const issued = transaction(() => {
    const results = [];
    const createdAt = new Date().toISOString();
    const expiresAt = Date.now() + 48 * 3600000;
    const checkPending = db().prepare("SELECT id FROM credential_requests WHERE status='pending' AND email=?");
    const revokeOld = db().prepare("UPDATE credential_invitations SET expires_at=0, status='revoked', revoked_at=?, revoked_by=? WHERE email=? AND consumed_at IS NULL AND status='pending'");
    const insertInvite = db().prepare("INSERT INTO credential_invitations(id,token_hash,email,role,challenge,created_by,created_at,expires_at,status) VALUES(?,?,?,?,?,?,?,?,'pending')");

    for (const item of validItems) {
      if (checkPending.get(item.email)) {
        errors.push({ email: item.email, role: item.role, error: 'Já existe uma solicitação pendente para este e-mail.' });
        continue;
      }
      const token = randomBytes(32).toString('base64url');
      const id = randomUUID();
      revokeOld.run(createdAt, user.id, item.email);
      insertInvite.run(id, sha256(token), item.email, item.role, randomBytes(32).toString('base64url'), user.id, createdAt, expiresAt);
      appendEvent(user.id, 'credential-invited', 'credential:' + id, { email: item.email, role: item.role, expiresAt, batch: true });
      results.push({ id, token, email: item.email, role: item.role, status: 'pending', expiresAt: new Date(expiresAt).toISOString() });
    }
    return results;
  });

  if (issued.length === 0) {
    throw Object.assign(new Error(errors[0]?.error || 'Nenhum convite pôde ser emitido.'), { status: 409 });
  }

  return { issued, errors };
}

export function revokeInvitation(user, id) {
  owner(user);
  rateLimit('team-revoke-invite:' + user.id, 60);
  check(typeof id === 'string' && /^[a-f0-9-]{36}$/.test(id), 400, 'Identificador de convite inválido.');

  return transaction(() => {
    const row = db().prepare('SELECT * FROM credential_invitations WHERE id=?').get(id);
    check(row, 404, 'Convite não encontrado.');
    check(!row.consumed_at && row.status !== 'consumed', 409, 'Este convite já foi utilizado e não pode ser revogado.');
    check(row.status !== 'revoked', 409, 'Este convite já foi revogado.');
    const revokedAt = new Date().toISOString();
    db().prepare("UPDATE credential_invitations SET status='revoked', revoked_at=?, revoked_by=?, expires_at=0 WHERE id=?")
      .run(revokedAt, user.id, id);
    appendEvent(user.id, 'credential-invitation-revoked', 'credential:' + id, {
      email: row.email,
      role: row.role,
      revokedAt,
      revokedBy: user.id,
    });
    return { id: row.id, email: row.email, role: row.role, status: 'revoked', revokedAt, revokedBy: user.id };
  });
}

export function roleChangeChallenge(user, id, input) {
  owner(user);
  rateLimit('team-role-change:' + user.id, 60);
  return accountChallenge(user, id, { action: 'change-role', role: input?.role });
}

export function executeRoleChange(user, id, input) {
  owner(user);
  rateLimit('team-role-change:' + user.id, 60);
  const action = db().prepare('SELECT action FROM account_actions WHERE id=?').get(input?.challengeId || '');
  check(action && action.action === 'change-role', 409, 'Desafio de alteração de papel inválido ou expirado.');
  return executeAccountAction(user, id, { challengeId: input.challengeId, signature: input.signature });
}
