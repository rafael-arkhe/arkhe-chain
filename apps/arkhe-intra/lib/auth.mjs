import { readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes, scrypt, scryptSync, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';
import { local } from './paths.mjs';
import { cloneAccount, indexOwners, initialRoleHistory, replayAccountLifecycle } from './account-state.mjs';
import { db } from './store.mjs';
import { verifySignature } from './crypto.mjs';

const scryptAsync = promisify(scrypt);
const hash = value => createHash('sha256').update(value).digest('hex');
const accountCache = new WeakMap();
const lastSweepByConnection = new WeakMap();

function sameFileStat(a, b) {
  return a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs && a.size === b.size && a.ino === b.ino;
}

function indexByEmail(byId) {
  const byEmail = new Map();
  for (const user of byId.values()) {
    const email = user.email.toLowerCase();
    if (!byEmail.has(email)) byEmail.set(email, user);
  }
  return byEmail;
}

function loadAccountSnapshot() {
  const connection = db();
  const accountsPath = join(local, 'accounts.json');
  const fileStat = statSync(accountsPath, { bigint: true });
  const enrollmentVersion = connection.prepare('SELECT version FROM account_state_meta WHERE id = 1').get()?.version ?? 0;
  const lifecycle = connection.prepare('SELECT COUNT(*) AS count, COALESCE(MAX(seq), 0) AS maxSeq FROM account_lifecycle').get();
  const cached = accountCache.get(connection);
  const baseMatches = Boolean(cached && sameFileStat(cached.fileStat, fileStat) && cached.enrollmentVersion === enrollmentVersion);

  if (baseMatches) {
    if (lifecycle.count === cached.lifecycleCount && lifecycle.maxSeq === cached.lifecycleSeq) {
      return cached;
    }
    if (lifecycle.count > cached.lifecycleCount && lifecycle.maxSeq > cached.lifecycleSeq) {
      const deltaRows = connection.prepare('SELECT * FROM account_lifecycle WHERE seq > ? ORDER BY seq').all(cached.lifecycleSeq);
      if (deltaRows.length === lifecycle.count - cached.lifecycleCount) {
        try {
          const replayed = replayAccountLifecycle(cached.byId, cached.owners, deltaRows);
          const next = {
            fileStat,
            enrollmentVersion,
            lifecycleCount: lifecycle.count,
            lifecycleSeq: replayed.lastSeq,
            owners: cached.owners,
            byId: replayed.accounts,
            byEmail: indexByEmail(replayed.accounts),
          };
          if (!connection.isTransaction) accountCache.set(connection, next);
          return next;
        } catch (error) {
          if (!connection.isTransaction) accountCache.delete(connection);
          throw error;
        }
      }
    }
    if (!connection.isTransaction) accountCache.delete(connection);
  } else if (cached && !connection.isTransaction) {
    accountCache.delete(connection);
  }

  try {
    const bootstrap = JSON.parse(readFileSync(accountsPath, 'utf8'));
    const owners = indexOwners(bootstrap);
    const enrolled = connection.prepare("SELECT a.value,r.approval_statement,r.approval_signature,r.reviewed_at,r.reviewed_by FROM enrolled_accounts a JOIN credential_requests r ON r.id=a.id WHERE r.status='approved'").all().map(row => {
      const account = JSON.parse(row.value), statement = JSON.parse(row.approval_statement);
      const authority = owners.get(statement.actorId);
      const valid = authority && statement.domain === 'arkhe-intra/credential-approval/v1' && ['author', 'reviewer'].includes(account.role)
        && statement.requestId === account.id && ['name', 'email', 'role', 'publicKey'].every(key => statement[key] === account[key])
        && statement.accessCommitment === hash(account.salt + ':' + account.passwordHash)
        && verifySignature(row.approval_statement, row.approval_signature, authority.publicKey);
      if (!valid) throw new Error('Invalid credential approval evidence.');
      return { ...account, createdAt: row.reviewed_at || null, approvedBy: row.reviewed_by || statement.actorId || null };
    });
    const base = [...bootstrap, ...enrolled];
    const initial = new Map(base.map(user => [user.id, { ...user, revision: 0, revoked: false, keyHistory: [], roleHistory: initialRoleHistory(user) }]));
    const rows = connection.prepare('SELECT * FROM account_lifecycle ORDER BY seq').all();
    const replayed = replayAccountLifecycle(initial, owners, rows);
    const snapshot = {
      fileStat,
      enrollmentVersion,
      lifecycleCount: rows.length,
      lifecycleSeq: replayed.lastSeq,
      owners,
      byId: replayed.accounts,
      byEmail: indexByEmail(replayed.accounts),
    };
    if (!connection.isTransaction) accountCache.set(connection, snapshot);
    return snapshot;
  } catch (error) {
    if (!connection.isTransaction) accountCache.delete(connection);
    throw error;
  }
}

export const AUTH_SWEEP_INTERVAL_MS = 60_000;

function maybeSweepExpired(connection, table, now) {
  let state = lastSweepByConnection.get(connection);
  if (!state) {
    state = { loginAttemptsAt: 0, sessionsAt: 0 };
    lastSweepByConnection.set(connection, state);
  }
  if (table === 'login_attempts') {
    if (state.loginAttemptsAt !== 0 && now >= state.loginAttemptsAt && now - state.loginAttemptsAt < AUTH_SWEEP_INTERVAL_MS) {
      return false;
    }
    state.loginAttemptsAt = now;
    connection.prepare('DELETE FROM login_attempts WHERE until_ms <= ?').run(now);
    return true;
  }
  if (state.sessionsAt !== 0 && now >= state.sessionsAt && now - state.sessionsAt < AUTH_SWEEP_INTERVAL_MS) {
    return false;
  }
  state.sessionsAt = now;
  connection.prepare('DELETE FROM sessions WHERE expires <= ?').run(now);
  return true;
}

function prepareLoginAttempt(email) {
  const connection = db();
  const now = Date.now();
  const normalizedEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';
  const subject = hash('login:' + normalizedEmail);
  maybeSweepExpired(connection, 'login_attempts', now);
  const attempts = connection.prepare('SELECT * FROM login_attempts WHERE subject=?').get(subject);
  if (attempts && attempts.until_ms > now && attempts.count >= 10) {
    throw Object.assign(new Error('Muitas tentativas. Aguarde 15 minutos.'), { status: 429 });
  }
  const user = loadAccountSnapshot().byEmail.get(normalizedEmail);
  return { connection, subject, attempts, user };
}

function finalizeLoginAttempt({ connection, subject, attempts, user }, actual) {
  const expected = user ? Buffer.from(user.passwordHash, 'hex') : Buffer.alloc(64);
  if (!user || user.revoked || !timingSafeEqual(actual, expected)) {
    const now = Date.now();
    const latestAttempts = connection.prepare('SELECT * FROM login_attempts WHERE subject=?').get(subject) ?? attempts;
    const count = latestAttempts && latestAttempts.until_ms > now ? latestAttempts.count + 1 : 1;
    connection.prepare('INSERT OR REPLACE INTO login_attempts VALUES(?,?,?)').run(subject, count, now + 900000);
    throw Object.assign(new Error('E-mail ou senha inválidos.'), { status: 401 });
  }
  const now = Date.now();
  connection.prepare('DELETE FROM login_attempts WHERE subject=?').run(subject);
  maybeSweepExpired(connection, 'sessions', now);
  const token = randomBytes(32).toString('hex');
  connection.prepare('INSERT INTO sessions VALUES(?,?,?)').run(hash(token), user.id, now + 28800000);
  return { token, user: publicUser(user) };
}

export function accounts() {
  return [...loadAccountSnapshot().byId.values()].map(cloneAccount);
}
export function login(email, password) {
  const state = prepareLoginAttempt(email);
  const actual = scryptSync(typeof password === 'string' ? password : '', state.user?.salt || 'invalid-account', 64);
  return finalizeLoginAttempt(state, actual);
}
/**
 * Autentica credenciais de forma assíncrona no threadpool da libuv (`scrypt`),
 * preservando o contrato `{ token, user }` e erros `{ status: 401 | 429 }` de `login()`.
 *
 * @param {string} email
 * @param {string} password
 * @returns {Promise<{ token: string, user: ReturnType<typeof publicUser> }>}
 */
export async function loginAsync(email, password) {
  const state = prepareLoginAttempt(email);
  const actual = /** @type {Buffer} */ (
    await scryptAsync(typeof password === 'string' ? password : '', state.user?.salt || 'invalid-account', 64)
  );
  return finalizeLoginAttempt(state, actual);
}
export function publicUser(user) { return { id: user.id, name: user.name, email: user.email, role: user.role, publicKey: user.publicKey }; }
export function session(token) {
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;
  const row = db().prepare('SELECT user_id FROM sessions WHERE hash=? AND expires>?').get(hash(token), Date.now());
  if (!row) return null;
  const user = loadAccountSnapshot().byId.get(row.user_id);
  return user && !user.revoked ? publicUser(user) : null;
}
export function logout(token) { if (token) db().prepare('DELETE FROM sessions WHERE hash=?').run(hash(token)); }
