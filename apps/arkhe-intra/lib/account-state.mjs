import { createHash } from 'node:crypto';
import { db } from './store.mjs';
import { verifySignature } from './crypto.mjs';
export const stateHash = value => createHash('sha256').update(value).digest('hex');
export function cloneAccount(user) {
  return {
    ...user,
    keyHistory: (user.keyHistory || []).map(entry => ({ ...entry })),
    roleHistory: (user.roleHistory || []).map(entry => ({ ...entry })),
  };
}
export function indexOwners(users) {
  const owners = new Map();
  for (const user of users) {
    if (user.role === 'owner' && !owners.has(user.id)) owners.set(user.id, user);
  }
  return owners;
}
export function replayAccountLifecycle(accountMap, owners, rows) {
  const result = new Map();
  for (const [id, user] of accountMap) result.set(id, cloneAccount(user));
  let lastSeq = 0;
  for (const row of rows) {
    const user = result.get(row.account_id), value = JSON.parse(row.payload), statement = JSON.parse(row.statement);
    const owner = owners.get(statement.actorId);
    if (!user || user.role === 'owner' || !owner || statement.domain !== 'arkhe-intra/account-action/v1' || statement.targetId !== user.id || statement.revision !== user.revision || row.revision !== user.revision + 1 || statement.stateCommitment !== stateHash(row.payload) || !verifySignature(row.statement, row.signature, owner.publicKey)) throw Error('Invalid account lifecycle evidence');
    if (value.action === 'revoke' && statement.action === 'revoke') user.revoked = true;
    else if (value.action === 'change-role' && statement.action === 'change-role' && !user.revoked && ['author', 'reviewer'].includes(value.role) && value.role !== user.role) {
      user.roleHistory.push({ role: user.role, publicKey: user.publicKey, status: 'historical-role' });
      user.role = value.role;
    } else if (value.action === 'recover' && statement.action === 'approve-recovery' && typeof value.publicKey === 'string' && /^[a-f0-9]{32}$/.test(value.salt) && /^[a-f0-9]{128}$/.test(value.passwordHash)) {
      if (user.publicKey !== value.publicKey) user.keyHistory.push({ publicKey: user.publicKey, status: user.revoked ? 'revoked' : 'retired' });
      Object.assign(user, { publicKey: value.publicKey, salt: value.salt, passwordHash: value.passwordHash, revoked: false });
    } else throw Error('Unsupported account lifecycle action');
    user.revision = row.revision;
    if (typeof row.seq === 'number') lastSeq = row.seq;
  }
  return { accounts: result, lastSeq };
}
export function applyAccountState(base) {
  const owners = indexOwners(base);
  const initial = new Map(base.map(user => [user.id, { ...user, revision: 0, revoked: false, keyHistory: [], roleHistory: [] }]));
  const rows = db().prepare('SELECT * FROM account_lifecycle ORDER BY seq').all();
  return [...replayAccountLifecycle(initial, owners, rows).accounts.values()];
}
export function trustAccounts(users) {
  return users.flatMap(user => [
    { id: user.id, role: user.role, publicKey: user.publicKey, status: user.revoked ? 'revoked' : 'active' },
    ...(user.keyHistory || []).map(key => ({ id: user.id, role: user.role, ...key })),
    ...(user.roleHistory || []).map(entry => ({
      id: user.id,
      role: entry.role,
      publicKey: entry.publicKey,
      status: user.revoked && entry.publicKey === user.publicKey ? 'revoked' : entry.status,
    })),
  ]);
}
