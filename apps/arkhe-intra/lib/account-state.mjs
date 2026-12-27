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
export function initialRoleHistory(user) {
  if (Array.isArray(user.roleHistory) && user.roleHistory.length > 0) {
    return user.roleHistory.map(entry => ({ ...entry }));
  }
  return [{
    role: user.role,
    previousRole: null,
    validFrom: user.createdAt || null,
    validUntil: null,
    actorId: user.approvedBy || null,
    revision: 0,
  }];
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
    else if (value.action === 'recover' && statement.action === 'approve-recovery' && typeof value.publicKey === 'string' && /^[a-f0-9]{32}$/.test(value.salt) && /^[a-f0-9]{128}$/.test(value.passwordHash)) {
      if (user.publicKey !== value.publicKey) user.keyHistory.push({ publicKey: user.publicKey, status: user.revoked ? 'revoked' : 'retired' });
      Object.assign(user, { publicKey: value.publicKey, salt: value.salt, passwordHash: value.passwordHash, revoked: false });
    } else if (value.action === 'change-role' && statement.action === 'change-role' && ['author', 'reviewer'].includes(value.role) && typeof value.effectiveAt === 'string') {
      if (!Array.isArray(user.roleHistory) || user.roleHistory.length === 0) {
        user.roleHistory = initialRoleHistory(user);
      }
      const currentGrant = user.roleHistory[user.roleHistory.length - 1];
      if (currentGrant && currentGrant.validUntil == null) {
        currentGrant.validUntil = value.effectiveAt;
      }
      user.roleHistory.push({
        role: value.role,
        previousRole: user.role,
        validFrom: value.effectiveAt,
        validUntil: null,
        actorId: statement.actorId,
        revision: row.revision,
      });
      user.role = value.role;
    } else throw Error('Unsupported account lifecycle action');
    user.revision = row.revision;
    if (typeof row.seq === 'number') lastSeq = row.seq;
  }
  return { accounts: result, lastSeq };
}
export function applyAccountState(base) {
  const owners = indexOwners(base);
  const initial = new Map(base.map(user => [user.id, { ...user, revision: 0, revoked: false, keyHistory: [], roleHistory: initialRoleHistory(user) }]));
  const rows = db().prepare('SELECT * FROM account_lifecycle ORDER BY seq').all();
  return [...replayAccountLifecycle(initial, owners, rows).accounts.values()];
}
export function trustAccounts(users) {
  return users.flatMap(user=>[{id:user.id,role:user.role,publicKey:user.publicKey,status:user.revoked?'revoked':'active'},...(user.keyHistory||[]).map(key=>({id:user.id,role:user.role,...key}))]);
}
export function trustAccountsV2(users) {
  return users.flatMap(user => {
    const roleGrants = initialRoleHistory(user).map(({ role, validFrom, validUntil }) => ({
      role,
      validFrom: validFrom ?? null,
      validUntil: validUntil ?? null,
    }));
    return [
      { id: user.id, role: user.role, publicKey: user.publicKey, status: user.revoked ? 'revoked' : 'active', roleGrants },
      ...(user.keyHistory || []).map(key => ({ id: user.id, role: user.role, ...key, roleGrants })),
    ];
  });
}
export {
  DEFAULT_ACCOUNT_DIRECTORY_FILTERS,
  parseAccountDirectoryFilters,
  serializeAccountDirectoryFilters,
  filterDirectoryAccounts,
  indexRecoveryRequestsByAccount,
} from './account-directory-filters.mjs';
