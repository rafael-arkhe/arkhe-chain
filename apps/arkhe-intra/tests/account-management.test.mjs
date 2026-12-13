import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {execFileSync} from 'node:child_process';
import {sign,generateKeyPairSync} from 'node:crypto';
process.env.ARKHE_INTRA_DATA_DIR=mkdtempSync(join(tmpdir(),'arkhe-lifecycle-'));
execFileSync(process.execPath,[fileURLToPath(new URL('../scripts/setup.mjs',import.meta.url))],{env:process.env,stdio:'pipe'});
const {login,session,accounts}=await import('../lib/auth.mjs');
const {accountOverview,accountChallenge,executeAccountAction,inspectRecovery,submitRecovery,recoveryPossession}=await import('../lib/account-management.mjs');
const {exportTrust}=await import('../lib/credentials.mjs');
const {createDocument,challenge,transition,exportDocument}=await import('../lib/documents.mjs');
const {verifyBundle}=await import('../public/offline/verify.mjs');
const {digest}=await import('../lib/crypto.mjs');
const {db}=await import('../lib/store.mjs');
const credentials=JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR,'credentials.json')));
const credential=role=>credentials.find(row=>row.email===role+'@arkhe.local');
const ownerKey=readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR,'owner.private.pem'));
const authorKey=readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR,'author.private.pem'));
const owner=login(credential('owner').email,credential('owner').password).user;
function action(target,kind,extra={}) {
 const c=accountChallenge(owner,target,{action:kind,...extra});
 return {c,result:executeAccountAction(owner,target,{challengeId:c.id,signature:sign(null,Buffer.from(c.statement),ownerKey).toString('base64')})};
}
test('signed revocation and recovery preserve account identity and mathematical historical signatures',async()=>{
 const original=login(credential('author').email,credential('author').password);
 const doc=createDocument(original.user,{title:'Historic',department:'Synthetic',body:'Immutable signed content'});
 const signed=challenge(original.user,doc.id,'submit');transition(original.user,doc.id,{action:'submit',digest:doc.digest,revision:doc.revision,signature:sign(null,Buffer.from(signed.statement),authorKey).toString('base64')});
 assert.throws(()=>accountChallenge(original.user,'author',{action:'revoke'}),error=>error.status===403);
 assert.throws(()=>accountChallenge(owner,'owner',{action:'revoke'}),error=>error.status===403);
 const revoked=action('author','revoke');assert.equal(revoked.result.status,'revoked');
 assert.equal(session(original.token),null);assert.throws(()=>login(credential('author').email,credential('author').password));
 assert.throws(()=>executeAccountAction(owner,'author',{challengeId:revoked.c.id,signature:'bad'}));
 const issued=action('author','issue-recovery').result;
 assert.equal(db().prepare('SELECT token_hash FROM account_recovery_grants').get().token_hash.includes(issued.token),false);
 const inspected=inspectRecovery({token:issued.token}),keys=generateKeyPairSync('ed25519'),publicKey=keys.publicKey.export({type:'spki',format:'pem'});
 const row={id:inspected.grantId,target_id:inspected.targetId,revision:inspected.revision,challenge:inspected.challenge};
 const input={token:issued.token,password:'New synthetic recovery password!',publicKey,signature:sign(null,Buffer.from(recoveryPossession(row,publicKey)),keys.privateKey).toString('base64')};
 const pending=submitRecovery(input);assert.equal(pending.status,'pending');assert.throws(()=>submitRecovery(input));
 assert.throws(()=>login(credential('author').email,input.password));
 assert.equal(action('author','approve-recovery',{requestId:pending.id}).result.status,'active');
 const recovered=login(credential('author').email,input.password);assert.equal(recovered.user.id,'author');assert.equal(recovered.user.publicKey,publicKey);
 assert.throws(()=>login(credential('author').email,credential('author').password));
 assert.equal(accounts().find(user=>user.id==='author').keyHistory[0].publicKey,original.user.publicKey);
 const verified=await verifyBundle(exportDocument(doc.id),exportTrust(owner),{blake3_hex:digest});
 assert.equal(verified.details[0].valid,true);assert.equal(verified.details[0].keyStatus,'revoked');assert.equal(verified.signatures,'INCONCLUSIVE');
 assert.throws(()=>db().exec('DELETE FROM account_lifecycle'),/append only/);
});
test('stale grants and missing signatures do not alter a different account revision',()=>{
 const next=action('reviewer','issue-recovery').result;
 action('reviewer','revoke');assert.throws(()=>inspectRecovery({token:next.token}),error=>error.status===409);
 const c=accountChallenge(owner,'reviewer',{action:'issue-recovery'});
 assert.throws(()=>executeAccountAction(owner,'reviewer',{challengeId:c.id,signature:'AA=='}),error=>error.status===422);
});
test('signed change-role reassigns author to reviewer, ends sessions, includes fingerprints, and preserves historical offline verification',async()=>{
 const overview=accountOverview(owner);
 assert.equal(overview.accounts.every(item=>typeof item.fingerprint==='string'&&item.fingerprint.length===64),true);
 const activeAuthor=login(credential('author').email,'New synthetic recovery password!');
 assert.equal(activeAuthor.user.role,'author');
 // Reject invalid role targets, non-owner callers, owner targets, and revoked accounts
 assert.throws(()=>accountChallenge(activeAuthor.user,'author',{action:'change-role',role:'reviewer'}),error=>error.status===403);
 assert.throws(()=>accountChallenge(owner,'owner',{action:'change-role',role:'author'}),error=>error.status===403);
 assert.throws(()=>accountChallenge(owner,'author',{action:'change-role',role:'owner'}),error=>error.status===400);
 assert.throws(()=>accountChallenge(owner,'author',{action:'change-role',role:'author'}),error=>error.status===409);
 assert.throws(()=>accountChallenge(owner,'reviewer',{action:'change-role',role:'author'}),error=>error.status===409);
 // Create and sign a document as author BEFORE role change (using a fresh recovered keypair)
 const freshGrant=action('author','issue-recovery').result;
 const freshInspected=inspectRecovery({token:freshGrant.token});
 const freshPair=generateKeyPairSync('ed25519');
 const freshPub=freshPair.publicKey.export({type:'spki',format:'pem'}).toString();
 const freshRow={id:freshInspected.grantId,target_id:freshInspected.targetId,revision:freshInspected.revision,challenge:freshInspected.challenge};
 const freshReq=submitRecovery({token:freshGrant.token,password:'RoleChangeTestPassword2026!',publicKey:freshPub,signature:sign(null,Buffer.from(recoveryPossession(freshRow,freshPub)),freshPair.privateKey).toString('base64')});
 action('author','approve-recovery',{requestId:freshReq.id});
 const authorSession=login(credential('author').email,'RoleChangeTestPassword2026!');
 const doc=createDocument(authorSession.user,{title:'Before Role Switch',department:'Governança',body:'Document signed before author moved to reviewer.'});
 const subChallenge=challenge(authorSession.user,doc.id,'submit');
 transition(authorSession.user,doc.id,{action:'submit',digest:doc.digest,revision:doc.revision,signature:sign(null,Buffer.from(subChallenge.statement),freshPair.privateKey).toString('base64')});
 // Execute signed change-role from author to reviewer
 const changed=action('author','change-role',{role:'reviewer'}).result;
 assert.equal(changed.status,'active');
 assert.equal(changed.role,'reviewer');
 // Active session must be invalidated immediately
 assert.equal(session(authorSession.token),null);
 const relogin=login(credential('author').email,'RoleChangeTestPassword2026!');
 assert.equal(relogin.user.role,'reviewer');
 // Offline verification of document signed prior to role change must still PASS
 const trust=exportTrust(owner);
 const verified=await verifyBundle(exportDocument(doc.id),trust,{blake3_hex:digest});
 assert.equal(verified.details[0].valid,true);
 assert.equal(verified.details[0].trusted,true);
 assert.equal(verified.details[0].keyStatus,'historical-role');
 assert.equal(verified.signatures,'PASS');
 // Audit event recorded and lifecycle remains append-only
 const roleEvents=db().prepare('SELECT value FROM events').all().map(r=>JSON.parse(r.value)).filter(e=>e.action==='account-role-changed');
 assert.equal(roleEvents.length,1);
 assert.equal(roleEvents[0].details.previousRole,'author');
 assert.equal(roleEvents[0].details.role,'reviewer');
 assert.throws(()=>db().exec("UPDATE account_lifecycle SET payload='{}'"),/append only/);
});
