import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {execFileSync} from 'node:child_process';
import {createServer} from 'node:http';
import {sign,generateKeyPairSync} from 'node:crypto';
import { startMockArkheRuntime } from './runtime-mock.mjs';
let runtimeMock;
before(async () => { runtimeMock = await startMockArkheRuntime(); });
after(async () => { await runtimeMock?.close(); });
process.env.ARKHE_INTRA_DATA_DIR=mkdtempSync(join(tmpdir(),'arkhe-lifecycle-'));
execFileSync(process.execPath,[fileURLToPath(new URL('../scripts/setup.mjs',import.meta.url))],{env:process.env,stdio:'pipe'});
const {login,session,accounts}=await import('../lib/auth.mjs');
const {accountOverview,accountChallenge,executeAccountAction,inspectRecovery,submitRecovery,recoveryPossession}=await import('../lib/account-management.mjs');
const {exportTrust,createInvitation,inspectInvitation,possessionStatement,requestCredential,approvalChallenge,approveCredential}=await import('../lib/credentials.mjs');
const {handle}=await import('../lib/http.mjs');
const {createDocument,challenge,transition,exportDocument}=await import('../lib/documents.mjs');
const {verifyBundle}=await import('../public/offline/verify.mjs');
const {digest}=await import('../lib/crypto.mjs');
const {db}=await import('../lib/store.mjs');
const credentials=JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR,'credentials.json')));
const credential=role=>credentials.find(row=>row.email===role+'@arkhe.local');
const ownerKey=readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR,'owner.private.pem'));
const authorKey=readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR,'author.private.pem'));
const owner=(await login(credential('owner').email,credential('owner').password)).user;
function action(target,kind,extra={}) {
 const c=accountChallenge(owner,target,{action:kind,...extra});
 return {c,result:executeAccountAction(owner,target,{challengeId:c.id,signature:sign(null,Buffer.from(c.statement),ownerKey).toString('base64')})};
}
test('signed revocation and recovery preserve account identity and mathematical historical signatures',async()=>{
 const original=await login(credential('author').email,credential('author').password);
 const doc=createDocument(original.user,{title:'Historic',department:'Synthetic',body:'Immutable signed content'});
 const signed=challenge(original.user,doc.id,'submit');await transition(original.user,doc.id,{action:'submit',digest:doc.digest,revision:doc.revision,signature:sign(null,Buffer.from(signed.statement),authorKey).toString('base64')});
 assert.throws(()=>accountChallenge(original.user,'author',{action:'revoke'}),error=>error.status===403);
 assert.throws(()=>accountChallenge(owner,'owner',{action:'revoke'}),error=>error.status===403);
 const revoked=action('author','revoke');assert.equal(revoked.result.status,'revoked');
 assert.equal(session(original.token),null);await assert.rejects(()=>login(credential('author').email,credential('author').password));
 assert.throws(()=>executeAccountAction(owner,'author',{challengeId:revoked.c.id,signature:'bad'}));
 const issued=action('author','issue-recovery').result;
 assert.equal(db().prepare('SELECT token_hash FROM account_recovery_grants').get().token_hash.includes(issued.token),false);
 const inspected=inspectRecovery({token:issued.token}),keys=generateKeyPairSync('ed25519'),publicKey=keys.publicKey.export({type:'spki',format:'pem'});
 const row={id:inspected.grantId,target_id:inspected.targetId,revision:inspected.revision,challenge:inspected.challenge};
 const input={token:issued.token,password:'New synthetic recovery password!',publicKey,signature:sign(null,Buffer.from(recoveryPossession(row,publicKey)),keys.privateKey).toString('base64')};
 const pendingPromise=submitRecovery(input);assert.equal(typeof pendingPromise?.then,'function','submitRecovery must return a Promise');
 const pending=await pendingPromise;assert.equal(pending.status,'pending');await assert.rejects(()=>submitRecovery(input));
 await assert.rejects(()=>login(credential('author').email,input.password));
 assert.equal(action('author','approve-recovery',{requestId:pending.id}).result.status,'active');
 const recovered=await login(credential('author').email,input.password);assert.equal(recovered.user.id,'author');assert.equal(recovered.user.publicKey,publicKey);
 await assert.rejects(()=>login(credential('author').email,credential('author').password));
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
test('accountOverview exposes BLAKE3 key fingerprints for all accounts and requires owner role',()=>{
 const author=accounts().find(user=>user.id==='author');
 assert.throws(()=>accountOverview(author),error=>error.status===403);
 const overview=accountOverview(owner);
 assert.ok(overview.accounts.length>=3);
 for (const account of overview.accounts) {
  assert.match(account.fingerprint,/^[0-9a-f]{64}$/);
 }
 assert.equal(overview.accounts.find(a=>a.id==='reviewer').status,'revoked');
 assert.equal(overview.accounts.find(a=>a.id==='owner').status,'active');
});
test('AccountManagement keeps action drawer open while mutation is in flight',()=>{
 const intraRoot=fileURLToPath(new URL('..',import.meta.url));
 const accountMgmt=readFileSync(join(intraRoot,'components/account-management.tsx'),'utf8');
 const slideOver=readFileSync(join(intraRoot,'components/slide-over-dialog.tsx'),'utf8');
 assert.match(
  accountMgmt,
  /<SlideOverDialog[\s\S]*?id="directory-action-dialog"[\s\S]*?busy=\{busy\}/,
  'AccountManagement must propagate busy={busy} to #directory-action-dialog SlideOverDialog',
 );
 assert.match(
  slideOver,
  /if\s*\(!nextOpen && busy\)\s*return;/,
  'SlideOverDialog must block onOpenChange(false) while busy',
 );
 assert.match(
  slideOver,
  /onEscapeKeyDown=\{event => \{\s*if \(busy\) event\.preventDefault\(\);\s*\}\}/,
  'SlideOverDialog must prevent Escape dismissal while busy',
 );
 assert.match(
  slideOver,
  /onPointerDownOutside=\{event => \{\s*if \(busy\) event\.preventDefault\(\);\s*\}\}/,
  'SlideOverDialog must prevent backdrop dismissal while busy',
 );
 assert.match(
  slideOver,
  /<Dialog\.Close asChild>[\s\S]*?disabled=\{busy\}[\s\S]*?<\/Dialog\.Close>/,
  'SlideOverDialog must disable Dialog.Close while busy',
 );
});

test('AccountManagement ignores drawer close while busy',()=>{
 const source=readFileSync(fileURLToPath(new URL('../components/account-management.tsx',import.meta.url)),'utf8');
 assert.match(
  source,
  /<SlideOverDialog[\s\S]*?id="directory-action-dialog"[\s\S]*?onOpenChange=\{handleActionDrawerOpenChange\}/,
  'AccountManagement must wire handleActionDrawerOpenChange to #directory-action-dialog',
 );
 const handlerMatch=source.match(
  /const handleActionDrawerOpenChange:\s*BusyGuardedDrawerOpenChange\s*=\s*open\s*=>\s*\{([\s\S]*?)\r?\n  \};/,
 );
 assert.ok(handlerMatch,'AccountManagement must define handleActionDrawerOpenChange');
 const createHandler=new Function('busy','closeActionDrawer',`return open => {${handlerMatch[1]}\n};`);

 let closeCalls=0;
 const closeActionDrawer=()=>{closeCalls+=1;};

 const busyHandler=createHandler(true,closeActionDrawer);
 busyHandler(false);
 assert.equal(closeCalls,0,'drawer close must be ignored while busy is true');

 const idleHandler=createHandler(false,closeActionDrawer);
 idleHandler(true);
 assert.equal(closeCalls,0,'opening event must not trigger closeActionDrawer');
 idleHandler(false);
 assert.equal(closeCalls,1,'drawer close must proceed once busy is false');
});

async function withRealIntraServer(fn) {
 const server=createServer(async(req,res)=>{
  try {
   const url=new URL(req.url||'/',`http://127.0.0.1:${server.address().port}`);
   const chunks=[];
   for await (const chunk of req) chunks.push(chunk);
   const bodyBuf=chunks.length?Buffer.concat(chunks):undefined;
   const headers=new Headers();
   for (const [k,v] of Object.entries(req.headers)) {
    if (Array.isArray(v)) headers.set(k,v.join(', '));
    else if (v!==undefined) headers.set(k,v);
   }
   const webReq=new Request(url.toString(),{
    method:req.method,
    headers,
    ...(bodyBuf&&req.method!=='GET'&&req.method!=='HEAD'?{body:bodyBuf}:{}),
   });
   const segments=url.pathname.replace(/^\/api\/?/,'').split('/').filter(Boolean);
   const webRes=await handle(webReq,segments);
   res.statusCode=webRes.status;
   webRes.headers.forEach((value,key)=>res.setHeader(key,value));
   res.end(Buffer.from(await webRes.arrayBuffer()));
  } catch (err) {
   res.statusCode=500;
   res.end(String(err));
  }
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 const {port}=server.address();
 const baseUrl=`http://127.0.0.1:${port}`;
 const prevOrigin=process.env.ARKHE_INTRA_ORIGIN;
 process.env.ARKHE_INTRA_ORIGIN=baseUrl;
 try {
  await fn(baseUrl);
 } finally {
  if (prevOrigin===undefined) delete process.env.ARKHE_INTRA_ORIGIN;
  else process.env.ARKHE_INTRA_ORIGIN=prevOrigin;
  await new Promise(resolve=>server.close(resolve));
 }
}

test('POST /api/recovery/request does not block the event loop during concurrent recovery submissions',async()=>{
 db().prepare("DELETE FROM login_attempts WHERE subject IN ('registration','account-recovery')").run();

 // Create 6 distinct non-owner accounts and issue an active recovery grant for each.
 const payloads=[];
 for (let i=0;i<6;i++) {
  const inv=createInvitation(owner,{email:`recovery-nonblock-${i}@example.test`,role:'author'});
  const inspectedInv=inspectInvitation({token:inv.token});
  const initPair=generateKeyPairSync('ed25519');
  const initPem=initPair.publicKey.export({type:'spki',format:'pem'});
  const reqRes=await requestCredential({
   token:inv.token,
   name:`Recovery NonBlock ${i}`,
   password:'Initial synthetic recovery password 2026!',
   publicKey:initPem,
   signature:sign(null,Buffer.from(possessionStatement(inspectedInv,`Recovery NonBlock ${i}`,initPem)),initPair.privateKey).toString('base64'),
  });
  const challenge=approvalChallenge(owner,reqRes.id);
  const approveSig=sign(null,Buffer.from(challenge.statement),ownerKey).toString('base64');
  approveCredential(owner,reqRes.id,{signature:approveSig});

  const issued=action(reqRes.id,'issue-recovery').result;
  const inspected=inspectRecovery({token:issued.token});
  const nextPair=generateKeyPairSync('ed25519');
  const nextPem=nextPair.publicKey.export({type:'spki',format:'pem'});
  const row={id:inspected.grantId,target_id:inspected.targetId,revision:inspected.revision,challenge:inspected.challenge};
  payloads.push({
   token:issued.token,
   password:`Rotated synthetic recovery password ${i} 2026!`,
   publicKey:nextPem,
   signature:sign(null,Buffer.from(recoveryPossession(row,nextPem)),nextPair.privateKey).toString('base64'),
  });
 }

 await withRealIntraServer(async baseUrl=>{
  const warm=await fetch(`${baseUrl}/api/health`);
  assert.equal(warm.status,200);

  const tickIntervalMs=10;
  let tickCount=0;
  let maxTickLagMs=0;
  let lastTickAt=performance.now();
  const timer=setInterval(()=>{
   const now=performance.now();
   const lag=Math.max(0,now-lastTickAt-tickIntervalMs);
   if (lag>maxTickLagMs) maxTickLagMs=lag;
   lastTickAt=now;
   tickCount+=1;
  },tickIntervalMs);

  let recoveryResponses=[];
  let healthDurations=[];
  try {
   const recoveryBurst=payloads.map(body=>
    fetch(`${baseUrl}/api/recovery/request`,{
     method:'POST',
     headers:{Origin:baseUrl,'Content-Type':'application/json'},
     body:JSON.stringify(body),
    }),
   );

   const healthProbes=Promise.all(
    [15,30,45,60].map(
     delayMs=>
      new Promise((resolve,reject)=>{
       setTimeout(async()=>{
        try {
         const start=performance.now();
         const res=await fetch(`${baseUrl}/api/health`);
         const durationMs=performance.now()-start;
         const payload=await res.json();
         assert.equal(res.status,200);
         assert.equal(payload.status,'ok');
         resolve(durationMs);
        } catch (err) {
         reject(err);
        }
       },delayMs);
      }),
    ),
   );

   [recoveryResponses,healthDurations]=await Promise.all([Promise.all(recoveryBurst),healthProbes]);
  } finally {
   clearInterval(timer);
  }

  for (const res of recoveryResponses) {
   assert.equal(res.status,202);
   const body=await res.json();
   assert.equal(body.status,'pending');
  }

  const maxHealthMs=Math.max(...healthDurations);
  assert.ok(tickCount>=2,`expected event loop timer ticks during recovery burst, got ${tickCount}`);
  assert.ok(maxTickLagMs<120,`expected event loop max tick lag < 120ms during recovery burst, got ${maxTickLagMs}ms`);
  assert.ok(maxHealthMs<350,`expected /api/health to respond in < 350ms during recovery burst, got ${maxHealthMs}ms`);
 });
});

test('POST /api/recovery/request derives password asynchronously without blocking the event loop and fails closed under concurrency', async t => {
 const { submitRecoveryAsync } = await import('../lib/account-management.mjs');
 assert.equal(typeof submitRecoveryAsync, 'function');

 const origin = 'http://127.0.0.1:3003';
 async function httpRequest(path, data) {
  const response = await handle(
   new Request(origin + '/api/' + path, {
    method: 'POST',
    headers: { Origin: origin, 'Content-Type': 'application/json' },
    body: JSON.stringify(data ?? {}),
   }),
   path.split('/'),
  );
  return { response, status: response.status, data: await response.json() };
 }

 function buildRecoveryPayload(token, newPassword) {
  const inspected = inspectRecovery({ token });
  const pair = generateKeyPairSync('ed25519');
  const publicKey = pair.publicKey.export({ type: 'spki', format: 'pem' });
  const row = {
   id: inspected.grantId,
   target_id: inspected.targetId,
   revision: inspected.revision,
   challenge: inspected.challenge,
  };
  return {
   inspected,
   publicKey,
   input: {
    token,
    password: newPassword,
    publicKey,
    signature: sign(null, Buffer.from(recoveryPossession(row, publicKey)), pair.privateKey).toString('base64'),
   },
  };
 }

 db().prepare("DELETE FROM login_attempts WHERE subject='account-recovery'").run();
 // Warm up undici Request/Response and handle() so lazy module init does not skew timer lag.
 const warm = await handle(new Request(origin + '/api/health'), ['health']);
 assert.equal(warm.status, 200);

 await t.test('concurrent timer fires without event loop stall (> 30 ms) during POST /api/recovery/request and preserves login parity', async () => {
  const issued = action('author', 'issue-recovery').result;
  const newPassword = 'Async recovery test password 2026!';
  const { inspected, publicKey, input } = buildRecoveryPayload(issued.token, newPassword);

  let finished = false;
  const delayMs = 5;
  const startedAt = performance.now();
  const timerPromise = new Promise(resolve => {
   setTimeout(() => {
    resolve({
     lagMs: Math.max(0, performance.now() - startedAt - delayMs),
     finishedBeforeTimer: finished,
    });
   }, delayMs);
  });

  const requestPromise = httpRequest('recovery/request', input).then(res => {
   finished = true;
   return res;
  });

  const [res, timer] = await Promise.all([requestPromise, timerPromise]);
  assert.equal(res.status, 202);
  assert.equal(res.data.status, 'pending');
  assert.ok(
   timer.lagMs <= 30,
   `expected event loop timer lag <= 30ms during POST /api/recovery/request, got ${timer.lagMs.toFixed(2)}ms`,
  );
  assert.equal(
   timer.finishedBeforeTimer,
   false,
   'expected concurrent timer to fire while scrypt password derivation is in flight',
  );

  const reqRow = db().prepare('SELECT * FROM account_recovery_requests WHERE id=?').get(res.data.id);
  assert.match(reqRow.password_hash, /^[0-9a-f]{128}$/);
  assert.equal(reqRow.grant_id, inspected.grantId);

  // Approve recovery and verify functional parity with login using the new password.
  assert.equal(action('author', 'approve-recovery', { requestId: res.data.id }).result.status, 'active');
  const recovered = await login(credential('author').email, newPassword);
  assert.equal(recovered.user.id, 'author');
  assert.equal(recovered.user.publicKey, publicKey);
 });

 await t.test('concurrent POST /api/recovery/request with the same grant fails closed for the second request', async () => {
  const issued = action('author', 'issue-recovery').result;
  const { inspected, input } = buildRecoveryPayload(issued.token, 'Concurrent recovery password 2026!');

  const [first, second] = await Promise.all([
   httpRequest('recovery/request', input),
   httpRequest('recovery/request', input),
  ]);

  const statuses = [first.status, second.status].sort((a, b) => a - b);
  assert.deepEqual(statuses, [202, 400]);

  const failed = first.status === 400 ? first : second;
  assert.match(failed.data.error, /Recuperação inválida ou expirada/i);

  const persisted = db()
   .prepare('SELECT COUNT(*) AS n FROM account_recovery_requests WHERE grant_id=?')
   .get(inspected.grantId);
  assert.equal(persisted.n, 1);

  const grantRow = db()
   .prepare('SELECT consumed FROM account_recovery_grants WHERE id=?')
   .get(inspected.grantId);
  assert.equal(grantRow.consumed, 1);
 });
});

test('test_account_management_filters_url_sync_and_linear_recovery_index', async () => {
 const {
  DEFAULT_ACCOUNT_DIRECTORY_FILTERS,
  parseAccountDirectoryFilters,
  serializeAccountDirectoryFilters,
  filterDirectoryAccounts,
  indexRecoveryRequestsByAccount,
 } = await import('../lib/account-state.mjs');

 assert.deepEqual(DEFAULT_ACCOUNT_DIRECTORY_FILTERS, {
  q: '',
  status: 'all',
  role: 'all',
 });

 // 1. Parse fail-closed de dirQ, dirStatus e dirRole
 assert.deepEqual(
  parseAccountDirectoryFilters(new URLSearchParams('tab=identidade&dirQ=+Maria+&dirStatus=revoked&dirRole=reviewer')),
  { q: 'Maria', status: 'revoked', role: 'reviewer' },
 );
 assert.deepEqual(
  parseAccountDirectoryFilters(new URLSearchParams('dirStatus=suspended&dirRole=superadmin&dirQ=')),
  { q: '', status: 'all', role: 'all' },
 );
 assert.deepEqual(parseAccountDirectoryFilters(null), DEFAULT_ACCOUNT_DIRECTORY_FILTERS);

 // 2. Serialização preserva parâmetros existentes (tab=identidade) e limpa padrões / valores inválidos
 const preserved = serializeAccountDirectoryFilters(
  { q: 'ana', status: 'active', role: 'author' },
  new URLSearchParams('tab=identidade&foo=bar'),
 );
 assert.equal(preserved.get('tab'), 'identidade');
 assert.equal(preserved.get('foo'), 'bar');
 assert.equal(preserved.get('dirQ'), 'ana');
 assert.equal(preserved.get('dirStatus'), 'active');
 assert.equal(preserved.get('dirRole'), 'author');

 const cleared = serializeAccountDirectoryFilters(
  { q: '   ', status: 'invalid-status', role: 'invalid-role' },
  preserved,
 );
 assert.equal(cleared.get('tab'), 'identidade');
 assert.equal(cleared.get('foo'), 'bar');
 assert.equal(cleared.has('dirQ'), false);
 assert.equal(cleared.has('dirStatus'), false);
 assert.equal(cleared.has('dirRole'), false);

 // 3. Filtragem combinada (q + status + role + rótulos pt-BR e fingerprint)
 const sampleAccounts = [
  { id: 'u1', name: 'Ana Silva', email: 'ana@arkhe.local', role: 'owner', status: 'active', fingerprint: 'abcdef1234567890', revision: 0 },
  { id: 'u2', name: 'Bruno Costa', email: 'bruno@arkhe.local', role: 'reviewer', status: 'revoked', fingerprint: '1122334455667788', revision: 2 },
  { id: 'u3', name: 'Carla Dias', email: 'carla@arkhe.local', role: 'author', status: 'active', fingerprint: '9988776655443322', revision: 1 },
  { id: 'u4', name: 'Diego Lima', email: 'diego@arkhe.local', role: 'reviewer', status: 'active', fingerprint: 'fedcba0987654321', revision: 0 },
 ];

 assert.deepEqual(
  filterDirectoryAccounts(sampleAccounts, { q: '', status: 'revoked', role: 'reviewer' }).map(a => a.id),
  ['u2'],
 );
 assert.deepEqual(
  filterDirectoryAccounts(sampleAccounts, { q: 'revisão', status: 'active', role: 'all' }).map(a => a.id),
  ['u4'],
 );
 assert.deepEqual(
  filterDirectoryAccounts(sampleAccounts, { q: 'b3:998877', status: 'all', role: 'author' }).map(a => a.id),
  ['u3'],
 );
 assert.deepEqual(
  filterDirectoryAccounts(sampleAccounts, { q: 'governança', status: 'all', role: 'owner' }).map(a => a.id),
  ['u1'],
 );

 // 4. Lookup O(1) via Map composto `${targetId}:${revision}`
 const reqA1 = { id: 'r1', targetId: 'u2', publicKey: 'pk-1', revision: 2 };
 const reqA2 = { id: 'r2', targetId: 'u2', publicKey: 'pk-2', revision: 2 };
 const reqStale = { id: 'r3', targetId: 'u2', publicKey: 'pk-old', revision: 1 };
 const reqOther = { id: 'r4', targetId: 'u3', publicKey: 'pk-3', revision: 1 };
 const index = indexRecoveryRequestsByAccount([reqA1, reqA2, reqStale, reqOther]);
 assert.ok(index instanceof Map);
 assert.deepEqual(index.get('u2:2'), [reqA1, reqA2]);
 assert.deepEqual(index.get('u2:1'), [reqStale]);
 assert.deepEqual(index.get('u3:1'), [reqOther]);
 assert.equal(index.get('u1:0'), undefined);

 // 5. Wiring da UI em AccountManagement: SearchFilterField, URL sync e ausência de O(A*R)
 const componentSource = readFileSync(
  fileURLToPath(new URL('../components/account-management.tsx', import.meta.url)),
  'utf8',
 );
 assert.match(
  componentSource,
  /<SearchFilterField\b/,
  'AccountManagement deve usar SearchFilterField no lugar de <input type="search"> cru',
 );
 assert.doesNotMatch(
  componentSource,
  /<input[^>]*type="search"/,
  'AccountManagement não deve manter <input type="search"> cru',
 );
 assert.match(
  componentSource,
  /parseAccountDirectoryFilters\(/,
  'AccountManagement deve sincronizar filtros a partir de parseAccountDirectoryFilters',
 );
 assert.match(
  componentSource,
  /serializeAccountDirectoryFilters\(/,
  'AccountManagement deve serializar filtros via serializeAccountDirectoryFilters',
 );
 assert.match(
  componentSource,
  /router\.replace\([\s\S]*?\{\s*scroll:\s*false\s*\}/,
  'AccountManagement deve atualizar a URL via router.replace(..., { scroll: false })',
 );
 assert.match(
  componentSource,
  /indexRecoveryRequestsByAccount\(/,
  'AccountManagement deve indexar recoveryRequests em O(R) via indexRecoveryRequestsByAccount',
 );
 assert.doesNotMatch(
  componentSource,
  /\.recoveryRequests\.filter\(/,
  'AccountManagement não deve executar .recoveryRequests.filter(...) inline (O(A*R))',
 );
 assert.match(
  componentSource,
  /Limpar filtros/,
  'AccountManagement deve oferecer botão Limpar filtros na barra e no estado vazio',
 );
});
