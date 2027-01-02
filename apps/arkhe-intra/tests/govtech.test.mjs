import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync,readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { sign,createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { startMockArkheRuntime } from './runtime-mock.mjs';
let runtimeMock;
before(async () => { runtimeMock = await startMockArkheRuntime(); });
after(async () => { await runtimeMock?.close(); });
process.env.ARKHE_INTRA_DATA_DIR=mkdtempSync(join(tmpdir(),'arkhe-govtech-test-'));
const cwd=fileURLToPath(new URL('..',import.meta.url));
execFileSync(process.execPath,['scripts/setup.mjs'],{cwd,env:process.env,stdio:'pipe'});
const {handle}=await import('../lib/http.mjs');
const {resetAuthProtection}=await import('../lib/auth-protection.mjs');
const {accounts,publicUser}=await import('../lib/auth.mjs');
const {db,transaction}=await import('../lib/store.mjs');
const {govState,govRead,govCreate,govSettings,govChallenge,govAction,govEventIntegrity,GOV_STATE_EVENT_LIMIT,GOV_STATE_CASE_LIMIT,GOV_STATE_JOURNAL_LIMIT,purgeExpiredGovTechRecords,govtechRetentionPolicy}=await import('../lib/govtech.mjs');
const {verifyGovBundle}=await import('../public/govtech/verify.mjs');
const credentials=JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR,'credentials.json')));
const cookies={},origin='http://127.0.0.1:3003';
async function request(path,role,data,source=origin){const response=await handle(new Request(origin+'/api/'+path,{method:data===undefined?'GET':'POST',headers:{Origin:source,'Content-Type':'application/json',Cookie:cookies[role]||''},...(data===undefined?{}:{body:JSON.stringify(data)})}),path.split('?')[0].split('/'));return {status:response.status,value:await response.json(),response};}
const proposal={title:'Equipamentos para laboratório público',reference:'SYNTH-2026/001',agency:'inovacao',kind:'despesa',body:'Conferência sintética dos itens entregues no laboratório.',sourceDigest:createHash('sha256').update('synthetic source').digest('hex'),items:[{label:'Equipamento A',amount:20000},{label:'Equipamento B',amount:30000}]};
async function action(c,role,action,extra={}){return request(`govtech/cases/${c.id}/action`,role,{revision:c.revision,action,...extra});}
async function approve(c){const ch=await request(`govtech/cases/${c.id}/challenge`,'reviewer');assert.equal(ch.status,200,ch.value.error);const signature=sign(null,Buffer.from(ch.value.statement),readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR,'reviewer.private.pem'))).toString('base64');return action(c,'reviewer','approve',{statement:ch.value.statement,signature});}
test('GovTech: authenticated, signed, durable local workflow',async t=>{
 for(const role of ['owner','author','reviewer']){const login=await request('login',role,credentials.find(c=>c.email.startsWith(role+'@')));assert.equal(login.status,200);cookies[role]=login.response.headers.get('set-cookie').split(';')[0];}
 let c;
 await t.test('pilot plan is versioned, role-restricted and requires evidence for documented controls',async()=>{
  const plan=(await request('govtech','owner')).value.pilot;
  assert.equal((await request('govtech/pilot','author',plan)).status,403);
  const unsupported=structuredClone(plan);unsupported.controls[0].state='documented';
  assert.equal((await request('govtech/pilot','owner',unsupported)).status,400);
  const valid={...plan,owner:'Equipe sintética',notes:'Plano de avaliação local; sem piloto institucional.',controls:plan.controls.map(c=>({...c,state:'progress',evidence:'Critério em preparação para validação.'}))};
  const r=await request('govtech/pilot','owner',valid);assert.equal(r.status,200,r.value.error);assert.equal(r.value.revision,2);
  assert.equal((await request('govtech/pilot','owner',valid)).status,409);
  assert.equal((await request('govtech','reviewer')).value.pilot.owner,'Equipe sintética');
  assert.equal((await request('govtech','author')).value.pilot,null);
 });
 await t.test('session, CSRF and role checks',async()=>{
  assert.equal((await request('govtech')).status,401);
  assert.equal((await request('govtech/cases','author',proposal,'https://evil.example')).status,403);
  assert.equal((await request('govtech/cases','reviewer',proposal)).status,403);
  assert.equal((await request('govtech/settings','author',{action:'stop',revision:1,stopped:true})).status,403);
 });
 await t.test('validates monetary domain and source commitments',async()=>{
  for(const invalid of [{items:[{label:'invalid',amount:-1}]},{items:[{label:'invalid',amount:1.5}]},{sourceDigest:'none'},{agency:'foreign'},{items:[]}]) assert.equal((await request('govtech/cases','author',{...proposal,...invalid})).status,400);
  const created=await request('govtech/cases','author',proposal);assert.equal(created.status,201,created.value.error);c=created.value;
  assert.equal(c.status,'draft');assert.equal((await action(c,'owner','execute')).status,409);
 });
 await t.test('signed independent review; no self approval or unsigned approval',async()=>{
  let r=await action(c,'author','submit');assert.equal(r.status,200,r.value.error);c=r.value;
  assert.equal((await action(c,'author','approve',{})).status,403);
  assert.equal((await action(c,'reviewer','approve',{statement:'{}',signature:'bad'})).status,409);
  const ch=await request(`govtech/cases/${c.id}/challenge`,'reviewer');
  assert.equal((await action(c,'reviewer','approve',{statement:ch.value.statement,signature:'bad'})).status,403);
  r=await approve(c);assert.equal(r.status,200,r.value.error);c=r.value;assert.equal(c.status,'authorized');
 });
 let other;
 await t.test('changed policy invalidates dispatch, re-review restores it',async()=>{
  let createdOther=await request('govtech/cases','author',{...proposal,reference:'SYNTH-2026/002',agency:'administracao',title:'Equipamentos administrativos SEAD'});assert.equal(createdOther.status,201);
  other=(await action(createdOther.value,'author','submit')).value;
  other=(await approve(other)).value;assert.equal(other.status,'authorized');
  const prevRev=c.revision,otherRev=other.revision;
  let cfg=(await request('govtech','owner')).value.config;
  let r=await request('govtech/settings','owner',{action:'policy',revision:cfg.revision,agency:'inovacao',limit:9000000,humanAbove:500000});assert.equal(r.status,200);
  const nextRevision=r.value.revision;
  const state=(await request('govtech','owner')).value;
  c=state.cases.find(item=>item.id===c.id);
  other=state.cases.find(item=>item.id===other.id);
  assert.equal(c.status,'revalidation_required');
  assert.equal(c.review,null);
  assert.equal(c.revision,prevRev+1);
  assert.equal(other.status,'authorized');
  assert.ok(other.review);
  assert.equal(other.revision,otherRev);
  const invEvents=db().prepare("SELECT payload FROM gov_events WHERE case_id=? ORDER BY seq DESC").all(c.id).map(row=>JSON.parse(row.payload));
  assert.equal(invEvents[0].action,'authorization-invalidated');
  assert.equal(invEvents[0].status,'revalidation_required');
  const otherInv=db().prepare("SELECT payload FROM gov_events WHERE case_id=?").all(other.id).map(row=>JSON.parse(row.payload)).filter(e=>e.action==='authorization-invalidated');
  assert.equal(otherInv.length,0);
  const exportedInvalidated=await request(`govtech/cases/${c.id}/export`,'owner');assert.equal(exportedInvalidated.status,200);
  const verifiedInvalidated=await verifyGovBundle(exportedInvalidated.value,exportedInvalidated.value.checkpoint);
  assert.equal(verifiedInvalidated.valid,true);assert.equal(verifiedInvalidated.status,'revalidation_required');
  assert.equal((await action(c,'owner','execute')).status,409);
  assert.equal((await action(c,'reviewer','resubmit')).status,403);
  r=await action(c,'owner','resubmit');assert.equal(r.status,200,r.value.error);c=r.value;
  assert.equal(c.status,'review');assert.equal(c.review,null);assert.equal(c.proof.policyRevision,nextRevision);
  assert.equal((await action(c,'author','approve',{})).status,403);
  r=await approve(c);assert.equal(r.status,200,r.value.error);c=r.value;assert.equal(c.status,'authorized');
  const exported=await request(`govtech/cases/${c.id}/export`,'owner');assert.equal(exported.status,200);
  assert.equal((await verifyGovBundle(exported.value,exported.value.checkpoint)).valid,true);
 });
 await t.test('emergency stop blocks effect and conservatively requires re-review after resume',async()=>{
  let cfg=(await request('govtech','owner')).value.config;
  let r=await request('govtech/settings','owner',{action:'stop',revision:cfg.revision,stopped:true});assert.equal(r.status,200);
  let state=(await request('govtech','owner')).value;
  c=state.cases.find(item=>item.id===c.id);other=state.cases.find(item=>item.id===other.id);
  assert.equal(c.status,'revalidation_required');assert.equal(c.review,null);
  assert.equal(other.status,'revalidation_required');assert.equal(other.review,null);
  assert.equal((await action(c,'owner','execute')).status,409);
  r=await request('govtech/settings','owner',{action:'stop',revision:r.value.revision,stopped:false});assert.equal(r.status,200);
  assert.equal((await action(c,'owner','execute')).status,409);
  c=(await action(c,'author','resubmit')).value;c=(await approve(c)).value;
 });
 await t.test('atomic synthetic effect, journal and replay survive separate database connection',async()=>{
  assert.equal((await action(c,'reviewer','execute')).status,403);
  const r=await action(c,'owner','execute');assert.equal(r.status,200,r.value.error);c=r.value;
  assert.equal(c.status,'executed');assert.equal(c.receipt.externalEffect,false);
  assert.equal((await action(c,'owner','execute')).value.receipt.operationId,c.receipt.operationId);
  assert.equal(db().prepare('SELECT COUNT(*) AS n FROM gov_journal').get().n,1);
  const out=execFileSync(process.execPath,['--input-type=module','-e',"import {DatabaseSync} from 'node:sqlite';const db=new DatabaseSync(process.env.ARKHE_INTRA_DATA_DIR+'/intra.sqlite');console.log(db.prepare('SELECT COUNT(*) AS n FROM gov_journal').get().n);"],{cwd,env:process.env,encoding:'utf8',stdio:['ignore','pipe','pipe']});assert.equal(out.trim(),'1');
 });
 await t.test('offline verifier detects content, arithmetic, signature, snapshot and chain tampering',async()=>{
  const exported=await request(`govtech/cases/${c.id}/export`,'owner');assert.equal(exported.status,200);const b=exported.value;
  assert.equal((await verifyGovBundle(b,b.checkpoint)).valid,true);
  const html=readFileSync(join(cwd,'public/govtech/offline.html'),'utf8');
  assert.ok(html.includes('<script type="module" src="/govtech/offline-verifier.js"></script>'));
  const {verifyOfflineBundleText}=await import('../../arkhe-govtech/public/govtech/offline-verifier.js');
  assert.equal((await verifyOfflineBundleText(JSON.stringify(b),b.checkpoint)).valid,true);
  assert.ok(html.includes("connect-src 'none'"));
  for(const mutate of [b=>b.case.title='forged',b=>b.case.proof.limit=999999999,b=>b.case.proof.prefixTotals[1]++,b=>b.case.review.signature='bad',b=>b.events.pop(),b=>b.case.receipt.externalEffect=true]){const changed=structuredClone(b);mutate(changed);await assert.rejects(verifyGovBundle(changed,b.checkpoint));}
  await assert.rejects(verifyGovBundle(b,'0'.repeat(64)));
  assert.equal((await request(`govtech/cases/${c.id}/export`,'author')).status,403);
  assert.throws(()=>db().exec("DELETE FROM gov_events"),/append only/);
 });
 await t.test('stale revisions, over-limit submission and independent rejection',async()=>{
  assert.equal((await action({...c,revision:1},'owner','execute')).status,409);
  let draft=(await request('govtech/cases','author',{...proposal,items:[{label:'Above policy',amount:100000000}]})).value;
  assert.equal((await action(draft,'author','submit')).status,409);
  draft=(await request('govtech/cases','owner',{...proposal,kind:'licitacao',items:[{label:'Sem despesa',amount:0}]})).value;
  draft=(await action(draft,'owner','submit')).value;
  assert.equal((await request('govtech','author')).value.cases.some(c=>c.id===draft.id),false);
  const r=await action(draft,'reviewer','reject',{reason:'Fonte precisa de validação adicional.'});assert.equal(r.status,200);assert.equal(r.value.status,'rejected');
  const b=(await request(`govtech/cases/${draft.id}/export`,'reviewer')).value;assert.equal((await verifyGovBundle(b,b.checkpoint)).valid,true);
  other=(await action(other,'owner','resubmit')).value;
  other=(await approve(other)).value;assert.equal(other.status,'authorized');
  const cfgNow=(await request('govtech','owner')).value.config;
  assert.equal((await request('govtech/settings','owner',{action:'policy',revision:cfgNow.revision,agency:'inovacao',limit:8500000,humanAbove:500000})).status,200);
  const execOther=await action(other,'owner','execute');assert.equal(execOther.status,200,execOther.value.error);
  assert.equal(execOther.value.status,'executed');
 });
 await t.test('rejects raw CPF/email in gov_cases payload',async()=>{
  const casesBefore=db().prepare('SELECT COUNT(*) AS n FROM gov_cases').get().n;
  const eventsBefore=db().prepare('SELECT COUNT(*) AS n FROM gov_events').get().n;
  const piiPayloads=[
   {title:'Solicitação do cidadão 123.456.789-01'},
   {reference:'CPF-123.456.789-01'},
   {body:'Atendimento referente ao CPF 123.456.789-01 no protocolo local.'},
   {body:'Atendimento referente ao titular 52998224725 no protocolo local.'},
   {body:'Atendimento com CPF 12345678901 no protocolo local.'},
   {items:[{label:'Reembolso titular 123.456.789-01',amount:1000}]},
   {title:'Contato cidadao.teste@exemplo.gov.br para triagem'},
   {body:'Enviar comprovante para cidadao.teste@exemplo.gov.br após conferência.'},
   {items:[{label:'Notificação cidadao@exemplo.gov.br',amount:1000}]},
  ];
  for(const override of piiPayloads){
   const res=await request('govtech/cases','author',{...proposal,...override});
   assert.equal(res.status,400,`esperado HTTP 400 para payload com PII: ${JSON.stringify(override)}`);
  }
  assert.equal(db().prepare('SELECT COUNT(*) AS n FROM gov_cases').get().n,casesBefore);
  assert.equal(db().prepare('SELECT COUNT(*) AS n FROM gov_events').get().n,eventsBefore);
  // Também bloqueia CPF/e-mail em plano de piloto sem alterar schema append-only de gov_events
  const currentPlan=(await request('govtech','owner')).value.pilot;
  assert.equal((await request('govtech/pilot','owner',{...currentPlan,owner:'titular@exemplo.gov.br'})).status,400);
  assert.equal((await request('govtech/pilot','owner',{...currentPlan,notes:'Contato CPF 123.456.789-01'})).status,400);
  const cols=db().prepare('PRAGMA table_info(gov_events)').all().map(col=>col.name);
  assert.deepEqual(cols,['seq','case_id','payload','previous','hash']);
  assert.throws(()=>db().exec("DELETE FROM gov_events"),/append only/);
 });
 await t.test('incremental govEventIntegrity handles rollback, tampering and bounded event queries',async()=>{
  assert.equal(GOV_STATE_EVENT_LIMIT,100);
  const sha256=value=>createHash('sha256').update(value).digest('hex');
  const appendChained=(caseId,actionName)=>{
   const prev=db().prepare('SELECT hash FROM gov_events ORDER BY seq DESC LIMIT 1').get()?.hash||'0'.repeat(64);
   const payload=JSON.stringify({domain:'arkhe-govtech/event/v1',at:new Date().toISOString(),actor:'owner-test',action:actionName,caseId});
   db().prepare('INSERT INTO gov_events(case_id,payload,previous,hash) VALUES(?,?,?,?)').run(caseId,payload,prev,sha256(prev+'\n'+payload));
  };

  // Lookup indexado na PK (404 para UUID ausente ou caso fora da visibilidade do autor)
  assert.equal((await request('govtech/cases/00000000-0000-4000-8000-000000000000/challenge','reviewer')).status,404);
  const ownerCase=(await request('govtech/cases','owner',{...proposal,reference:'SYNTH-2026/PK-OWNER',title:'Processo restrito governança'})).value;
  assert.equal((await action(ownerCase,'author','submit')).status,404);

  // Integridade inicial e filtragem de gov_journal via visibleCaseIds
  assert.equal(govEventIntegrity(db()),true);
  const ownerInitial=(await request('govtech','owner')).value;
  const authorInitial=(await request('govtech','author')).value;
  const authorCaseIds=new Set(authorInitial.cases.map(item=>item.id));
  assert.ok(ownerInitial.journal.length>=1);
  assert.equal(authorInitial.journal.every(j=>authorCaseIds.has(j.caseId)),true);
  assert.equal(authorCaseIds.has(ownerCase.id),false);

  // Transação revertida (rollback) não pode avançar o watermark incremental
  const countBefore=db().prepare('SELECT COUNT(*) AS n FROM gov_events').get().n;
  assert.throws(()=>{
   transaction(()=>{
    appendChained(ownerCase.id,'rollback-probe');
    assert.equal(govEventIntegrity(db()),true);
    throw new Error('rollback-govtech-test');
   });
  },/rollback-govtech-test/);
  assert.equal(db().prepare('SELECT COUNT(*) AS n FROM gov_events').get().n,countBefore);
  assert.equal(govEventIntegrity(db()),true);
  // Restaura sqlite_sequence na base compartilhada para manter seq contíguo ao verificador offline do próximo teste
  db().exec("UPDATE sqlite_sequence SET seq = (SELECT COALESCE(MAX(seq), 0) FROM gov_events) WHERE name = 'gov_events'");

  // Append válido pós-rollback e consulta limitada a GOV_STATE_EVENT_LIMIT (100) eventos para papéis elevados
  const targetTotal=GOV_STATE_EVENT_LIMIT+15;
  const toAppend=Math.max(1,targetTotal-countBefore);
  transaction(()=>{
   for(let i=0;i<toAppend;i++) appendChained(ownerCase.id,`synthetic-batch-${i}`);
  });
  const totalEvents=db().prepare('SELECT COUNT(*) AS n FROM gov_events').get().n;
  const maxSeq=db().prepare('SELECT MAX(seq) AS seq FROM gov_events').get().seq;
  assert.ok(totalEvents>GOV_STATE_EVENT_LIMIT);
  assert.equal(govEventIntegrity(db()),true);

  const ownerState=(await request('govtech','owner')).value;
  const reviewerState=(await request('govtech','reviewer')).value;
  const authorState=(await request('govtech','author')).value;
  assert.equal(ownerState.integrity,true);
  assert.equal(ownerState.eventCount,totalEvents);
  assert.equal(ownerState.events.length,GOV_STATE_EVENT_LIMIT);
  assert.equal(ownerState.events[0].seq,maxSeq);
  assert.ok(ownerState.events[0].seq>ownerState.events.at(-1).seq);
  assert.equal(reviewerState.integrity,true);
  assert.equal(reviewerState.eventCount,totalEvents);
  assert.equal(reviewerState.events.length,GOV_STATE_EVENT_LIMIT);
  assert.equal(authorState.integrity,true);
  assert.equal(authorState.eventCount,totalEvents);
  assert.deepEqual(authorState.events,[]);

  // Adulteração recém-inserida é detectada imediatamente; remoção (encolhimento) reseta o watermark
  db().prepare('INSERT INTO gov_events(case_id,payload,previous,hash) VALUES(?,?,?,?)').run(
   ownerCase.id,
   JSON.stringify({domain:'arkhe-govtech/event/v1',at:new Date().toISOString(),actor:'mallory',action:'forged',caseId:ownerCase.id}),
   'f'.repeat(64),
   'e'.repeat(64),
  );
  assert.equal(govEventIntegrity(db()),false);
  assert.equal((await request('govtech','owner')).value.integrity,false);

  db().exec('DROP TRIGGER gov_event_no_delete');
  const forgedSeq=db().prepare('SELECT MAX(seq) AS seq FROM gov_events').get().seq;
  db().prepare('DELETE FROM gov_events WHERE seq = ?').run(forgedSeq);
  db().exec("UPDATE sqlite_sequence SET seq = (SELECT COALESCE(MAX(seq), 0) FROM gov_events) WHERE name = 'gov_events'");
  db().exec("CREATE TRIGGER IF NOT EXISTS gov_event_no_delete BEFORE DELETE ON gov_events BEGIN SELECT RAISE(ABORT,'append only'); END;");
  assert.equal(govEventIntegrity(db()),true);
  const recoveredState=(await request('govtech','owner')).value;
  assert.equal(recoveredState.integrity,true);
  assert.equal(recoveredState.eventCount,totalEvents);

  // Memoização de init(connection), watermark isolado e lacuna de AUTOINCREMENT pós-rollback em conexão independente
  const memDb=new DatabaseSync(':memory:');
  try {
   assert.equal(govEventIntegrity(memDb),true);
   const appendMem=(actionName)=>{
    const prev=memDb.prepare('SELECT hash FROM gov_events ORDER BY seq DESC LIMIT 1').get()?.hash||'0'.repeat(64);
    const payload=JSON.stringify({domain:'arkhe-govtech/event/v1',at:new Date().toISOString(),actor:'mem-test',action:actionName,caseId:'mem-1'});
    memDb.prepare('INSERT INTO gov_events(case_id,payload,previous,hash) VALUES(?,?,?,?)').run('mem-1',payload,prev,sha256(prev+'\n'+payload));
   };
   appendMem('mem-init');
   assert.equal(govEventIntegrity(memDb),true);
   memDb.exec('BEGIN IMMEDIATE');
   appendMem('mem-rolled-back');
   assert.equal(govEventIntegrity(memDb),true);
   memDb.exec('ROLLBACK');
   assert.equal(govEventIntegrity(memDb),true);
   appendMem('mem-after-rollback-gap');
   assert.equal(govEventIntegrity(memDb),true);
  } finally {
   memDb.close();
  }
 });
});

test('GovTech: blocks explicit CPF/email fail-closed, redacts residual PII and enforces retention boundary',async()=>{
 assert.equal(govtechRetentionPolicy.policyStatus,'enforced');
 const rawCpf='123.456.789-01';
 const rawCnpj='12.345.678/0001-99';
 const rawEmail='titular.lgpd@exemplo.gov.br';
 const rawPhone='(11) 98765-4321';

 // CPF e e-mail explícitos são bloqueados fail-closed (HTTP 400) na entrada
 assert.equal((await request('govtech/cases','author',{...proposal,title:`Atendimento cidadão CPF ${rawCpf}`})).status,400);
 assert.equal((await request('govtech/cases','author',{...proposal,body:`Contato do titular ${rawEmail} para retorno.`})).status,400);

 // CNPJ e telefone residuais são redigidos antes da persistência append-only
 const created=await request('govtech/cases','author',{
  ...proposal,
  title:`Atendimento fornecedor ${rawCnpj}`,
  reference:`PROC-${rawCnpj}`,
  body:`Contato comercial telefone ${rawPhone} com CNPJ ${rawCnpj} para conferência.`,
  items:[{label:`Reembolso fornecedor ${rawCnpj} tel ${rawPhone}`,amount:15000}],
  retentionDays:30,
 });
 assert.equal(created.status,201,created.value.error);
 const piiCase=created.value;

 assert.ok(piiCase.title.includes('[REDACTED_CNPJ]'));
 assert.ok(piiCase.reference.includes('[REDACTED_CNPJ]'));
 assert.ok(piiCase.body.includes('[REDACTED_CNPJ]'));
 assert.ok(piiCase.body.includes('[REDACTED_PHONE]'));
 assert.ok(piiCase.items[0].label.includes('[REDACTED_CNPJ]'));
 assert.ok(piiCase.items[0].label.includes('[REDACTED_PHONE]'));
 assert.ok(piiCase.expiresAt);
 assert.match(piiCase.subjectPseudonym,/^sub_[a-f0-9]{32}$/);

 // Submete e valida bloqueio fail-closed de CPF/e-mail e redação de telefone/CNPJ na rejeição
 const submitted=await action(piiCase,'author','submit');
 assert.equal(submitted.status,200,submitted.value.error);
 assert.equal((await action(submitted.value,'reviewer','reject',{
  reason:`Devolvido ao contato ${rawEmail} CPF ${rawCpf}.`,
 })).status,400);
 const rejected=await action(submitted.value,'reviewer','reject',{
  reason:`Devolvido ao fornecedor ${rawCnpj} telefone ${rawPhone}.`,
 });
 assert.equal(rejected.status,200,rejected.value.error);
 assert.ok(rejected.value.rejection.includes('[REDACTED_CNPJ]'));
 assert.ok(rejected.value.rejection.includes('[REDACTED_PHONE]'));

 // Nenhum dado pessoal bruto pode existir em gov_cases, gov_journal ou gov_events
 const rawCaseRow=db().prepare('SELECT value, expires_at FROM gov_cases WHERE id=?').get(piiCase.id);
 assert.ok(Number.isSafeInteger(rawCaseRow.expires_at));
 const eventRows=db().prepare('SELECT payload FROM gov_events WHERE case_id=?').all(piiCase.id);
 const journalRows=db().prepare('SELECT value FROM gov_journal').all();
 const persistedBlob=[
  rawCaseRow.value,
  ...eventRows.map(r=>r.payload),
  ...journalRows.map(r=>r.value),
 ].join('\n');
 for(const pii of [rawCpf,rawCnpj,rawEmail,rawPhone]){
  assert.equal(persistedBlob.includes(pii),false,`PII bruto vazou para persistência: ${pii}`);
 }

 // Cadeia de evidências continua verificável antes da expiração
 const exported=await request(`govtech/cases/${piiCase.id}/export`,'reviewer');
 assert.equal(exported.status,200);
 assert.equal((await verifyGovBundle(exported.value,exported.value.checkpoint)).valid,true);

 // Chave pseudonimizada existe antes da expiração
 const keyBefore=db().prepare('SELECT * FROM gov_subject_keys WHERE case_id=?').get(piiCase.id);
 assert.ok(keyBefore);
 assert.equal(keyBefore.subject_pseudonym,piiCase.subjectPseudonym);

 // Cria um segundo caso com retenção mais longa para confirmar que não expira prematuramente
 const activeCreated=await request('govtech/cases','author',{...proposal,reference:'ACTIVE-2026/099',retentionDays:365});
 assert.equal(activeCreated.status,201);

 // Executa purga após a janela de retenção de 30 dias do primeiro caso
 const afterRetentionMs=rawCaseRow.expires_at+1000;
 const receipt=purgeExpiredGovTechRecords(db(),afterRetentionMs);
 assert.equal(receipt.scope,'govtech');
 assert.equal(receipt.policyStatus,'enforced');
 assert.equal(receipt.totalAnonymized,1);
 assert.equal(receipt.totalShredded,1);
 assert.match(receipt.digest,/^[a-f0-9]{64}$/);

 // Crypto-shredding destruiu a chave do titular expirado e preservou a do caso ativo
 assert.equal(db().prepare('SELECT * FROM gov_subject_keys WHERE case_id=?').get(piiCase.id),undefined);
 assert.ok(db().prepare('SELECT * FROM gov_subject_keys WHERE case_id=?').get(activeCreated.value.id));

 // Caso expirado foi anonimizado; triggers append-only e integridade da cadeia foram preservados
 const afterCase=JSON.parse(db().prepare('SELECT value FROM gov_cases WHERE id=?').get(piiCase.id).value);
 assert.equal(afterCase.anonymized,true);
 assert.equal(afterCase.title,'[ANONYMIZED]');
 assert.equal(afterCase.body,'[ANONYMIZED]');
 assert.equal(afterCase.authorId,piiCase.subjectPseudonym);

 const stateAfter=await request('govtech','owner');
 assert.equal(stateAfter.status,200);
 assert.equal(stateAfter.value.integrity,true);
 const retentionEvents=db().prepare("SELECT payload FROM gov_events WHERE json_extract(payload,'$.action')='retention-enforced'").all();
 assert.equal(retentionEvents.length,1);
 assert.equal(JSON.parse(retentionEvents[0].payload).receiptDigest,receipt.digest);
 assert.throws(()=>db().exec("DELETE FROM gov_events"),/append only/);
});

test('GovTech: expression indexes (EXPLAIN QUERY PLAN) and cursor pagination in govState',async()=>{
 assert.equal(GOV_STATE_CASE_LIMIT,100);
 assert.equal(GOV_STATE_JOURNAL_LIMIT,100);

 // Guardrail mecânico: helper ilimitado all() deve ser removido de lib/govtech.mjs
 const govtechSrc=readFileSync(join(cwd,'lib/govtech.mjs'),'utf8');
 assert.equal(/\bconst\s+all\s*=/.test(govtechSrc),false,'lib/govtech.mjs não deve manter o helper ilimitado all()');

 // 1. EXPLAIN QUERY PLAN deve usar índices de expressão em gov_cases (authorId e (status, agency))
 const explain=(sql)=>db().prepare(`EXPLAIN QUERY PLAN ${sql}`).all().map(r=>r.detail).join(' | ');
 const authorCasesPlan=explain("SELECT rowid, value FROM gov_cases WHERE json_extract(value, '$.authorId') = ? AND rowid < ? ORDER BY rowid DESC LIMIT ?");
 assert.match(authorCasesPlan,/USING INDEX gov_cases_author_id/i);
 const authorCountPlan=explain("SELECT COUNT(*) AS count FROM gov_cases WHERE json_extract(value, '$.authorId') = ?");
 assert.match(authorCountPlan,/USING COVERING INDEX gov_cases_author_id/i);
 const policyInvalidationPlan=explain("SELECT value FROM gov_cases WHERE json_extract(value, '$.status') = 'authorized' AND json_extract(value, '$.agency') = ? ORDER BY rowid DESC");
 assert.match(policyInvalidationPlan,/USING INDEX gov_cases_status_agency/i);
 const stopInvalidationPlan=explain("SELECT value FROM gov_cases WHERE json_extract(value, '$.status') = 'authorized' ORDER BY rowid DESC");
 assert.match(stopInvalidationPlan,/USING INDEX gov_cases_status_agency/i);
 const authorJournalPlan=explain("SELECT j.value FROM gov_journal j INNER JOIN gov_cases c ON c.id = j.case_id WHERE json_extract(c.value, '$.authorId') = ? ORDER BY j.rowid DESC LIMIT ?");
 assert.match(authorJournalPlan,/USING INDEX gov_cases_author_id/i);

 // 2. Popula mais de GOV_STATE_CASE_LIMIT (100) processos entre owner e author para validar paginação sem truncamento silencioso
 const ownerUser=(await request('govtech','owner')).value.user;
 const authorUser=(await request('govtech','author')).value.user;
 const existingTotal=db().prepare('SELECT COUNT(*) AS n FROM gov_cases').get().n;
 const toSeed=Math.max(12,GOV_STATE_CASE_LIMIT+15-existingTotal);
 transaction(()=>{
  const stmt=db().prepare('INSERT INTO gov_cases(id,value,expires_at) VALUES(?,?,?)');
  for(let i=0;i<toSeed;i++){
   const isAuthorCase=i%3===0;
   const id=`00000000-0000-4000-8000-${String(100000000000+i).slice(-12)}`;
   const record={
    ...proposal,
    id,
    title:`Processo paginado ${i}`,
    reference:`PAG-2026/${String(i).padStart(4,'0')}`,
    authorId:isAuthorCase?authorUser.id:ownerUser.id,
    createdAt:new Date(Date.now()+i*1000).toISOString(),
    revision:1,
    status:'draft',
    review:null,
    receipt:null,
    digest:'a'.repeat(64),
   };
   stmt.run(id,JSON.stringify(record),null);
  }
 });

 const totalCases=db().prepare('SELECT COUNT(*) AS n FROM gov_cases').get().n;
 const authorTotalCases=db().prepare("SELECT COUNT(*) AS n FROM gov_cases WHERE json_extract(value, '$.authorId') = ?").get(authorUser.id).n;
 assert.ok(totalCases>GOV_STATE_CASE_LIMIT,'base de teste deve exceder GOV_STATE_CASE_LIMIT');
 assert.ok(authorTotalCases>=5,'autor deve possuir múltiplos processos visíveis');

 // 3. Papéis elevados (owner e reviewer) recebem no máximo GOV_STATE_CASE_LIMIT por página com caseCount e nextCursor explícitos
 for(const role of ['owner','reviewer']){
  const firstPage=await request('govtech',role);
  assert.equal(firstPage.status,200);
  assert.equal(firstPage.value.caseCount,totalCases);
  assert.equal(firstPage.value.cases.length,GOV_STATE_CASE_LIMIT);
  assert.ok(typeof firstPage.value.nextCursor==='string'&&/^\d+$/.test(firstPage.value.nextCursor),'nextCursor deve ser rowid numérico em string');

  // Percorrer todas as páginas via cursor deve recuperar 100% dos casos sem duplicatas nem truncamento silencioso
  const seenIds=[];
  let cursor=null;
  let pages=0;
  do {
   const url=cursor?`govtech?limit=35&beforeRowid=${encodeURIComponent(cursor)}`:'govtech?limit=35';
   const page=await request(url,role);
   assert.equal(page.status,200);
   assert.equal(page.value.caseCount,totalCases);
   assert.ok(page.value.cases.length<=35);
   seenIds.push(...page.value.cases.map(item=>item.id));
   cursor=page.value.nextCursor;
   pages++;
   assert.ok(pages<=10,'paginação por cursor não deve entrar em laço infinito');
  } while(cursor!==null);
  assert.equal(seenIds.length,totalCases,`papel ${role} deve recuperar todos os ${totalCases} processos visíveis`);
  assert.equal(new Set(seenIds).size,totalCases,`papel ${role} não deve receber processos duplicados entre páginas`);
 }

 // 4. Autor só enxerga seus próprios processos e pagina sem truncamento silencioso
 const authorSeen=[];
 let authorCursor=null;
 let authorPages=0;
 do {
  const url=authorCursor?`govtech?limit=15&beforeRowid=${encodeURIComponent(authorCursor)}`:'govtech?limit=15';
  const page=await request(url,'author');
  assert.equal(page.status,200);
  assert.equal(page.value.caseCount,authorTotalCases);
  assert.ok(page.value.cases.length<=15);
  for(const item of page.value.cases){
   assert.equal(item.authorId,authorUser.id,'autor não pode visualizar processos de terceiros');
  }
  authorSeen.push(...page.value.cases.map(item=>item.id));
  authorCursor=page.value.nextCursor;
  authorPages++;
 } while(authorCursor!==null);
 assert.ok(authorPages>=2,'autor deve percorrer múltiplas páginas via nextCursor');
 assert.equal(authorSeen.length,authorTotalCases);
 assert.equal(new Set(authorSeen).size,authorTotalCases);

 // 5. Limite explícito de gov_journal via journalLimit (API direta e HTTP)
 const journalTotal=db().prepare('SELECT COUNT(*) AS n FROM gov_journal').get().n;
 assert.ok(journalTotal>=2);
 const limitedJournalDirect=govState(ownerUser,{caseLimit:5,journalLimit:1});
 assert.equal(limitedJournalDirect.cases.length,5);
 assert.equal(limitedJournalDirect.journal.length,1);
 const limitedJournalHttp=await request('govtech?limit=5&journalLimit=1','owner');
 assert.equal(limitedJournalHttp.status,200);
 assert.equal(limitedJournalHttp.value.cases.length,5);
 assert.equal(limitedJournalHttp.value.journal.length,1);

 // 6. Validação fail-closed (HTTP 400) para parâmetros de paginação inválidos
 for(const badOpts of [{caseLimit:0},{caseLimit:-1},{caseLimit:101},{caseLimit:'abc'},{beforeRowid:0},{beforeRowid:-5},{beforeRowid:'abc'},{journalLimit:0},{journalLimit:101}]){
  assert.throws(()=>govState(ownerUser,badOpts),err=>err?.status===400,`esperado status 400 em govState para ${JSON.stringify(badOpts)}`);
 }
 for(const badQuery of ['limit=101','beforeRowid=abc','journalLimit=0']){
  const res=await request(`govtech?${badQuery}`,'reviewer');
  assert.equal(res.status,400,`esperado HTTP 400 para ?${badQuery}`);
 }
});

test('GovTech: init executa DDL uma única vez por (connection, key) e permanece seguro sob rollback transacional',()=>{
 const conn=new DatabaseSync(':memory:');
 const conn2=new DatabaseSync(':memory:');
 try{
  let ddlExecs=0;
  const origExec=conn.exec.bind(conn);
  conn.exec=sql=>{
   if(typeof sql==='string'&&/CREATE\s+(?:TABLE|INDEX|TRIGGER)/i.test(sql)) ddlExecs++;
   return origExec(sql);
  };

  // 1. Rollback transacional não pode marcar o schema como inicializado
  origExec('BEGIN IMMEDIATE');
  assert.equal(conn.isTransaction,true);
  assert.equal(govEventIntegrity(conn),true);
  assert.ok(ddlExecs>0);
  assert.ok(conn.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='gov_events'").get());
  origExec('ROLLBACK');
  assert.equal(conn.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='gov_events'").get(),undefined);

  // 2. Próxima chamada fora de transação recria o schema e marca (conn, 'govtech')
  const beforeCommitInit=ddlExecs;
  assert.equal(govEventIntegrity(conn),true);
  assert.ok(ddlExecs>beforeCommitInit,'schema govtech deve ser recriado após rollback transacional');
  assert.ok(conn.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='gov_events'").get());
  assert.ok(conn.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='gov_config'").get());

  // 3. Chamadas subsequentes na mesma conexão não reexecutam DDL
  const afterCommitInit=ddlExecs;
  assert.equal(govEventIntegrity(conn),true);
  assert.equal(govEventIntegrity(conn),true);
  assert.equal(ddlExecs,afterCommitInit,'govtech init não deve reexecutar DDL na mesma conexão');

  // 4. Outra conexão ainda inicializa independentemente uma única vez
  let ddlExecs2=0;
  const origExec2=conn2.exec.bind(conn2);
  conn2.exec=sql=>{
   if(typeof sql==='string'&&/CREATE\s+(?:TABLE|INDEX|TRIGGER)/i.test(sql)) ddlExecs2++;
   return origExec2(sql);
  };
  assert.equal(govEventIntegrity(conn2),true);
  assert.ok(ddlExecs2>0);
  const afterConn2Init=ddlExecs2;
  assert.equal(govEventIntegrity(conn2),true);
  assert.equal(ddlExecs2,afterConn2Init);
 }finally{
  conn.close();
  conn2.close();
 }
});

test('GovTech: govState e govSettings usam índices SQLite sem SCAN em gov_cases/gov_journal e preservam isolamento por autor',async ()=>{
 const allUsers=accounts().map(publicUser);
 const ownerUser=allUsers.find(u=>u.role==='owner');
 const authorUser=allUsers.find(u=>u.role==='author');
 const reviewerUser=allUsers.find(u=>u.role==='reviewer');
 assert.ok(ownerUser&&authorUser&&reviewerUser,'usuários padrão owner/author/reviewer devem existir');
 const reviewerPrivateKey=readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR,'reviewer.private.pem'));
 const approveDirect=async caseRecord=>{
  const ch=govChallenge(reviewerUser,caseRecord.id);
  const signature=sign(null,Buffer.from(ch.statement),reviewerPrivateKey).toString('base64');
  return govAction(reviewerUser,caseRecord.id,{revision:caseRecord.revision,action:'approve',statement:ch.statement,signature});
 };

 // Garante inicialização do schema GovTech na conexão principal
 govState(ownerUser);

 // 1. Contrato de índices de expressão em gov_cases
 const govIndexes=db()
  .prepare("SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='gov_cases' AND name IN ('gov_cases_author_id','gov_cases_status_agency')")
  .all()
  .map(row=>row.name);
 assert.ok(govIndexes.includes('gov_cases_author_id'),`índice ausente: gov_cases_author_id (${govIndexes.join(', ')})`);
 assert.ok(govIndexes.includes('gov_cases_status_agency'),`índice ausente: gov_cases_status_agency (${govIndexes.join(', ')})`);

 // 2. Contrato de planos EXPLAIN QUERY PLAN sem SCAN em gov_cases nem gov_journal
 const authorCasesPlan=db()
  .prepare("EXPLAIN QUERY PLAN SELECT value FROM gov_cases WHERE json_extract(value, '$.authorId') = ? ORDER BY rowid DESC")
  .all('author-probe')
  .map(row=>row.detail)
  .join('\n');
 assert.ok(authorCasesPlan.includes('SEARCH gov_cases USING INDEX gov_cases_author_id'),`plano inesperado para gov_cases por autor:\n${authorCasesPlan}`);
 assert.equal(authorCasesPlan.includes('SCAN gov_cases'),false,`SCAN gov_cases proibido:\n${authorCasesPlan}`);

 const authorJournalPlan=db()
  .prepare("EXPLAIN QUERY PLAN SELECT j.value FROM gov_journal j JOIN gov_cases c ON c.id = j.case_id WHERE json_extract(c.value, '$.authorId') = ? ORDER BY j.rowid DESC")
  .all('author-probe')
  .map(row=>row.detail)
  .join('\n');
 assert.ok(authorJournalPlan.includes('SEARCH c USING INDEX gov_cases_author_id'),`plano inesperado para JOIN gov_cases:\n${authorJournalPlan}`);
 assert.ok(authorJournalPlan.includes('SEARCH j USING INDEX sqlite_autoindex_gov_journal_2'),`plano inesperado para JOIN gov_journal:\n${authorJournalPlan}`);
 assert.equal(/\bSCAN (?:gov_cases|gov_journal|c|j)\b/.test(authorJournalPlan),false,`SCAN proibido no JOIN gov_journal:\n${authorJournalPlan}`);

 const stopCasesPlan=db()
  .prepare("EXPLAIN QUERY PLAN SELECT value FROM gov_cases WHERE json_extract(value, '$.status') = 'authorized' ORDER BY rowid DESC")
  .all()
  .map(row=>row.detail)
  .join('\n');
 assert.ok(stopCasesPlan.includes('SEARCH gov_cases USING INDEX gov_cases_status_agency'),`plano inesperado para stop:\n${stopCasesPlan}`);
 assert.equal(stopCasesPlan.includes('SCAN gov_cases'),false,`SCAN gov_cases proibido em stop:\n${stopCasesPlan}`);

 const policyCasesPlan=db()
  .prepare("EXPLAIN QUERY PLAN SELECT value FROM gov_cases WHERE json_extract(value, '$.status') = 'authorized' AND json_extract(value, '$.agency') = ? ORDER BY rowid DESC")
  .all('inovacao')
  .map(row=>row.detail)
  .join('\n');
 assert.ok(policyCasesPlan.includes('SEARCH gov_cases USING INDEX gov_cases_status_agency'),`plano inesperado para policy:\n${policyCasesPlan}`);
 assert.equal(policyCasesPlan.includes('SCAN gov_cases'),false,`SCAN gov_cases proibido em policy:\n${policyCasesPlan}`);

 // 3. Isolamento fail-closed por autor em gov_cases e gov_journal + visibilidade integral para owner/reviewer
 let ownerExecCase=govCreate(ownerUser,{...proposal,reference:'SYNTH-2026/IDX-OWNER-EXEC',agency:'fazenda',title:'Execução restrita de governança'});
 ownerExecCase=await govAction(ownerUser,ownerExecCase.id,{revision:ownerExecCase.revision,action:'submit'});
 ownerExecCase=await approveDirect(ownerExecCase);
 ownerExecCase=await govAction(ownerUser,ownerExecCase.id,{revision:ownerExecCase.revision,action:'execute'});
 assert.equal(ownerExecCase.status,'executed');

 let authorExecCase=govCreate(authorUser,{...proposal,reference:'SYNTH-2026/IDX-AUTHOR-EXEC',agency:'inovacao',title:'Execução restrita de autoria'});
 authorExecCase=await govAction(authorUser,authorExecCase.id,{revision:authorExecCase.revision,action:'submit'});
 authorExecCase=await approveDirect(authorExecCase);
 authorExecCase=await govAction(ownerUser,authorExecCase.id,{revision:authorExecCase.revision,action:'execute'});
 assert.equal(authorExecCase.status,'executed');

 const authorState=govState(authorUser);
 const ownerState=govState(ownerUser);
 const reviewerState=govState(reviewerUser);

 // Autor vê somente seus próprios casos e entradas de gov_journal (nunca vaza journal de outro autor)
 assert.ok(authorState.cases.some(item=>item.id===authorExecCase.id));
 assert.equal(authorState.cases.some(item=>item.id===ownerExecCase.id),false);
 assert.equal(authorState.cases.every(item=>item.authorId===authorUser.id),true);
 assert.ok(authorState.journal.some(entry=>entry.caseId===authorExecCase.id));
 assert.equal(authorState.journal.some(entry=>entry.caseId===ownerExecCase.id),false,'author não pode receber gov_journal de outro autor');
 assert.deepEqual(authorState.events,[]);

 // owner e reviewer mantêm visibilidade integral e limite determinístico de eventos
 for(const elevatedState of [ownerState,reviewerState]){
  assert.ok(elevatedState.cases.some(item=>item.id===ownerExecCase.id));
  assert.ok(elevatedState.cases.some(item=>item.id===authorExecCase.id));
  assert.ok(elevatedState.journal.some(entry=>entry.caseId===ownerExecCase.id));
  assert.ok(elevatedState.journal.some(entry=>entry.caseId===authorExecCase.id));
  assert.ok(elevatedState.events.length<=GOV_STATE_EVENT_LIMIT);
  assert.equal(elevatedState.integrity,true);
 }

 // 4. govSettings (policy e stop) usa consultas indexadas mantendo escopo por órgão e integridade de gov_events
 let fazendaAuth=govCreate(authorUser,{...proposal,reference:'SYNTH-2026/IDX-FAZENDA',agency:'fazenda',title:'Autorizado fazenda para teste de índice'});
 fazendaAuth=await govAction(authorUser,fazendaAuth.id,{revision:fazendaAuth.revision,action:'submit'});
 fazendaAuth=await approveDirect(fazendaAuth);
 assert.equal(fazendaAuth.status,'authorized');

 let seadAuth=govCreate(ownerUser,{...proposal,reference:'SYNTH-2026/IDX-SEAD',agency:'administracao',title:'Autorizado administração para teste de índice'});
 seadAuth=await govAction(ownerUser,seadAuth.id,{revision:seadAuth.revision,action:'submit'});
 seadAuth=await approveDirect(seadAuth);
 assert.equal(seadAuth.status,'authorized');

 const cfgBefore=govState(ownerUser).config;
 const policyCfg=govSettings(ownerUser,{action:'policy',revision:cfgBefore.revision,agency:'fazenda',limit:8000000,humanAbove:400000});
 const afterPolicyCases=govState(ownerUser).cases;
 assert.equal(afterPolicyCases.find(item=>item.id===fazendaAuth.id).status,'revalidation_required');
 assert.equal(afterPolicyCases.find(item=>item.id===seadAuth.id).status,'authorized');

 const stopCfg=govSettings(ownerUser,{action:'stop',revision:policyCfg.revision,stopped:true});
 const afterStopCases=govState(ownerUser).cases;
 assert.equal(afterStopCases.find(item=>item.id===seadAuth.id).status,'revalidation_required');

 // Retoma operação normal e confirma integridade da cadeia gov_events
 govSettings(ownerUser,{action:'stop',revision:stopCfg.revision,stopped:false});
 assert.equal(govEventIntegrity(db()),true);
});

test('govCreate rejects explicit PII obfuscated with Unicode Cf, dashes, NBSP, and fullwidth digits',async()=>{
 const govtechSrc=readFileSync(join(cwd,'lib/govtech.mjs'),'utf8');
 for(const forbidden of [
  /\bEMAIL_PATTERN\b/,
  /\bFORMATTED_CPF_PATTERN\b/,
  /\bLABELED_CPF_PATTERN\b/,
  /\bRAW_ELEVEN_DIGITS_PATTERN\b/,
  /\bfunction\s+isValidCpfDigits\b/,
 ]){
  assert.equal(forbidden.test(govtechSrc),false,`lib/govtech.mjs não deve manter detector duplicado (${forbidden})`);
 }
 assert.match(govtechSrc,/\bhasExplicitPii\b/,'lib/govtech.mjs deve delegar detecção de PII para hasExplicitPii de lgpd-retention.mjs');

 const authorUser=accounts().map(publicUser).find(u=>u.role==='author');
 assert.ok(authorUser);

 const casesBefore=db().prepare('SELECT COUNT(*) AS n FROM gov_cases').get().n;
 const eventsBefore=db().prepare('SELECT COUNT(*) AS n FROM gov_events').get().n;

 const obfuscatedPayloads=[
  {title:'Atendimento CPF 123\u200B.456.789\u201301'},
  {reference:'CPF\u2014123\u00AD.456.789\u221201'},
  {body:'Protocolo com CPF fullwidth \uFF11\uFF12\uFF13\uFF0E\uFF14\uFF15\uFF16\uFF0E\uFF17\uFF18\uFF19\uFF0D\uFF10\uFF11 em anexo.'},
  {body:'Protocolo com CPF\u00A0\uFF11\uFF12\uFF13\uFF14\uFF15\uFF16\uFF17\uFF18\uFF19\uFF10\uFF11 rotulado.'},
  {body:'Titular validado \uFF15\uFF12\uFF19\u200B\uFF19\uFF18\uFF12\u00AD\uFF12\uFF14\uFF17\uFEFF\uFF12\uFF15 sem máscara.'},
  {title:'Contato joao\u200B.silva@empresa.com.br para retorno'},
  {body:'Enviar recibo para maria\u00AD.souza\uFF20empresa\uFF0Ecom\uFF0Ebr após conferência.'},
  {items:[{label:'Notificação ana\u2060.lima@orgao.gov.br',amount:1000}]},
 ];

 for(const override of obfuscatedPayloads){
  assert.throws(
   ()=>govCreate(authorUser,{...proposal,...override}),
   err=>err?.status===400,
   `govCreate deve rejeitar PII ofuscado com HTTP 400: ${JSON.stringify(override)}`,
  );
 }
 const httpRes=await request('govtech/cases','owner',{...proposal,title:'Contato joao\u200B.silva@empresa.com.br para retorno'});
 assert.equal(httpRes.status,400,'POST /api/govtech/cases deve rejeitar PII ofuscado com HTTP 400');

 assert.equal(db().prepare('SELECT COUNT(*) AS n FROM gov_cases').get().n,casesBefore,'nenhum registro deve ser persistido em gov_cases ao rejeitar PII ofuscado');
 assert.equal(db().prepare('SELECT COUNT(*) AS n FROM gov_events').get().n,eventsBefore,'nenhum evento deve ser persistido em gov_events ao rejeitar PII ofuscado');

 // CNPJ e telefone ofuscados também passam pela normalização pré-scan e são redigidos sem vazamento parcial
 const obfuscatedCnpj='\uFF11\uFF12\u200B\uFF0E\uFF13\uFF14\uFF15\uFF0E\uFF16\uFF17\uFF18\uFF0F\uFF10\uFF10\uFF10\uFF11\u2014\uFF19\uFF19';
 const obfuscatedPhone='\uFF08\uFF11\uFF11\uFF09\u00A0\uFF19\uFF18\uFF17\uFF16\uFF15\u2013\uFF14\uFF13\uFF12\uFF11';
 const created=govCreate(authorUser,{
  ...proposal,
  title:`Fornecedor ${obfuscatedCnpj}`,
  reference:'SYNTH-2026/OBF-OK',
  body:`Contato comercial ${obfuscatedPhone} referente ao CNPJ ${obfuscatedCnpj}.`,
 });
 assert.ok(created.title.includes('[REDACTED_CNPJ]'));
 assert.ok(created.body.includes('[REDACTED_CNPJ]'));
 assert.ok(created.body.includes('[REDACTED_PHONE]'));
 assert.equal(created.body.includes(obfuscatedCnpj),false);
 assert.equal(created.body.includes(obfuscatedPhone),false);
});

test('GovTech: GET govtech/cases/:id retorna processo paginado com isolamento de autor e 404 fail-closed',async()=>{
 resetAuthProtection();
 for(const role of ['owner','author','reviewer']){
  if(!cookies[role]){
   const login=await request('login',role,credentials.find(c=>c.email.startsWith(role+'@')));
   assert.equal(login.status,200);
   cookies[role]=login.response.headers.get('set-cookie').split(';')[0];
  }
 }
 const allUsers=accounts().map(publicUser);
 const ownerUser=allUsers.find(u=>u.role==='owner');
 const authorUser=allUsers.find(u=>u.role==='author');
 const reviewerUser=allUsers.find(u=>u.role==='reviewer');
 govState(ownerUser);

 // Garante um processo do autor e um do owner fora da primeira página (GOV_STATE_CASE_LIMIT)
 const olderAuthorCase=govCreate(authorUser,{...proposal,reference:'PAG-GET/AUTHOR-OLD',title:'Processo antigo do autor fora da primeira página'});
 const olderOwnerCase=govCreate(ownerUser,{...proposal,reference:'PAG-GET/OWNER-OLD',title:'Processo antigo da governança fora da primeira página'});
 transaction(()=>{
  const stmt=db().prepare('INSERT INTO gov_cases(id,value,expires_at) VALUES(?,?,?)');
  for(let i=0;i<GOV_STATE_CASE_LIMIT+5;i++){
   const id=`00000000-0000-4000-9000-${String(100000000000+i).slice(-12)}`;
   const record={
    ...proposal,
    id,
    title:`Processo de preenchimento ${i}`,
    reference:`FILL-2026/${String(i).padStart(4,'0')}`,
    authorId:i%2===0?authorUser.id:ownerUser.id,
    createdAt:new Date(Date.now()+i*1000).toISOString(),
    revision:1,
    status:'draft',
    review:null,
    receipt:null,
    digest:'b'.repeat(64),
   };
   stmt.run(id,JSON.stringify(record),null);
  }
 });

 // Confirma que ambos os processos estão fora da primeira página de GET /api/govtech
 const firstPage=await request('govtech','owner');
 assert.equal(firstPage.status,200);
 assert.equal(firstPage.value.cases.some(item=>item.id===olderAuthorCase.id),false);
 assert.equal(firstPage.value.cases.some(item=>item.id===olderOwnerCase.id),false);
 assert.ok(firstPage.value.nextCursor,'primeira página deve expor nextCursor');

 // 1. Não autenticado recebe 401
 assert.equal((await request(`govtech/cases/${olderAuthorCase.id}`)).status,401);

 // 2. Papéis elevados (owner e reviewer) conseguem ler qualquer processo paginado por ID
 for(const role of ['owner','reviewer']){
  const resAuthor=await request(`govtech/cases/${olderAuthorCase.id}`,role);
  assert.equal(resAuthor.status,200,resAuthor.value.error);
  assert.equal(resAuthor.value.id,olderAuthorCase.id);
  assert.equal(resAuthor.value.title,olderAuthorCase.title);

  const resOwner=await request(`govtech/cases/${olderOwnerCase.id}`,role);
  assert.equal(resOwner.status,200,resOwner.value.error);
  assert.equal(resOwner.value.id,olderOwnerCase.id);
  assert.equal(resOwner.value.title,olderOwnerCase.title);
 }

 // 3. Autor lê o próprio processo paginado e recebe 404 fail-closed para processo de outro autor
 const authorOwnRes=await request(`govtech/cases/${olderAuthorCase.id}`,'author');
 assert.equal(authorOwnRes.status,200,authorOwnRes.value.error);
 assert.equal(authorOwnRes.value.id,olderAuthorCase.id);
 assert.equal(authorOwnRes.value.authorId,authorUser.id);

 const authorOtherRes=await request(`govtech/cases/${olderOwnerCase.id}`,'author');
 assert.equal(authorOtherRes.status,404,'autor não pode ler processo de outro autor via GET govtech/cases/:id');

 // 4. UUID inexistente retorna 404 fail-closed para todos os papéis
 const missingId='00000000-0000-4000-8000-000000000000';
 for(const role of ['owner','reviewer','author']){
  const resMissing=await request(`govtech/cases/${missingId}`,role);
  assert.equal(resMissing.status,404,`esperado 404 fail-closed para UUID inexistente (${role})`);
 }

 // 5. Contrato direto de govRead(user, id) com isolamento e 404 fail-closed
 assert.equal(govRead(ownerUser,olderAuthorCase.id).id,olderAuthorCase.id);
 assert.equal(govRead(reviewerUser,olderOwnerCase.id).id,olderOwnerCase.id);
 assert.equal(govRead(authorUser,olderAuthorCase.id).id,olderAuthorCase.id);
 assert.throws(()=>govRead(authorUser,olderOwnerCase.id),err=>err?.status===404);
 assert.throws(()=>govRead(ownerUser,missingId),err=>err?.status===404);
});
