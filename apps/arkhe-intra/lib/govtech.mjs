import { createHash, randomUUID } from 'node:crypto';
import { createHashChainIntegrityChecker, db, runSchemaInitOnce, transaction } from './store.mjs';
import { externalRelease, qualifications } from './govtech-gates.mjs';
import {
  createRuntimeClientFromEnv,
  validateRuntimeClient,
  verifyRuntimeReceiptWithWasm,
} from './runtime-client.mjs';
import {
  DAY_MS,
  DEFAULT_GOVTECH_RETENTION_DAYS,
  RETENTION_POLICY_VERSION,
  buildPurgeReceipt,
  createRetentionPolicy,
  deriveSubjectPseudonym,
  generateSubjectKeyMaterial,
  hasExplicitPii,
  normalizeNowMs,
  redactPiiText,
  redactPiiValue,
} from './lgpd-retention.mjs';
/**
 * Contrato de bloqueio fail-closed na entrada de `govtech.mjs`: padrões explícitos
 * de CPF ou e-mail são rejeitados com HTTP 400 sem alterar o schema append-only de `gov_events`.
 */
export const GOVTECH_PII_GUARD_STATUS = 400;
/**
 * Limite canônico de eventos recentes retornados por `govState` para papéis elevados
 * (`owner` e `reviewer`), lidos em ordem decrescente de `seq`.
 */
export const GOV_STATE_EVENT_LIMIT = 100;
/**
 * Limite canônico de processos retornados por página em `govState`,
 * espelhando `GOV_STATE_EVENT_LIMIT` com paginação explícita por cursor (`beforeRowid`).
 */
export const GOV_STATE_CASE_LIMIT = 100;
/**
 * Limite canônico de recibos recentes do `gov_journal` retornados por `govState`.
 */
export const GOV_STATE_JOURNAL_LIMIT = 100;
export const govtechRetentionPolicy = createRetentionPolicy({
  id: 'govtech-cases-crypto-shred',
  scope: 'govtech',
  table: 'gov_cases',
  policyStatus: 'enforced',
  strategy: 'crypto-shred-anonymize',
  retentionDays: DEFAULT_GOVTECH_RETENTION_DAYS,
});
const fail = (ok, status, message) => { if (!ok) throw Object.assign(new Error(message), { status }); };
const hash = value => createHash('sha256').update(value).digest('hex');
const zero = '0'.repeat(64);
export const agencies = [{ id:'administracao', name:'Secretaria de Administração', short:'SEAD' }, { id:'fazenda', name:'Secretaria da Fazenda', short:'SEFAZ' }, { id:'inovacao', name:'Secretaria de Ciência e Tecnologia', short:'SECTI' }];
export const kinds = [{ id:'despesa', name:'Liquidação de despesa', target:'SIAFE · simulador' }, { id:'licitacao', name:'Triagem de licitação', target:'e-GP · simulador' }, { id:'atendimento', name:'Atendimento ao cidadão', target:'gov.br · simulador' }];
const elevated = user => ['owner','reviewer'].includes(user.role);
const checkGovEventsIntegrity = createHashChainIntegrityChecker({
  table: 'gov_events',
  payloadColumn: 'payload',
  genesisHash: zero,
  hashFn: hash,
});
function init(connection = db()) {
  runSchemaInitOnce(connection, 'govtech', conn => {
    conn.exec(`CREATE TABLE IF NOT EXISTS gov_config(id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS gov_pilot(id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS gov_cases(id TEXT PRIMARY KEY, value TEXT NOT NULL, expires_at INTEGER);
      CREATE TABLE IF NOT EXISTS gov_subject_keys(case_id TEXT PRIMARY KEY REFERENCES gov_cases(id), subject_pseudonym TEXT NOT NULL, key_material TEXT NOT NULL, created_at TEXT NOT NULL, expires_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS gov_journal(operation_id TEXT PRIMARY KEY, case_id TEXT NOT NULL UNIQUE REFERENCES gov_cases(id), value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS gov_events(seq INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL, payload TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL);
      CREATE TRIGGER IF NOT EXISTS gov_event_no_update BEFORE UPDATE ON gov_events BEGIN SELECT RAISE(ABORT,'append only'); END;
      CREATE TRIGGER IF NOT EXISTS gov_event_no_delete BEFORE DELETE ON gov_events BEGIN SELECT RAISE(ABORT,'append only'); END;`);
    const caseColumns = new Set(conn.prepare('PRAGMA table_info(gov_cases)').all().map(col => col.name));
    if (!caseColumns.has('expires_at')) {
      conn.exec('ALTER TABLE gov_cases ADD COLUMN expires_at INTEGER');
    }
    conn.exec(`CREATE INDEX IF NOT EXISTS gov_cases_expires_at ON gov_cases(expires_at);
      CREATE INDEX IF NOT EXISTS gov_cases_author_id ON gov_cases(json_extract(value, '$.authorId'));
      CREATE INDEX IF NOT EXISTS gov_cases_status_agency ON gov_cases(json_extract(value, '$.status'), json_extract(value, '$.agency'));
      CREATE INDEX IF NOT EXISTS gov_subject_keys_expires_at ON gov_subject_keys(expires_at);`);
    const value = { revision:1, stopped:false, policies:agencies.map(a => ({ agency:a.id, limit:10000000, humanAbove:500000, maxItems:256 })) };
    conn.prepare('INSERT OR IGNORE INTO gov_config VALUES(1,?)').run(JSON.stringify(value));
    conn.prepare('INSERT OR IGNORE INTO gov_pilot VALUES(1,?)').run(JSON.stringify({revision:1,owner:'',targetDate:'',notes:'',controls:['problem','identity','connector','data','recovery'].map(id=>({id,state:'pending',evidence:''}))}));
  });
}
const config = () => JSON.parse(db().prepare('SELECT value FROM gov_config WHERE id=1').get().value);
const save = (c, expiresAtMs = c.expiresAt ? Date.parse(c.expiresAt) : null, connection = db()) =>
  connection.prepare('INSERT INTO gov_cases(id,value,expires_at) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET value=excluded.value, expires_at=COALESCE(excluded.expires_at, gov_cases.expires_at)')
    .run(c.id, JSON.stringify(c), Number.isFinite(expiresAtMs) ? expiresAtMs : null);
function parsePositiveIntOption(value, name, max = Number.MAX_SAFE_INTEGER) {
  if (value === undefined || value === null || value === '') return null;
  const parsed = typeof value === 'string' && /^\d+$/.test(value.trim()) ? Number(value.trim()) : value;
  fail(Number.isSafeInteger(parsed) && parsed >= 1 && parsed <= max, 400, `Parâmetro ${name} inválido.`);
  return parsed;
}
function read(user, id) {
  const row = db().prepare('SELECT value FROM gov_cases WHERE id = ?').get(id);
  const c = row ? JSON.parse(row.value) : null;
  fail(c && (elevated(user) || c.authorId === user.id), 404, 'Processo não encontrado.');
  return c;
}
function append(user,action,c,payload={},connection=db()) {
  const previous=connection.prepare('SELECT hash FROM gov_events ORDER BY seq DESC LIMIT 1').get()?.hash||zero;
  const sanitizedPayload=redactPiiValue(payload);
  const value=JSON.stringify({domain:'arkhe-govtech/event/v1',at:new Date().toISOString(),actor:user.id,action,caseId:c?.id||null,caseDigest:c?hash(JSON.stringify(c)):null,...sanitizedPayload});
  connection.prepare('INSERT INTO gov_events(case_id,payload,previous,hash) VALUES(?,?,?,?)').run(c?.id||'',value,previous,hash(previous+'\n'+value));
}
const commitment = c => hash(JSON.stringify({ domain:'arkhe-govtech/proposal/v1',id:c.id,agency:c.agency,kind:c.kind,title:c.title,reference:c.reference,body:c.body,items:c.items,sourceDigest:c.sourceDigest,authorId:c.authorId }));
function validate(user,c,cfg=config()) {
  const p=cfg.policies.find(p=>p.agency===c.agency);
  fail(!cfg.stopped,409,'Parada de emergência ativa.');
  fail(p,409,'Política do órgão ausente.');
  fail(c.items.length<=p.maxItems,400,'Quantidade de itens acima da política.');
  const total=c.items.reduce((s,i)=>s+i.amount,0);
  fail(Number.isSafeInteger(total)&&total<=p.limit,409,'Valor total acima da alçada permitida.');
  fail(commitment(c)===c.digest,409,'Proposta divergente do compromisso.');
  return {domain:'arkhe-govtech/budget-check/v1',algorithm:'sha256',policyDigest:hash(JSON.stringify(p)),policyRevision:cfg.revision,proposalDigest:c.digest,total,limit:p.limit,humanRequired:true,prefixTotals:c.items.reduce((a,i)=>[...a,a.at(-1)+i.amount],[0]),scope:'Aritmética local; não comprova autenticidade ou legalidade dos insumos.'};
}
function containsExplicitPii(value) {
  return hasExplicitPii(value, { categories: ['cpf', 'email'] });
}
function rejectExplicitPii(value, name) {
  fail(!containsExplicitPii(value), GOVTECH_PII_GUARD_STATUS, `Campo ${name} não pode conter CPF ou e-mail explícito.`);
}
function text(value,min,max,name,{allowPii=false}={}) { fail(typeof value==='string'&&value.trim().length>=min&&value.length<=max,400,`Campo ${name} inválido.`);const trimmed=value.trim();if(!allowPii)rejectExplicitPii(trimmed,name);return trimmed; }
/**
 * Verifica a integridade da cadeia SHA-256 append-only de `gov_events` por conexão SQLite.
 * Contrato: verificação incremental via watermark em `WeakMap` por conexão, com fallback
 * para varredura completa quando `count`/`maxSeq` encolhe ou há divergência na contagem,
 * sem avançar ou invalidar o watermark persistido enquanto `connection.isTransaction` estiver ativa.
 */
export function govEventIntegrity(connection = db()) {
  init(connection);
  return checkGovEventsIntegrity(connection);
}
export function govRead(user, id) {
  init();
  return read(user, id);
}
export function govState(user, { caseLimit = GOV_STATE_CASE_LIMIT, journalLimit = GOV_STATE_JOURNAL_LIMIT, beforeRowid = null } = {}) {
  const parsedCaseLimit = parsePositiveIntOption(caseLimit, 'caseLimit', GOV_STATE_CASE_LIMIT);
  fail(parsedCaseLimit !== null, 400, 'Parâmetro caseLimit inválido.');
  const parsedJournalLimit = parsePositiveIntOption(journalLimit, 'journalLimit', GOV_STATE_JOURNAL_LIMIT);
  fail(parsedJournalLimit !== null, 400, 'Parâmetro journalLimit inválido.');
  const parsedBeforeRowid = parsePositiveIntOption(beforeRowid, 'beforeRowid');
  const connection = db();
  init(connection);
  const cfg = config();
  const isElevated = elevated(user);
  const caseCount = isElevated
    ? connection.prepare('SELECT COUNT(*) AS count FROM gov_cases').get().count
    : connection.prepare("SELECT COUNT(*) AS count FROM gov_cases WHERE json_extract(value, '$.authorId') = ?").get(user.id).count;
  const caseRows = isElevated
    ? (parsedBeforeRowid !== null
        ? connection.prepare('SELECT rowid, value FROM gov_cases WHERE rowid < ? ORDER BY rowid DESC LIMIT ?').all(parsedBeforeRowid, parsedCaseLimit + 1)
        : connection.prepare('SELECT rowid, value FROM gov_cases ORDER BY rowid DESC LIMIT ?').all(parsedCaseLimit + 1))
    : (parsedBeforeRowid !== null
        ? connection.prepare("SELECT rowid, value FROM gov_cases WHERE json_extract(value, '$.authorId') = ? AND rowid < ? ORDER BY rowid DESC LIMIT ?").all(user.id, parsedBeforeRowid, parsedCaseLimit + 1)
        : connection.prepare("SELECT rowid, value FROM gov_cases WHERE json_extract(value, '$.authorId') = ? ORDER BY rowid DESC LIMIT ?").all(user.id, parsedCaseLimit + 1));
  const hasMoreCases = caseRows.length > parsedCaseLimit;
  const pageRows = hasMoreCases ? caseRows.slice(0, parsedCaseLimit) : caseRows;
  const cases = pageRows.map(r => JSON.parse(r.value));
  const nextCursor = hasMoreCases && pageRows.length > 0 ? String(pageRows.at(-1).rowid) : null;
  const integrity = govEventIntegrity(connection);
  const eventCount = connection.prepare('SELECT COUNT(*) AS count FROM gov_events').get().count;
  const events = isElevated
    ? connection.prepare('SELECT * FROM gov_events ORDER BY seq DESC LIMIT ?').all(GOV_STATE_EVENT_LIMIT).map(e => ({ ...e, event: JSON.parse(e.payload) }))
    : [];
  const journal = isElevated
    ? connection.prepare('SELECT value FROM gov_journal ORDER BY rowid DESC LIMIT ?').all(parsedJournalLimit).map(r => JSON.parse(r.value))
    : connection
        .prepare("SELECT j.value FROM gov_journal j INNER JOIN gov_cases c ON c.id = j.case_id WHERE json_extract(c.value, '$.authorId') = ? ORDER BY j.rowid DESC LIMIT ?")
        .all(user.id, parsedJournalLimit)
        .map(r => JSON.parse(r.value));
  return { user, agencies, kinds, config: cfg, cases, caseCount, nextCursor, pilot: isElevated ? JSON.parse(connection.prepare('SELECT value FROM gov_pilot WHERE id=1').get().value) : null, integrity, eventCount, events, journal, mode: 'synthetic', organizationMode: 'single-org', qualifications, connectors: [{ name: 'SIAFE / e-GP / SEI', state: 'Simulado', detail: 'Execução local persistente; nenhum ato enviado ao Estado.' }, { name: 'gov.br / ICP-Brasil', state: 'Pendente', detail: 'Sessão local e assinatura Ed25519; sem identidade jurídica validada.' }, { name: 'TEE / HSM nacional', state: 'Pendente', detail: 'Infraestrutura protegida não provisionada.' }, { name: 'SCITT / WIMSE / pós-quântica', state: 'Planejado', detail: 'Sem declaração de conformidade ou envelope híbrido.' }] };
}
export function govPilot(user,input) {
  init();fail(user.role==='owner',403,'Plano de piloto exige governança.');
  return transaction(()=>{const old=JSON.parse(db().prepare('SELECT value FROM gov_pilot WHERE id=1').get().value);
    fail(input.revision===old.revision,409,'Plano alterado; recarregue a página.');
    fail(typeof input.owner==='string'&&input.owner.length<=160&&typeof input.notes==='string'&&input.notes.length<=4000,400,'Responsável ou observações inválidos.');
    rejectExplicitPii(input.owner,'responsável');
    rejectExplicitPii(input.notes,'observações');
    fail(typeof input.targetDate==='string'&&(input.targetDate===''||(/^\d{4}-\d{2}-\d{2}$/.test(input.targetDate)&&!Number.isNaN(Date.parse(input.targetDate))&&new Date(input.targetDate).toISOString().slice(0,10)===input.targetDate)),400,'Data inválida.');
    fail(Array.isArray(input.controls)&&input.controls.length===5,400,'Informe os cinco controles.');
    const controls=old.controls.map(({id})=>{const matches=input.controls.filter(c=>c?.id===id);fail(matches.length===1,400,'Controle ausente ou duplicado.');const c=matches[0];fail(['pending','progress','documented'].includes(c.state)&&typeof c.evidence==='string'&&c.evidence.length<=1500,400,'Controle inválido.');rejectExplicitPii(c.evidence,'evidência');fail(c.state!=='documented'||c.evidence.trim().length>=15,400,'Controle documentado exige referência de evidência.');return {id,state:c.state,evidence:redactPiiText(c.evidence.trim()).text};});
    const value={revision:old.revision+1,owner:redactPiiText(input.owner.trim()).text,targetDate:input.targetDate,notes:redactPiiText(input.notes.trim()).text,controls,updatedAt:new Date().toISOString(),updatedBy:user.id};
    db().prepare('UPDATE gov_pilot SET value=? WHERE id=1').run(JSON.stringify(value));append(user,'pilot-updated',null,{revision:value.revision});return value;
  });
}
export function govCreate(user,input) {
  init(); fail(['owner','author'].includes(user.role),403,'A criação exige autoria ou governança.');
  fail(agencies.some(a=>a.id===input.agency)&&kinds.some(k=>k.id===input.kind),400,'Órgão ou modalidade inválidos.');
  fail(Array.isArray(input.items)&&input.items.length>0&&input.items.length<=256,400,'Informe de 1 a 256 itens.');
  const items=input.items.map(i=>{fail(i&&Number.isSafeInteger(i.amount)&&i.amount>=0&&i.amount<=100000000,400,'Valores devem ser centavos inteiros não negativos.');return {label:redactPiiText(text(i.label,1,120,'descrição do item')).text,amount:i.amount};});
  fail(Number.isSafeInteger(items.reduce((s,i)=>s+i.amount,0)),400,'Soma fora do domínio permitido.');
  const nowMs=Date.now();
  const retentionDays=input.retentionDays===undefined?DEFAULT_GOVTECH_RETENTION_DAYS:Number(input.retentionDays);
  fail(Number.isInteger(retentionDays)&&retentionDays>=1&&retentionDays<=3650,400,'Prazo de retenção inválido.');
  const expiresAtMs=nowMs+retentionDays*DAY_MS;
  const keyMaterial=generateSubjectKeyMaterial();
  const subjectPseudonym=deriveSubjectPseudonym(keyMaterial,user.id);
  const c={id:randomUUID(),agency:input.agency,kind:input.kind,title:redactPiiText(text(input.title,4,180,'título')).text,reference:redactPiiText(text(input.reference,3,100,'referência')).text,body:redactPiiText(text(input.body,10,12000,'justificativa')).text,sourceDigest:text(input.sourceDigest,64,64,'SHA-256 da fonte',{allowPii:true}),items,authorId:user.id,subjectPseudonym,createdAt:new Date(nowMs).toISOString(),expiresAt:new Date(expiresAtMs).toISOString(),revision:1,status:'draft',review:null,receipt:null};
  fail(/^[a-f0-9]{64}$/.test(c.sourceDigest),400,'Digest da fonte inválido.');c.digest=commitment(c);
  return transaction(()=>{
    save(c,expiresAtMs);
    db().prepare('INSERT INTO gov_subject_keys(case_id,subject_pseudonym,key_material,created_at,expires_at) VALUES(?,?,?,?,?)').run(c.id,subjectPseudonym,keyMaterial,c.createdAt,expiresAtMs);
    append(user,'created',c,{proposalDigest:c.digest,subjectPseudonym,expiresAt:c.expiresAt});
    return c;
  });
}
export function govSettings(user,input) {
  init(); fail(user.role==='owner',403,'Configuração exige governança.');
  return transaction(()=>{ const cfg=config();fail(input.revision===cfg.revision,409,'Configuração alterada; atualize a página.');
    if(input.action==='stop') {fail(typeof input.stopped==='boolean',400,'Estado de parada inválido.');cfg.stopped=input.stopped;}
    else if(input.action==='policy') {
      const p=cfg.policies.find(p=>p.agency===input.agency);fail(p,400,'Órgão inválido.');
      fail(Number.isSafeInteger(input.limit)&&input.limit>=0&&input.limit<=10000000000&&Number.isSafeInteger(input.humanAbove)&&input.humanAbove>=0&&input.humanAbove<=input.limit,400,'Alçadas inválidas.');
      p.limit=input.limit;p.humanAbove=input.humanAbove;
    } else fail(false,400,'Ação inválida.');
    cfg.revision++;db().prepare('UPDATE gov_config SET value=? WHERE id=1').run(JSON.stringify(cfg));append(user,input.action==='stop'?'emergency-stop':'policy-updated',null,{revision:cfg.revision,stopped:cfg.stopped,agency:input.agency||null});
    const authorizedRows = input.action === 'stop'
      ? db().prepare("SELECT value FROM gov_cases WHERE json_extract(value, '$.status') = 'authorized' ORDER BY rowid DESC").all()
      : db().prepare("SELECT value FROM gov_cases WHERE json_extract(value, '$.status') = 'authorized' AND json_extract(value, '$.agency') = ? ORDER BY rowid DESC").all(input.agency);
    for (const row of authorizedRows) {
      const c = JSON.parse(row.value);
      c.status='revalidation_required';c.review=null;c.revision++;save(c);
      append(user,'authorization-invalidated',c,{status:c.status,proposalDigest:c.digest,policyDigest:c.proof?.policyDigest||null,review:null,receipt:c.receipt,policyRevision:cfg.revision,reason:input.action==='stop'?'emergency-stop':'policy-updated'});
    }
    return cfg;
  });
}
export function govChallenge(user,id) {
  init(); const c=read(user,id);fail(elevated(user)&&user.id!==c.authorId,403,'A revisão exige pessoa diferente do proponente.');
  fail(c.status==='review',409,'Processo não está em revisão.'); const proof=validate(user,c);
  const statement=JSON.stringify({domain:'arkhe-govtech/review/v1',caseId:c.id,revision:c.revision,proposalDigest:c.digest,policyDigest:proof.policyDigest,policyRevision:proof.policyRevision,reviewer:user.id,verdict:'approve',expires:Date.now()+300000});
  return {statement,proof};
}
export async function govAction(user, id, input, { runtimeClient } = {}) {
  init();
  const initial = read(user, id);
  fail(input.revision === initial.revision, 409, 'Processo alterado; atualize antes de continuar.');

  let preparedProof = null;
  let preparedRejection = null;
  let preparedRelease = null;

  if (input.action === 'submit') {
    fail(user.id === initial.authorId && initial.status === 'draft', 403, 'Somente o autor pode enviar um rascunho.');
    preparedProof = validate(user, initial);
  } else if (input.action === 'approve') {
    fail(elevated(user) && user.id !== initial.authorId, 403, 'A revisão exige pessoa diferente do proponente.');
    fail(initial.status === 'review', 409, 'Estado inválido para aprovação.');
    preparedProof = validate(user, initial);
    let s;
    try {
      s = JSON.parse(input.statement);
    } catch {
      fail(false, 400, 'Desafio inválido.');
    }
    fail(
      s.domain === 'arkhe-govtech/review/v1' &&
        s.caseId === id &&
        s.revision === initial.revision &&
        s.proposalDigest === initial.digest &&
        s.policyDigest === preparedProof.policyDigest &&
        s.policyRevision === preparedProof.policyRevision &&
        s.reviewer === user.id &&
        s.verdict === 'approve' &&
        Number.isSafeInteger(s.expires) &&
        s.expires > Date.now() &&
        s.expires <= Date.now() + 300000,
      409,
      'Desafio expirado ou divergente.',
    );
    fail(
      typeof input.signature === 'string' && input.signature.trim().length > 0,
      403,
      'Assinatura Ed25519 obrigatória para submissão ao arkhe-runtime.',
    );
  } else if (input.action === 'reject') {
    fail(elevated(user) && user.id !== initial.authorId && initial.status === 'review', 403, 'Rejeição exige revisão independente.');
    preparedRejection = redactPiiText(text(input.reason, 5, 1000, 'motivo')).text;
  } else if (input.action === 'execute') {
    fail(user.role === 'owner', 403, 'Execução exige governança.');
    if (initial.status === 'executed') return initial;
    fail(initial.status === 'authorized', 409, 'Processo sem autorização.');
    preparedProof = validate(user, initial);
    fail(initial.review && initial.proof.policyDigest === preparedProof.policyDigest, 409, 'Política alterada; solicite nova revisão.');
    preparedRelease = externalRelease();
    fail(preparedRelease.released === false, 409, 'Efeito externo não habilitado.');
  } else if (input.action === 'resubmit') {
    fail(user.id === initial.authorId || user.role === 'owner', 403, 'Somente o autor ou a governança pode solicitar nova revisão.');
    fail(['revalidation_required', 'authorized'].includes(initial.status), 409, 'Estado inválido para nova revisão.');
    preparedProof = validate(user, initial);
  } else {
    fail(false, 400, 'Ação inválida.');
  }

  // Mediação obrigatória via arkhe-runtime-client (/v1 -> ContainmentGate -> WormGraph), fail-closed.
  const client = runtimeClient ? validateRuntimeClient(runtimeClient) : createRuntimeClientFromEnv();
  const runtimeReceipt = await client.submitProtectedTransition({
    app: 'arkhe-govtech',
    intentType: 'GovTechTransition',
    action: input.action,
    actorId: user.id,
    actorRole: user.role,
    resourceId: initial.id,
    revision: initial.revision,
    digest: initial.digest,
    statement: input.statement ?? null,
    signature: input.signature ?? null,
    publicKey: user.publicKey ?? null,
    payload: {
      agency: initial.agency,
      kind: initial.kind,
      status: initial.status,
      policyDigest: preparedProof?.policyDigest ?? initial.proof?.policyDigest ?? null,
    },
  });

  return transaction(() => {
    const c = read(user, id);
    fail(input.revision === c.revision, 409, 'Processo alterado; atualize antes de continuar.');
    if (input.action === 'submit') {
      fail(user.id === c.authorId && c.status === 'draft', 403, 'Somente o autor pode enviar um rascunho.');
      c.proof = validate(user, c);
      c.status = 'review';
    } else if (input.action === 'approve') {
      fail(elevated(user) && user.id !== c.authorId, 403, 'A revisão exige pessoa diferente do proponente.');
      fail(c.status === 'review', 409, 'Estado inválido para aprovação.');
      c.review = {
        statement: input.statement,
        signature: input.signature,
        publicKey: user.publicKey,
        reviewer: user.id,
        at: new Date().toISOString(),
        runtimeReceipt,
      };
      c.proof = validate(user, c);
      c.status = 'authorized';
    } else if (input.action === 'reject') {
      fail(elevated(user) && user.id !== c.authorId && c.status === 'review', 403, 'Rejeição exige revisão independente.');
      c.rejection = preparedRejection;
      c.status = 'rejected';
    } else if (input.action === 'execute') {
      fail(user.role === 'owner', 403, 'Execução exige governança.');
      if (c.status === 'executed') return c;
      fail(c.status === 'authorized', 409, 'Processo sem autorização.');
      const proof = validate(user, c);
      fail(c.review && c.proof.policyDigest === proof.policyDigest, 409, 'Política alterada; solicite nova revisão.');
      const release = externalRelease();
      fail(release.released === false, 409, 'Efeito externo não habilitado.');
      const operationId = hash('arkhe-govtech/operation/v1\n' + c.id + '\n' + c.digest);
      c.receipt = redactPiiValue({
        domain: 'arkhe-govtech/synthetic-receipt/v1',
        operationId,
        caseId: c.id,
        proposalDigest: c.digest,
        policyDigest: proof.policyDigest,
        target: kinds.find((k) => k.id === c.kind).target,
        total: proof.total,
        at: new Date().toISOString(),
        externalEffect: release.released,
        runtimeReceipt,
      });
      db().prepare('INSERT INTO gov_journal VALUES(?,?,?)').run(operationId, c.id, JSON.stringify(c.receipt));
      c.status = 'executed';
    } else if (input.action === 'resubmit') {
      fail(user.id === c.authorId || user.role === 'owner', 403, 'Somente o autor ou a governança pode solicitar nova revisão.');
      fail(['revalidation_required', 'authorized'].includes(c.status), 409, 'Estado inválido para nova revisão.');
      c.review = null;
      c.proof = validate(user, c);
      c.status = 'review';
    }
    c.runtimeReceipt = runtimeReceipt;
    c.revision++;
    save(c);
    append(user, input.action, c, {
      status: c.status,
      proposalDigest: c.digest,
      policyDigest: c.proof?.policyDigest || null,
      review: c.review,
      receipt: c.receipt,
      runtimeRecordHash: runtimeReceipt.record_hash,
      reason: c.rejection || null,
    });
    return c;
  });
}
export function govVerifyReceipt(user, id, { verifyWasm } = {}) {
  init();
  const c = read(user, id);
  fail(c.runtimeReceipt, 422, 'Processo sem recibo de admissão do arkhe-runtime.');
  const report = verifyRuntimeReceiptWithWasm({
    receipt: c.runtimeReceipt,
    expectedPayload: {
      caseId: c.id,
      digest: c.digest,
      status: c.status,
      revision: c.revision,
    },
    wasm: verifyWasm,
  });
  return {
    ...report,
    caseId: c.id,
    status: c.status,
  };
}
export function govExport(user,id) {
  init();const c=read(user,id);
  // The prefix is needed to verify a shared hash chain. Only governance/review can export it.
  fail(elevated(user),403,'Exportação da cadeia exige revisão ou governança.');
  const events=db().prepare('SELECT seq,payload,previous,hash FROM gov_events ORDER BY seq').all();
  return {format:'arkhe-govtech/local-evidence/v1',exportedAt:new Date().toISOString(),case:c,policy:config(),events,checkpoint:events.at(-1)?.hash||zero,externalAnchor:false,warning:'Cadeia SHA-256 local. Retenha o checkpoint em canal independente. Não é WER canônico, MMR, PCO Rust, ICP-Brasil ou prova de ato público.'};
}
export function purgeExpiredGovTechRecords(connection = db(), nowMs = Date.now()) {
  init(connection);
  const now = normalizeNowMs(nowMs);
  const nowIso = new Date(now).toISOString();
  const manageTx = !connection.isTransaction;
  if (manageTx) connection.exec('BEGIN IMMEDIATE');
  try {
    const expiredRows = connection
      .prepare('SELECT id, value, expires_at FROM gov_cases WHERE expires_at IS NOT NULL AND expires_at <= ?')
      .all(now);

    let anonymized = 0;
    const anonymizedCaseIds = [];
    for (const row of expiredRows) {
      const record = JSON.parse(row.value);
      if (record.anonymized === true) continue;
      const anonymizedCase = {
        ...record,
        title: '[ANONYMIZED]',
        reference: '[ANONYMIZED]',
        body: '[ANONYMIZED]',
        authorId: record.subjectPseudonym || '[ANONYMIZED]',
        items: Array.isArray(record.items)
          ? record.items.map((item) => ({ ...item, label: '[ANONYMIZED]' }))
          : [],
        rejection: record.rejection ? '[ANONYMIZED]' : null,
        anonymized: true,
        anonymizedAt: nowIso,
      };
      save(anonymizedCase, row.expires_at, connection);
      anonymized += 1;
      anonymizedCaseIds.push(record.id);
    }

    const shredResult = connection
      .prepare('DELETE FROM gov_subject_keys WHERE expires_at <= ?')
      .run(now);
    const shredded = Number(shredResult?.changes ?? 0);

    const receipt = buildPurgeReceipt({
      scope: 'govtech',
      policyStatus: 'enforced',
      policyVersion: RETENTION_POLICY_VERSION,
      nowMs: now,
      cutoffMs: now,
      tables: [
        { table: 'gov_cases', strategy: 'crypto-shred-anonymize', deleted: 0, anonymized, shredded: 0 },
        { table: 'gov_subject_keys', strategy: 'crypto-shred-anonymize', deleted: 0, anonymized: 0, shredded },
      ],
    });

    if (anonymized > 0 || shredded > 0) {
      append(
        { id: 'system:lgpd-retention' },
        'retention-enforced',
        null,
        {
          policyStatus: 'enforced',
          strategy: 'crypto-shred-anonymize',
          anonymizedCount: anonymized,
          shreddedCount: shredded,
          caseIds: anonymizedCaseIds.sort(),
          receiptDigest: receipt.digest,
          executedAtIso: nowIso,
        },
        connection,
      );
    }

    if (manageTx) connection.exec('COMMIT');
    return receipt;
  } catch (error) {
    if (manageTx && connection.isTransaction) {
      try {
        connection.exec('ROLLBACK');
      } catch {
        // ignora erro de rollback se a transação já foi encerrada
      }
    }
    throw error;
  }
}
