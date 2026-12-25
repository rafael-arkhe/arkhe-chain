import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Worker } from 'node:worker_threads';
import { DatabaseSync } from 'node:sqlite';
process.env.ARKHE_INTRA_DATA_DIR=mkdtempSync(join(tmpdir(),'arkhe-resilience-'));
const {db,transaction,readiness,runSchemaInitOnce}=await import('../lib/store.mjs');
test('SQLite FK enforcement, rollback, unique constraints and plans match real queries',()=>{
  assert.equal(readiness(),true); assert.equal(db().prepare('PRAGMA foreign_keys').get().foreign_keys,1);
  assert.throws(()=>db().prepare("INSERT INTO credential_requests(id,invitation_id,email,name,role,public_key,salt,password_hash,possession_statement,possession_signature,created_at,status) VALUES('x','missing','e','n','author','k','s','p','s','s','now','pending')").run(),/FOREIGN KEY/);
  assert.throws(()=>transaction(()=>{db().prepare("INSERT INTO documents VALUES('rollback','{}')").run();throw Error('abort');}),/abort/);
  assert.equal(db().prepare("SELECT * FROM documents WHERE id='rollback'").get(),undefined);
  db().prepare("INSERT INTO documents VALUES('unique','{}')").run();
  assert.throws(()=>db().prepare("INSERT INTO documents VALUES('unique','{}')").run(),/UNIQUE/);
  for (const [sql,index] of [
    ['SELECT user_id FROM sessions WHERE hash=? AND expires>?','sqlite_autoindex_sessions'],
    ['DELETE FROM sessions WHERE expires<=?','sessions_expiry'],
    ['SELECT * FROM credential_requests ORDER BY created_at DESC LIMIT 200','credential_requests_created'],
    ['DELETE FROM login_attempts WHERE until_ms<=?','login_attempts_expiry'],
    ["SELECT id FROM documents WHERE json_extract(value, '$.authorId')=?",'documents_author_id'],
    ["SELECT id FROM documents WHERE json_extract(value, '$.state')=?",'documents_state'],
    ['SELECT seq, previous, value, hash FROM events WHERE seq>? ORDER BY seq','INTEGER PRIMARY KEY'],
  ]) {
    const count=(sql.match(/\?/g)||[]).length;
    const plan=db().prepare('EXPLAIN QUERY PLAN '+sql).all(...Array(count).fill(0)).map(r=>r.detail).join('\n');
    assert.ok(plan.includes(index),plan);
  }
});
test('SQLite contention retries acquisition, executes callback once and fails within budget',async()=>{
  db().exec('PRAGMA busy_timeout=40');
  const code=`const {parentPort,workerData}=require('node:worker_threads');const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(workerData);d.exec('BEGIN IMMEDIATE');parentPort.postMessage('locked');setTimeout(()=>{d.exec('COMMIT');d.close();},100);`;
  const worker=new Worker(code,{eval:true,workerData:join(process.env.ARKHE_INTRA_DATA_DIR,'intra.sqlite')});
  await new Promise((resolve,reject)=>{worker.once('message',resolve);worker.once('error',reject);});
  let calls=0;transaction(()=>{calls++;db().prepare("INSERT INTO documents VALUES('after-lock','{}')").run();});
  assert.equal(calls,1);await new Promise(resolve=>worker.once('exit',resolve));
  // Keep the lock until the parent explicitly releases it. A timer can expire
  // before the parent is scheduled under concurrent compilation/test load.
  const heldCode=code.replace("setTimeout(()=>{d.exec('COMMIT');d.close();},100)","parentPort.once('message',()=>{d.exec('COMMIT');d.close();})");
  const worker2=new Worker(heldCode,{eval:true,workerData:join(process.env.ARKHE_INTRA_DATA_DIR,'intra.sqlite')});
  const exited=new Promise((resolve,reject)=>{worker2.once('exit',resolve);worker2.once('error',reject);});
  await new Promise((resolve,reject)=>{worker2.once('message',resolve);worker2.once('error',reject);});
  try {
    assert.throws(()=>transaction(()=>assert.fail('callback ran under lock')), /locked|busy/i);
  } finally {
    worker2.postMessage('release');
    await exited;
  }
  db().exec('PRAGMA busy_timeout=5000'); assert.equal(readiness(),true);
});
test('runSchemaInitOnce executes once per (connection, key), handles nested keys, errors and transaction rollback',()=>{
  const connA = new DatabaseSync(':memory:');
  const connB = new DatabaseSync(':memory:');
  try {
    assert.throws(()=>runSchemaInitOnce(null, 'k', ()=>{}), TypeError);
    assert.throws(()=>runSchemaInitOnce(connA, '', ()=>{}), TypeError);
    assert.throws(()=>runSchemaInitOnce(connA, 'k', null), TypeError);

    // 1. Segurança sob rollback transacional: não marca quando isTransaction === true
    let rollbackCalls = 0;
    connA.exec('BEGIN IMMEDIATE');
    assert.equal(connA.isTransaction, true);
    assert.equal(runSchemaInitOnce(connA, 'tx-schema', c=>{
      rollbackCalls++;
      c.exec('CREATE TABLE IF NOT EXISTS tx_probe(id INTEGER PRIMARY KEY)');
    }), true);
    assert.equal(rollbackCalls, 1);
    assert.ok(connA.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='tx_probe'").get());
    connA.exec('ROLLBACK');
    assert.equal(connA.isTransaction, false);
    assert.equal(connA.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='tx_probe'").get(), undefined);

    // Após o rollback, a próxima chamada fora de transação precisa reexecutar e então marcar
    assert.equal(runSchemaInitOnce(connA, 'tx-schema', c=>{
      rollbackCalls++;
      c.exec('CREATE TABLE IF NOT EXISTS tx_probe(id INTEGER PRIMARY KEY)');
    }), true);
    assert.equal(rollbackCalls, 2);
    assert.ok(connA.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='tx_probe'").get());

    // Chamadas subsequentes para o mesmo (connA, 'tx-schema') são ignoradas, inclusive dentro de transação
    assert.equal(runSchemaInitOnce(connA, 'tx-schema', ()=>{ rollbackCalls++; }), false);
    connA.exec('BEGIN IMMEDIATE');
    assert.equal(runSchemaInitOnce(connA, 'tx-schema', ()=>{ rollbackCalls++; }), false);
    connA.exec('ROLLBACK');
    assert.equal(rollbackCalls, 2);

    // 2. Isolamento entre chaves distintas na mesma conexão e mesma chave em outra conexão
    let otherKeyCalls = 0;
    assert.equal(runSchemaInitOnce(connA, 'other-schema', ()=>{ otherKeyCalls++; }), true);
    assert.equal(runSchemaInitOnce(connA, 'other-schema', ()=>{ otherKeyCalls++; }), false);
    assert.equal(otherKeyCalls, 1);

    let connBCalls = 0;
    assert.equal(runSchemaInitOnce(connB, 'tx-schema', ()=>{ connBCalls++; }), true);
    assert.equal(runSchemaInitOnce(connB, 'tx-schema', ()=>{ connBCalls++; }), false);
    assert.equal(connBCalls, 1);

    // 3. Falha durante fn não marca a chave, permitindo retentativa
    let flakyCalls = 0;
    assert.throws(()=>runSchemaInitOnce(connA, 'flaky-schema', ()=>{
      flakyCalls++;
      throw new Error('ddl-failure');
    }), /ddl-failure/);
    assert.equal(flakyCalls, 1);
    assert.equal(runSchemaInitOnce(connA, 'flaky-schema', ()=>{ flakyCalls++; }), true);
    assert.equal(runSchemaInitOnce(connA, 'flaky-schema', ()=>{ flakyCalls++; }), false);
    assert.equal(flakyCalls, 2);

    // 4. Chamadas aninhadas com chaves distintas preservam ambas as marcas
    let outerCalls = 0;
    let innerCalls = 0;
    assert.equal(runSchemaInitOnce(connB, 'outer-schema', c=>{
      outerCalls++;
      assert.equal(runSchemaInitOnce(c, 'inner-schema', ()=>{ innerCalls++; }), true);
    }), true);
    assert.equal(runSchemaInitOnce(connB, 'outer-schema', ()=>{ outerCalls++; }), false);
    assert.equal(runSchemaInitOnce(connB, 'inner-schema', ()=>{ innerCalls++; }), false);
    assert.equal(outerCalls, 1);
    assert.equal(innerCalls, 1);
  } finally {
    connA.close();
    connB.close();
  }
});
test('evaluation_cycles and evaluation_history queries use study_id indexes and skip redundant DDL', async () => {
  const {
    evaluationTables,
    EVALUATION_ARTIFACTS_SCHEMA_KEY,
    EVALUATION_REQUIRED_INDEXES,
    AUXILIARY_SCHEMA_KEYS,
  } = await import('../lib/evaluation-artifacts.mjs');
  const { ENTERPRISE_REPRESENTATION_SCHEMA_KEY, representationChallenge } = await import('../lib/enterprise-representation.mjs');
  const { NATIVE_DRAFTS_SCHEMA_KEY, nativeDraftRecords } = await import('../lib/native-drafts.mjs');
  const { DEVELOPMENT_SCHEMA_KEY, getRun } = await import('../lib/development.mjs');
  const { PREVIEW_SCHEMA_KEY } = await import('../lib/preview.mjs');

  assert.equal(EVALUATION_ARTIFACTS_SCHEMA_KEY, 'evaluation-artifacts-v1');
  assert.deepEqual(EVALUATION_REQUIRED_INDEXES, {
    cyclesByStudy: 'evaluation_cycles_study_id',
    historyByStudySeq: 'evaluation_history_study_id_seq',
  });
  assert.deepEqual(AUXILIARY_SCHEMA_KEYS, {
    enterpriseRepresentation: ENTERPRISE_REPRESENTATION_SCHEMA_KEY,
    nativeDrafts: NATIVE_DRAFTS_SCHEMA_KEY,
    development: DEVELOPMENT_SCHEMA_KEY,
    preview: PREVIEW_SCHEMA_KEY,
  });

  // 1. Inicializa schema na conexão principal e valida índices + planos sem SCAN
  evaluationTables();
  const indexes = db()
    .prepare("SELECT name FROM sqlite_master WHERE type='index' AND name IN (?, ?)")
    .all(EVALUATION_REQUIRED_INDEXES.cyclesByStudy, EVALUATION_REQUIRED_INDEXES.historyByStudySeq)
    .map(row => row.name);
  assert.ok(indexes.includes('evaluation_cycles_study_id'), `índice ausente: ${indexes.join(', ')}`);
  assert.ok(indexes.includes('evaluation_history_study_id_seq'), `índice ausente: ${indexes.join(', ')}`);

  for (const [sql, expectedIndex, forbiddenScan] of [
    ['SELECT value FROM evaluation_cycles WHERE study_id=? ORDER BY rowid', 'evaluation_cycles_study_id', 'SCAN evaluation_cycles'],
    ['SELECT COUNT(*) AS count FROM evaluation_cycles WHERE study_id=?', 'evaluation_cycles_study_id', 'SCAN evaluation_cycles'],
    ['SELECT * FROM evaluation_history WHERE study_id=? ORDER BY seq', 'evaluation_history_study_id_seq', 'SCAN evaluation_history'],
  ]) {
    const plan = db().prepare('EXPLAIN QUERY PLAN ' + sql).all('study-probe').map(r => r.detail).join('\n');
    assert.ok(!plan.includes(forbiddenScan), `plano degradou para SCAN:\n${plan}`);
    assert.ok(plan.includes(expectedIndex), `plano não utilizou índice ${expectedIndex}:\n${plan}`);
  }

  // 2. Chamadas repetidas a evaluationTables() na mesma conexão não reexecutam DDL
  const mainConn = db();
  const originalExec = mainConn.exec.bind(mainConn);
  let redundantMainDdl = 0;
  mainConn.exec = (sql) => {
    redundantMainDdl++;
    return originalExec(sql);
  };
  try {
    evaluationTables();
    evaluationTables();
    assert.equal(redundantMainDdl, 0, 'evaluationTables() não deve reexecutar DDL na mesma conexão');
  } finally {
    mainConn.exec = originalExec;
  }

  // 3. Conexão isolada: executa DDL uma única vez e permanece segura sob ROLLBACK
  const isolated = new DatabaseSync(':memory:');
  try {
    const rawExec = isolated.exec.bind(isolated);
    let ddlCalls = 0;
    isolated.exec = (sql) => {
      if (/CREATE\s+(TABLE|INDEX|TRIGGER)/i.test(sql)) ddlCalls++;
      return rawExec(sql);
    };
    rawExec('BEGIN IMMEDIATE');
    evaluationTables(isolated);
    assert.equal(ddlCalls, 1);
    rawExec('ROLLBACK');
    evaluationTables(isolated);
    assert.equal(ddlCalls, 2);
    evaluationTables(isolated);
    evaluationTables(isolated);
    assert.equal(ddlCalls, 2, 'chamadas repetidas a evaluationTables(conn) não devem reexecutar DDL');
  } finally {
    isolated.close();
  }

  // 4. Módulos auxiliares migrados para runSchemaInitOnce não reexecutam DDL após inicialização
  nativeDraftRecords('probe-doc');
  assert.throws(() => getRun('missing-run-id'), /Execução não encontrada/);
  assert.throws(() => representationChallenge({ id: 'u1', role: 'author' }, { previewHash: 'h' }), /governança/);

  let auxiliaryRedundantDdl = 0;
  mainConn.exec = (sql) => {
    if (/CREATE\s+(TABLE|INDEX|TRIGGER)/i.test(sql)) auxiliaryRedundantDdl++;
    return originalExec(sql);
  };
  try {
    nativeDraftRecords('probe-doc');
    assert.throws(() => getRun('missing-run-id'), /Execução não encontrada/);
    assert.throws(() => representationChallenge({ id: 'u1', role: 'author' }, { previewHash: 'h' }), /governança/);
    assert.equal(auxiliaryRedundantDdl, 0, 'módulos auxiliares não devem reexecutar DDL na mesma conexão');
  } finally {
    mainConn.exec = originalExec;
  }
});
