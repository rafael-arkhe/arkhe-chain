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
