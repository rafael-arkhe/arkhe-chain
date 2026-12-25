import { mkdirSync, writeFileSync, readFileSync, lstatSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { local } from './paths.mjs';
import { db, runSchemaInitOnce } from './store.mjs';
import { demand } from './documents.mjs';
import { hash, canonical, preregisteredManifestVersion, validatePreregisteredManifest, ComputeCostSummary, COMPUTE_COST_NOT_INFORMED, f3CycleBudgetPolicy } from './evaluation-core.mjs';
const directory=join(local,'evaluation-artifacts');
export const EVALUATION_ARTIFACTS_SCHEMA_KEY = 'evaluation-artifacts-v1';
export const EVALUATION_REQUIRED_INDEXES = Object.freeze({
  cyclesByStudy: 'evaluation_cycles_study_id',
  historyByStudySeq: 'evaluation_history_study_id_seq',
});
export const AUXILIARY_SCHEMA_KEYS = Object.freeze({
  enterpriseRepresentation: 'enterprise-representation-v1',
  nativeDrafts: 'native-drafts-v1',
  development: 'development-v1',
  preview: 'preview-v1',
});
export function evaluationTables(connection = db()) {
  runSchemaInitOnce(connection, EVALUATION_ARTIFACTS_SCHEMA_KEY, (conn) => {
    conn.exec(`CREATE TABLE IF NOT EXISTS evaluation_artifacts(id TEXT PRIMARY KEY,value TEXT NOT NULL);
    CREATE TRIGGER IF NOT EXISTS no_artifact_update BEFORE UPDATE ON evaluation_artifacts BEGIN SELECT RAISE(ABORT,'immutable artifact'); END;
    CREATE TRIGGER IF NOT EXISTS no_artifact_delete BEFORE DELETE ON evaluation_artifacts BEGIN SELECT RAISE(ABORT,'immutable artifact'); END;
    CREATE TABLE IF NOT EXISTS evaluation_studies(id TEXT PRIMARY KEY,value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS evaluation_cycles(id TEXT PRIMARY KEY,study_id TEXT NOT NULL,value TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS ${EVALUATION_REQUIRED_INDEXES.cyclesByStudy} ON evaluation_cycles(study_id);
    CREATE TRIGGER IF NOT EXISTS freeze_study_baseline BEFORE UPDATE ON evaluation_studies WHEN
      json_extract(OLD.value,'$.baseline') IS NOT json_extract(NEW.value,'$.baseline') OR
      json_extract(OLD.value,'$.image') IS NOT json_extract(NEW.value,'$.image') OR
      json_extract(OLD.value,'$.evaluator') IS NOT json_extract(NEW.value,'$.evaluator') OR
      json_extract(OLD.value,'$.policy') IS NOT json_extract(NEW.value,'$.policy') OR
      (json_extract(OLD.value,'$.baselineReportDigest') IS NOT NULL AND
       (json_extract(OLD.value,'$.baselineReportDigest') IS NOT json_extract(NEW.value,'$.baselineReportDigest') OR
        json_extract(OLD.value,'$.baselineReport') IS NOT json_extract(NEW.value,'$.baselineReport')))
      BEGIN SELECT RAISE(ABORT,'immutable baseline'); END;
    CREATE TRIGGER IF NOT EXISTS freeze_cycle_evidence BEFORE UPDATE ON evaluation_cycles WHEN
      OLD.study_id IS NOT NEW.study_id OR
      json_extract(OLD.value,'$.candidate') IS NOT json_extract(NEW.value,'$.candidate') OR
      json_extract(OLD.value,'$.incumbent') IS NOT json_extract(NEW.value,'$.incumbent') OR
      json_extract(OLD.value,'$.revision') IS NOT json_extract(NEW.value,'$.revision') OR
      (json_extract(OLD.value,'$.state') != 'measuring' AND
       (json_extract(OLD.value,'$.report') IS NOT json_extract(NEW.value,'$.report') OR
        json_extract(OLD.value,'$.evidenceDigest') IS NOT json_extract(NEW.value,'$.evidenceDigest')))
      BEGIN SELECT RAISE(ABORT,'immutable evaluation evidence'); END;
    CREATE TABLE IF NOT EXISTS evaluation_secrets(id TEXT PRIMARY KEY,value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS evaluation_history(seq INTEGER PRIMARY KEY AUTOINCREMENT,study_id TEXT NOT NULL,value TEXT NOT NULL,previous TEXT NOT NULL,hash TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS ${EVALUATION_REQUIRED_INDEXES.historyByStudySeq} ON evaluation_history(study_id, seq);
    CREATE TRIGGER IF NOT EXISTS no_evaluation_history_update BEFORE UPDATE ON evaluation_history BEGIN SELECT RAISE(ABORT,'append only'); END;
    CREATE TRIGGER IF NOT EXISTS no_evaluation_history_delete BEFORE DELETE ON evaluation_history BEGIN SELECT RAISE(ABORT,'append only'); END;`);
  });
}
function safePath(path) {return typeof path==='string' && /^(Cargo\.(toml|lock)|(kernel|cognition|governance|work|evidence|orchestration|storage\/sql|verification\/crates|integration)\/[A-Za-z0-9_./-]+)$/.test(path) && !path.split('/').some(part=>part==='..'||part==='.'||part==='');}
export function freezeArtifact(snapshot,manifest,preregisteredManifest) {
  evaluationTables(); mkdirSync(directory,{recursive:true});
  const verifiedPrereg=validatePreregisteredManifest(preregisteredManifest);
  demand(verifiedPrereg.valid,verifiedPrereg.status,verifiedPrereg.reason);
  demand(manifest&&typeof manifest==='object'&&!Array.isArray(manifest),422,'Manifesto inválido.');
  const normalized=Object.fromEntries(Object.entries(manifest).sort(([a],[b])=>a.localeCompare(b,'en')));
  demand(Object.keys(normalized).length>0&&Object.keys(normalized).length<=5000,422,'Manifesto inválido.');
  let total=0;
  for(const [path,digest] of Object.entries(normalized)) {
    demand(safePath(path)&&/^[a-f0-9]{64}$/.test(digest),422,'Caminho ou hash inválido.');
    demand(lstatSync(join(snapshot,path)).isFile()&&!lstatSync(join(snapshot,path)).isSymbolicLink(),422,'Snapshot não regular.');
    const bytes=readFileSync(join(snapshot,path));total+=bytes.length;demand(total<=50*1024*1024&&hash(bytes)===digest,409,'Fonte diverge do manifesto.');
    const blob=join(directory,digest);
    try{writeFileSync(blob,bytes,{flag:'wx',mode:0o400});}catch(error){if(error.code!=='EEXIST')throw error;demand(hash(readFileSync(blob))===digest,409,'Artefato congelado corrompido.');}
  }
  const filesDigest=hash(normalized);
  const sealed={
    schemaVersion:preregisteredManifestVersion,
    files:normalized,
    filesDigest,
    preregisteredManifest:verifiedPrereg.manifest,
    preregDigest:verifiedPrereg.preregDigest,
    cryptographicSeal:{
      algorithm:'ed25519',
      preregDigest:verifiedPrereg.preregDigest,
      filesDigest,
      signerPublicKey:verifiedPrereg.manifest.signerPublicKey,
      signedAt:verifiedPrereg.manifest.signedAt,
      signature:verifiedPrereg.manifest.signature,
    },
  };
  const id=hash(sealed);
  db().prepare('INSERT OR IGNORE INTO evaluation_artifacts(id,value) VALUES(?,?)').run(id,canonical(sealed));
  return id;
}
export function exportArtifact(id) {
  evaluationTables();demand(/^[a-f0-9]{64}$/.test(id||''),400,'Artefato inválido.');
  const row=db().prepare('SELECT value FROM evaluation_artifacts WHERE id=?').get(id);demand(row,404,'Artefato não encontrado.');
  const record=JSON.parse(row.value);
  demand(record&&typeof record==='object'&&!Array.isArray(record),409,'Manifesto congelado inválido.');
  demand(hash(record)===id,409,'Manifesto congelado alterado.');
  const verifiedPrereg=validatePreregisteredManifest(record.preregisteredManifest);
  demand(verifiedPrereg.valid,verifiedPrereg.status,verifiedPrereg.reason);
  demand(record.preregDigest===verifiedPrereg.preregDigest,409,'preregDigest diverge do manifesto pré-registrado.');
  demand(record.files&&typeof record.files==='object'&&!Array.isArray(record.files)&&Object.keys(record.files).length>0,409,'Manifesto de arquivos inválido.');
  const filesDigest=hash(record.files);
  demand(record.filesDigest===filesDigest,409,'Digest dos arquivos diverge do selo congelado.');
  const seal=record.cryptographicSeal;
  demand(
    seal&&typeof seal==='object'&&seal.algorithm==='ed25519'&&seal.preregDigest===verifiedPrereg.preregDigest&&seal.filesDigest===filesDigest&&seal.signerPublicKey===verifiedPrereg.manifest.signerPublicKey&&seal.signedAt===verifiedPrereg.manifest.signedAt&&seal.signature===verifiedPrereg.manifest.signature,
    409,
    'Selo criptográfico do artefato inválido ou divergente.',
  );
  return {artifactId:id,...record};
}
export function artifactManifest(id) {
  return exportArtifact(id).files;
}
export function checkoutArtifact(id,destination) {
  const manifest=artifactManifest(id);
  for(const [path,digest] of Object.entries(manifest)) {
    demand(safePath(path)&&/^[a-f0-9]{64}$/.test(digest),409,'Manifesto inválido.');
    const bytes=readFileSync(join(directory,digest));demand(hash(bytes)===digest,409,'Artefato congelado corrompido.');
    mkdirSync(dirname(join(destination,path)),{recursive:true});writeFileSync(join(destination,path),bytes,{flag:'wx'});
  }
  return manifest;
}
export function buildEvaluationArtifactSummary({
  artifactId,
  verdict,
  computeTelemetry = null,
  budget = f3CycleBudgetPolicy,
} = {}) {
  demand(typeof artifactId === 'string' && artifactId.trim().length > 0, 422, 'Identificador de artefato obrigatório.');
  demand(verdict && typeof verdict === 'object', 422, 'Veredito de replicação obrigatório.');
  const computeCost = ComputeCostSummary(computeTelemetry, budget);
  const failClosed = computeCost.budgetCompliance.failClosed;
  const missingTelemetry = computeCost.budgetCompliance.status === COMPUTE_COST_NOT_INFORMED;
  const baseStatus = typeof verdict.status === 'string' && verdict.status.trim()
    ? verdict.status.trim()
    : (verdict.eligible === true ? 'PASSED' : 'FAILED');
  const effectiveStatus = failClosed
    ? (missingTelemetry ? 'BLOCKED_COMPUTE_TELEMETRY' : 'BLOCKED_BUDGET_EXCEEDED')
    : baseStatus;
  const replicationVerdict = {
    ...verdict,
    eligible: failClosed ? false : Boolean(verdict.eligible),
    effectiveStatus,
  };
  const computeCostTable = [
    { metric: 'totalTokens', label: 'Tokens totais', value: computeCost.totalTokens, unit: 'tokens' },
    { metric: 'gpuSeconds', label: 'Tempo de GPU', value: computeCost.gpuSeconds, unit: 's' },
    { metric: 'seedCount', label: 'Sementes de replicação', value: computeCost.seedCount, unit: 'seeds' },
    { metric: 'normalizedCostUsd', label: 'Custo normalizado', value: computeCost.normalizedCostUsd, unit: 'USD' },
    { metric: 'budgetCompliance', label: 'Conformidade de orçamento', value: computeCost.budgetCompliance.status, unit: 'status' },
  ];
  const payload = {
    artifactId: artifactId.trim(),
    replicationVerdict,
    computeCost,
    computeCostTable,
    failClosed,
  };
  const canonicalJson = canonical(payload);
  return {
    ...payload,
    canonicalJson,
    summaryDigest: hash(canonicalJson),
  };
}
