import { randomUUID, randomBytes, createHash } from 'node:crypto';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { db, transaction, appendEvent } from './store.mjs';
import { demand } from './documents.mjs';
import { verifySignature } from './crypto.mjs';
import { sourceSnapshot, sandboxReady, getRun, validateProposal, catalog } from './development.mjs';
import { evaluationTables, freezeArtifact, checkoutArtifact, artifactManifest, exportArtifact } from './evaluation-artifacts.mjs';
import { protocol, experimentContractVersion, agiEvalProtocolVersion, cognitiveRuntimeIntegrationVersion, avcObservatoryVersion, operationalGovernanceVersion, independentAssuranceVersion, effectLedgerSchemaVersion, replicationBundleSchemaVersion, humanParityFloorContractVersion, HUMAN_PARITY_COLLAPSE_REASON, humanParityFloorPolicy, HumanParityFloorReport, TASK_STATES, PROTOCOL_VERDICTS, PIPELINE_ROLES, CANDIDATE_STAGES, REGIME_STATUS, FORECAST_ADMISSIBILITY, REGIME_STATUS_LABELS_PTBR, EVALUATION_FAILURE_LABELS_PTBR, EVALUATION_PROGRESS_LABELS_PTBR, EFFECT_LEDGER_STATES, AUTHORITY_STATES, ASSURANCE_GATE_STATUS, DIVERGENCE_SEVERITY, REPLICATION_MODES, policy, f2BudgetPolicy, f2RefutationPolicy, f3CycleBudgetPolicy, f4ObservatoryPolicy, f5GovernancePolicy, f6AssurancePolicy, CanonicalHarnessSpec, loadEvaluationSuite, hash, canonical, metrics, computeHumanParityFloor, compare, evaluatorIdentity, mapIntraStateToTaskState, normalizeComputeAccounting, ReplicationBundleV1, validateReplicationBundleV1 } from './evaluation-core.mjs';
import { evaluateWorker } from './evaluation-worker.mjs';
import { claimLab, labBusy } from './lab-lock.mjs';
const boot=randomUUID(),now=()=>new Date().toISOString(),secret=()=>randomBytes(32).toString('hex');
/**
 * Registro congelado por processo da identidade composta do avaliador
 * (`core` + `worker`), preservando o digest SHA-256 canônico em `evaluator()`.
 */
let cachedEvaluatorRecord=null;
export function evaluatorRecord() {
  if(!cachedEvaluatorRecord) {
    const core=evaluatorIdentity();
    cachedEvaluatorRecord=Object.freeze({
      digest:hash({core,worker:evaluateWorker.toString()}),
      core,
      scope:'process-singleton',
    });
  }
  return cachedEvaluatorRecord;
}
const evaluator=()=>evaluatorRecord().digest;
const legacyHash=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const owner=user=>demand(user.role==='owner',403,'A avaliação exige credencial de governança.');
function localizeFailure(failure,state) {
  if(typeof failure==='string'&&failure) return EVALUATION_FAILURE_LABELS_PTBR[failure]??failure;
  if(state==='replay-failed') return EVALUATION_FAILURE_LABELS_PTBR['replay-failed'];
  return failure;
}
function localizeProgress(progress) {
  if(typeof progress!=='string'||!progress) return progress;
  for(const [role,label] of [['incumbent',EVALUATION_PROGRESS_LABELS_PTBR.incumbent],['candidate',EVALUATION_PROGRESS_LABELS_PTBR.candidate]]) {
    if(progress===role) return label;
    if(progress.startsWith(role+' ')) return label+progress.slice(role.length);
  }
  return progress;
}
function get(table,id) {evaluationTables();const row=db().prepare(`SELECT value FROM ${table} WHERE id=?`).get(id);demand(row,404,'Registro de avaliação não encontrado.');return JSON.parse(row.value);}
function saveStudy(value) {db().prepare('INSERT INTO evaluation_studies(id,value) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET value=excluded.value').run(value.id,JSON.stringify(value));}
function saveCycle(value) {db().prepare('INSERT INTO evaluation_cycles(id,study_id,value) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET value=excluded.value').run(value.id,value.studyId,JSON.stringify(value));}
function saveSecret(id,value) {db().prepare('INSERT INTO evaluation_secrets(id,value) VALUES(?,?)').run(id,JSON.stringify(value));}
function history(studyId) {
  evaluationTables();let previous='0'.repeat(64);
  const rows=db().prepare('SELECT * FROM evaluation_history WHERE study_id=? ORDER BY seq').all(studyId);
  for(const row of rows) {demand(row.previous===previous&&row.hash===hash(previous+'\n'+row.value),409,'Histórico de avaliação alterado.');previous=row.hash;}
  return rows;
}
function record(studyId,event) {
  const rows=history(studyId),previous=rows.at(-1)?.hash||'0'.repeat(64),value=canonical({...event,at:now()});
  db().prepare('INSERT INTO evaluation_history(study_id,value,previous,hash) VALUES(?,?,?,?)').run(studyId,value,previous,hash(previous+'\n'+value));
}
function aggregateComputeAccounting(entries) {
  const present=entries.filter(item=>item!==undefined&&item!==null);
  if(!present.length) return null;
  const normalized=present.map(item=>normalizeComputeAccounting(item));
  if(normalized.length===1) return normalized[0];
  return normalizeComputeAccounting({
    tokens:normalized.reduce((acc,item)=>acc+item.tokens,0),
    gpuSeconds:normalized.reduce((acc,item)=>acc+item.gpuSeconds,0),
    wallTimeMs:normalized.reduce((acc,item)=>acc+item.wallTimeMs,0),
  });
}
export function evaluationOverview(user,resolveEvaluator=evaluator) {
  owner(user);evaluationTables();
  const currentEvaluator=resolveEvaluator();
  const studies=db().prepare('SELECT value FROM evaluation_studies ORDER BY rowid DESC LIMIT 30').all().map(row=>{
    const study=JSON.parse(row.value);if(study.state==='measuring'&&study.boot!==boot){study.state='interrupted';saveStudy(study);}
    const failure=localizeFailure(study.failure,study.state),progress=localizeProgress(study.progress);
    return {...study,...(failure!==undefined?{failure}:{}),...(progress!==undefined?{progress}:{}),canonicalState:mapIntraStateToTaskState(study.state),globalAgiValidated:false,compatible:study.evaluator===currentEvaluator};
  });
  const cycles=db().prepare('SELECT value FROM evaluation_cycles ORDER BY rowid DESC LIMIT 100').all().map(row=>{
    const cycle=JSON.parse(row.value);if(cycle.state==='measuring'&&cycle.boot!==boot){cycle.state='interrupted';saveCycle(cycle);}
    const failure=localizeFailure(cycle.failure,cycle.state),progress=localizeProgress(cycle.progress);
    return {...cycle,...(failure!==undefined?{failure}:{}),...(progress!==undefined?{progress}:{}),canonicalState:mapIntraStateToTaskState(cycle.state),globalAgiValidated:false};
  });
  return {studies,cycles,busy:labBusy(),policy,protocol,canonicalHarnessSpec:CanonicalHarnessSpec,harnessDigest:CanonicalHarnessSpec.harnessDigest,experimentContractVersion,agiEvalProtocolVersion,cognitiveRuntimeIntegrationVersion,avcObservatoryVersion,operationalGovernanceVersion,independentAssuranceVersion,effectLedgerSchemaVersion,replicationBundleSchemaVersion,humanParityFloorContractVersion,humanParityFloorPolicy,humanParityFloorReportContract:HumanParityFloorReport,taskStates:TASK_STATES,protocolVerdicts:PROTOCOL_VERDICTS,pipelineRoles:PIPELINE_ROLES,candidateStages:CANDIDATE_STAGES,regimeStatus:REGIME_STATUS,regimeStatusLabels:REGIME_STATUS_LABELS_PTBR,forecastAdmissibility:FORECAST_ADMISSIBILITY,evaluationFailureLabels:EVALUATION_FAILURE_LABELS_PTBR,effectLedgerStates:EFFECT_LEDGER_STATES,authorityStates:AUTHORITY_STATES,assuranceGateStatus:ASSURANCE_GATE_STATUS,divergenceSeverity:DIVERGENCE_SEVERITY,replicationModes:REPLICATION_MODES,f2BudgetPolicy,f2RefutationPolicy,f3CycleBudgetPolicy,f4ObservatoryPolicy,f5GovernancePolicy,f6AssurancePolicy,scope:'synthetic-capabilities-not-agi',grantedAuthorities:[],operationalAuthorityGranted:false,globalAgiStatus:PROTOCOL_VERDICTS.NOT_DEMONSTRATED,globalAgiValidated:false};
}
export function readEvaluation(user,id) {
  owner(user);
  const study=get('evaluation_studies',id);
  const cycles=db().prepare('SELECT value FROM evaluation_cycles WHERE study_id=? ORDER BY rowid').all(id).map(row=>JSON.parse(row.value));
  const historyRows=history(id).map(row=>({...row,event:JSON.parse(row.value)}));
  const latestCycleWithSeed=[...cycles].reverse().find(c=>c.seedCommitmentSha256||c.report?.seedCommitmentSha256||c.report?.taskCommitment);
  const seedCommitmentSha256=study.seedCommitmentSha256??study.baselineReport?.seedCommitmentSha256??study.baselineReport?.taskCommitment??latestCycleWithSeed?.seedCommitmentSha256??latestCycleWithSeed?.report?.seedCommitmentSha256??latestCycleWithSeed?.report?.taskCommitment;
  const computeAccounting=aggregateComputeAccounting([
    study.computeAccounting??study.baselineReport?.computeAccounting,
    ...cycles.map(c=>c.computeAccounting??c.report?.computeAccounting),
  ]);
  const bundle=validateReplicationBundleV1(ReplicationBundleV1({
    protocol:study.protocol||protocol,
    studyId:study.id,
    modelSha256:study.modelSha256??study.head??study.baseline,
    harnessSha256:study.harnessSha256??study.evaluator,
    seedCommitmentSha256,
    computeAccounting,
    study,
    cycles,
    history:historyRows,
  }));
  const hasArtifact=typeof study.head==='string'&&Boolean(db().prepare('SELECT 1 FROM evaluation_artifacts WHERE id=?').get(study.head));
  if(!hasArtifact) return bundle;
  const exportedArtifact=exportArtifact(study.head);
  return {...bundle,artifact:exportedArtifact,preregisteredManifest:exportedArtifact.preregisteredManifest,preregDigest:exportedArtifact.preregDigest,cryptographicSeal:exportedArtifact.cryptographicSeal};
}
async function measured(artifact,image,tasks,onProgress) {
  let previous,result; const receipts=[]; let tokens=0,gpuSeconds=0,wallTimeMs=0;
  for(let repetition=0;repetition<policy.repetitions;repetition++) {
    const snapshot=mkdtempSync(join(tmpdir(),'arkhe-evaluation-'));checkoutArtifact(artifact,snapshot);
    const startedAt=Date.now();
    result=await evaluateWorker(image,snapshot,tasks);
    const repWallTimeMs=Math.max(0,Date.now()-startedAt);
    const repTokens=Number(result.tokens??0),repGpuSeconds=Number(result.gpuSeconds??0);
    const digest=hash(result.outcomes);if(previous)demand(previous===digest,409,'Resultado não reproduzível entre repetições.');previous=digest;
    tokens+=repTokens;gpuSeconds+=repGpuSeconds;wallTimeMs+=repWallTimeMs;
    receipts.push({repetition:repetition+1,outcomesDigest:digest,buildLogDigest:result.buildLogDigest,toolCalls:result.toolCalls,tokens:repTokens,gpuSeconds:repGpuSeconds,wallTimeMs:repWallTimeMs});
    onProgress?.(repetition+1);
  }
  return {outcomes:result.outcomes,receipts,computeAccounting:normalizeComputeAccounting({tokens,gpuSeconds,wallTimeMs})};
}
export async function createStudy(user,input) {
  owner(user);demand(typeof input.name==='string'&&input.name.trim().length>=3&&input.name.length<=100,400,'Nome do estudo: 3 a 100 caracteres.');
  const release=claimLab();let started=false;
  try {
    const image=await sandboxReady(),snapshot=mkdtempSync(join(tmpdir(),'arkhe-baseline-')),manifest=sourceSnapshot(snapshot),preregManifest=input.preregManifest??input.preregisteredManifest,artifact=freezeArtifact(snapshot,manifest,preregManifest);
    demand(manifest['cognition/arkhe-agent/src/bin/arkhe-eval-worker.rs'],409,'O workspace precisa conter o adaptador arkhe-eval-worker.');
    const exported=exportArtifact(artifact);
    const study={id:randomUUID(),name:input.name.trim(),state:'measuring',boot,createdAt:now(),actorId:user.id,baseline:artifact,head:artifact,revision:0,image,protocol,policy,harnessDigest:CanonicalHarnessSpec.harnessDigest,evaluator:evaluator(),progress:EVALUATION_PROGRESS_LABELS_PTBR.baseline,authority:false,preregManifest:exported.preregisteredManifest,preregDigest:exported.preregDigest};
    saveSecret(study.id,{retentionSeed:secret(),initialSeed:secret()});saveStudy(study);record(study.id,{action:'baseline-frozen',artifact,image,evaluator:study.evaluator,harnessDigest:CanonicalHarnessSpec.harnessDigest});
    appendEvent(user.id,'evaluation_baseline_frozen','evaluation:'+study.id,{artifact,harnessDigest:CanonicalHarnessSpec.harnessDigest});started=true;
    void (async()=>{
      try {
        const seeds=get('evaluation_secrets',study.id),suite=loadEvaluationSuite({retentionSeed:seeds.retentionSeed,cycleSeed:seeds.initialSeed,roundId:study.id}),tasks=suite.tasks;
        const result=await measured(artifact,image,tasks,count=>{study.progress=EVALUATION_PROGRESS_LABELS_PTBR.baseline+' '+count+'/'+policy.repetitions;saveStudy(study);});
        const baselineMetrics=metrics(tasks,result.outcomes);
        const taskCommitment=hash(tasks),seedCommitmentSha256=hash({domain:'arkhe-intra/study-seeds/v1',retentionSeedHash:hash(seeds.retentionSeed),initialSeedHash:hash(seeds.initialSeed),taskCommitment});
        study.modelSha256=artifact;study.harnessSha256=study.evaluator;study.seedCommitmentSha256=seedCommitmentSha256;study.computeAccounting=result.computeAccounting;
        study.baselineReport={taskCommitment,modelSha256:artifact,harnessSha256:study.evaluator,seedCommitmentSha256,computeAccounting:result.computeAccounting,harnessDigest:suite.harnessDigest,roundManifest:suite.manifest,metrics:baselineMetrics,humanParityFloor:computeHumanParityFloor(baselineMetrics),receipts:result.receipts,evaluator:study.evaluator,image,policy};
        study.baselineReportDigest=hash(study.baselineReport);study.state='ready';study.progress=EVALUATION_PROGRESS_LABELS_PTBR.baseline_completed;
      }catch{study.state='failed';study.progress='';study.failure=EVALUATION_FAILURE_LABELS_PTBR['baseline-evaluation-failed'];}
      finally{study.finishedAt=now();saveStudy(study);record(study.id,{action:'baseline-measured',state:study.state,reportDigest:study.baselineReportDigest||null});appendEvent(user.id,'evaluation_baseline_measured','evaluation:'+study.id,{state:study.state});}
    })().catch(()=>console.error('Falha ao persistir evidência do baseline')).finally(release);
    return study;
  }finally{if(!started)release();}
}
export function checkoutStudyHead(studyId,destination) {
  const study=get('evaluation_studies',studyId);demand(study.state==='ready',409,'O baseline ainda não está disponível.');
  demand(study.evaluator===evaluator(),409,'O avaliador mudou; crie outro baseline antes de gerar candidatos.');
  return {manifest:checkoutArtifact(study.head,destination),artifact:study.head,revision:study.revision};
}
export async function replayBaseline(user,input) {
  owner(user);const study=get('evaluation_studies',input.studyId);
  demand(study.state==='ready'&&study.evaluator===evaluator()&&hash(study.baselineReport)===study.baselineReportDigest,409,'Baseline indisponível, alterado ou incompatível.');
  const release=claimLab();
  try {
    const image=await sandboxReady();demand(image===study.image,409,'A imagem difere do baseline.');
    record(study.id,{action:'baseline-replay-started',artifact:study.baseline});
    const seeds=get('evaluation_secrets',study.id),suite=loadEvaluationSuite({retentionSeed:seeds.retentionSeed,cycleSeed:seeds.initialSeed,roundId:study.id}),tasks=suite.tasks;
    demand(hash(tasks)===study.baselineReport.taskCommitment&&suite.harnessDigest===(study.baselineReport.harnessDigest??CanonicalHarnessSpec.harnessDigest),409,'O conjunto reservado diverge do compromisso.');
    const result=await measured(study.baseline,image,tasks);
    demand(result.receipts.every(receipt=>receipt.outcomesDigest===study.baselineReport.receipts[0].outcomesDigest)&&hash(metrics(tasks,result.outcomes))===hash(study.baselineReport.metrics),409,'O baseline não reproduziu o resultado congelado.');
    study.lastReplay={status:'PASS',at:now(),reportDigest:study.baselineReportDigest,receipts:result.receipts};saveStudy(study);record(study.id,{action:'baseline-replayed',...study.lastReplay});
    appendEvent(user.id,'evaluation_baseline_replayed','evaluation:'+study.id,{reportDigest:study.baselineReportDigest});
    return study.lastReplay;
  }catch(error){
    study.lastReplay={status:'FAIL',at:now()};study.state='replay-failed';study.failure=EVALUATION_FAILURE_LABELS_PTBR['replay-failed'];saveStudy(study);record(study.id,{action:'baseline-replay-failed'});
    throw error;
  }finally{release();}
}
export function buildCycleReport({tasks,baselineOutcomes,incumbentOutcomes,candidateOutcomes,alpha,study,candidate,receipts={},humanParityOptions={},harnessDigest,roundManifest}) {
  const comparison=compare(tasks,baselineOutcomes,incumbentOutcomes,candidateOutcomes,alpha,humanParityOptions);
  const humanParityFloor=computeHumanParityFloor(comparison.candidate,humanParityOptions);
  const reasons=[...comparison.reasons];
  if(!humanParityFloor.eligible&&!reasons.includes(HUMAN_PARITY_COLLAPSE_REASON)) reasons.push(HUMAN_PARITY_COLLAPSE_REASON);
  const gatedComparison={...comparison,eligible:Boolean(comparison.eligible&&humanParityFloor.eligible),reasons,humanParityFloor};
  return {protocol,evaluator:study.evaluator,policy,image:study.image,baseline:study.baseline,incumbent:study.head,candidate,taskCommitment:hash(tasks),...(harnessDigest!==undefined?{harnessDigest}:{}),...(roundManifest!==undefined?{roundManifest}:{}),comparison:gatedComparison,humanParityFloor,receipts,reproducible:true};
}
export async function createCycle(user,input) {
  owner(user);const study=get('evaluation_studies',input.studyId);
  demand(study.state==='ready'&&study.evaluator===evaluator(),409,'Baseline indisponível ou avaliador alterado.');
  const run=getRun(input.runId);demand(['passed','approved'].includes(run.state),409,'O candidato precisa concluir os testes de desenvolvimento.');
  demand(run.studyId===study.id&&run.parentArtifact===study.head&&hash(run.baseline)===exportArtifact(study.head).filesDigest,409,'O candidato não deriva do baseline ativo deste estudo.');
  demand(legacyHash(run.proposal)===run.proposalDigest,409,'Proposta de desenvolvimento alterada.');
  const module=catalog().find(item=>item.id===run.moduleId),proposal=validateProposal(run.proposal,module);
  const release=claimLab();let started=false;
  try {
    const image=await sandboxReady();demand(image===study.image,409,'A imagem difere da usada no baseline.');
    const snapshot=mkdtempSync(join(tmpdir(),'arkhe-candidate-')),manifest=checkoutArtifact(study.head,snapshot);
    for(const file of proposal.files){mkdirSync(dirname(join(snapshot,file.path)),{recursive:true});writeFileSync(join(snapshot,file.path),file.content);manifest[file.path]=hash(file.content);}
    const artifact=freezeArtifact(snapshot,manifest,input.preregManifest??input.preregisteredManifest??study.preregManifest);demand(artifact!==study.head,409,'O candidato é idêntico ao baseline ativo.');
    const attempt=db().prepare('SELECT COUNT(*) AS count FROM evaluation_cycles WHERE study_id=?').get(study.id).count+1;
    const cycle={id:randomUUID(),studyId:study.id,runId:run.id,state:'measuring',boot,createdAt:now(),baseline:study.baseline,incumbent:study.head,revision:study.revision,candidate:artifact,image,harnessDigest:CanonicalHarnessSpec.harnessDigest,evaluator:study.evaluator,attempt,alpha:policy.maximumP/(attempt*(attempt+1)),progress:EVALUATION_PROGRESS_LABELS_PTBR.baseline,authority:false};
    saveSecret(cycle.id,{seed:secret()});saveCycle(cycle);record(study.id,{action:'cycle-started',cycleId:cycle.id,parent:study.head,candidate:artifact,harnessDigest:CanonicalHarnessSpec.harnessDigest});started=true;
    void (async()=>{
      try {
        const seeds=get('evaluation_secrets',study.id),fresh=get('evaluation_secrets',cycle.id),suite=loadEvaluationSuite({retentionSeed:seeds.retentionSeed,cycleSeed:fresh.seed,roundId:cycle.id}),tasks=suite.tasks;
        const measuredArtifacts={};
        for(const [role,artifactId] of [['baseline',study.baseline],['incumbent',study.head],['candidate',artifact]]) {
          const roleLabel=EVALUATION_PROGRESS_LABELS_PTBR[role]||role;
          if(!measuredArtifacts[artifactId])measuredArtifacts[artifactId]=await measured(artifactId,image,tasks,count=>{cycle.progress=roleLabel+' '+count+'/'+policy.repetitions;saveCycle(cycle);});
        }
        const baseline=measuredArtifacts[study.baseline],incumbent=measuredArtifacts[study.head],candidate=measuredArtifacts[artifact];
        const reportBody=buildCycleReport({tasks,baselineOutcomes:baseline.outcomes,incumbentOutcomes:incumbent.outcomes,candidateOutcomes:candidate.outcomes,alpha:cycle.alpha,study,candidate:artifact,harnessDigest:suite.harnessDigest,roundManifest:suite.manifest,receipts:Object.fromEntries(Object.entries(measuredArtifacts).map(([id,value])=>[id,value.receipts])),humanParityOptions:input.humanParityOptions||{}});
        const seedCommitmentSha256=hash({domain:'arkhe-intra/cycle-seeds/v1',retentionSeedHash:hash(seeds.retentionSeed),cycleSeedHash:hash(fresh.seed),taskCommitment:reportBody.taskCommitment});
        const computeAccounting=aggregateComputeAccounting(Object.values(measuredArtifacts).map(value=>value.computeAccounting));
        const replicationBundle=validateReplicationBundleV1(ReplicationBundleV1({
          protocol,
          studyId:study.id,
          cycleId:cycle.id,
          modelSha256:artifact,
          harnessSha256:study.evaluator,
          seedCommitmentSha256,
          computeAccounting,
          study:{id:study.id,baseline:study.baseline,incumbent:study.head,revision:study.revision},
          cycles:[],
          history:[],
          report:reportBody,
        }));
        cycle.modelSha256=replicationBundle.modelSha256;
        cycle.harnessSha256=replicationBundle.harnessSha256;
        cycle.seedCommitmentSha256=replicationBundle.seedCommitmentSha256;
        cycle.computeAccounting=replicationBundle.computeAccounting;
        cycle.replicationBundle=replicationBundle;
        cycle.report={...reportBody,modelSha256:replicationBundle.modelSha256,harnessSha256:replicationBundle.harnessSha256,seedCommitmentSha256:replicationBundle.seedCommitmentSha256,computeAccounting:replicationBundle.computeAccounting,bundleDigest:replicationBundle.bundleDigest};
        cycle.evidenceDigest=hash(cycle.report);cycle.state=cycle.report.comparison.eligible&&cycle.report.humanParityFloor.eligible?'eligible':'blocked';cycle.progress=EVALUATION_PROGRESS_LABELS_PTBR.comparison_completed;
      }catch{cycle.state='failed';cycle.progress='';cycle.failure=EVALUATION_FAILURE_LABELS_PTBR['independent-evaluation-failed'];}
      finally{cycle.finishedAt=now();saveCycle(cycle);record(study.id,{action:'cycle-measured',cycleId:cycle.id,state:cycle.state,evidenceDigest:cycle.evidenceDigest||null});appendEvent(user.id,'evaluation_cycle_measured','evaluation:'+study.id,{cycleId:cycle.id,state:cycle.state});}
    })().catch(()=>console.error('Falha ao persistir evidência do ciclo')).finally(release);
    return cycle;
  }finally{if(!started)release();}
}
function decision(user,input) {
  owner(user);const study=get('evaluation_studies',input.studyId);demand(study.state==='ready',409,'Baseline indisponível.');history(study.id);
  demand(study.evaluator===evaluator(),409,'O avaliador mudou.');
  if(input.action==='promote') {
    const cycle=get('evaluation_cycles',input.cycleId);
    const parityOk=cycle.report?.humanParityFloor?cycle.report.humanParityFloor.eligible===true:true;
    demand(cycle.studyId===study.id&&cycle.state==='eligible'&&cycle.report?.comparison.eligible&&parityOk&&hash(cycle.report)===cycle.evidenceDigest,409,'O ciclo não é elegível ou a evidência foi alterada.');
    demand(cycle.incumbent===study.head&&cycle.revision===study.revision,409,'O baseline ativo mudou; execute outra comparação.');
    artifactManifest(cycle.candidate);
    return {study,cycle,target:cycle.candidate,evidence:cycle.evidenceDigest};
  }
  demand(input.action==='rollback',400,'Decisão inválida.');
  const allowed=new Set([study.baseline,...history(study.id).map(row=>JSON.parse(row.value)).filter(event=>event.action==='promote').map(event=>event.target)]);
  demand(allowed.has(input.target)&&input.target!==study.head,409,'Rollback exige um baseline ou candidato previamente promovido.');
  artifactManifest(input.target);return {study,target:input.target,evidence:study.baselineReportDigest};
}
export function evaluationChallenge(user,input) {
  const {study,cycle,target,evidence}=decision(user,input);
  return {statement:canonical({domain:'arkhe-intra/evaluation-decision/v1',studyId:study.id,revision:study.revision,currentHead:study.head,action:input.action,cycleId:cycle?.id||null,target,evidenceDigest:evidence,actorId:user.id})};
}
export function decideEvaluation(user,input) {
  const {statement}=evaluationChallenge(user,input);demand(verifySignature(statement,input.signature,user.publicKey),403,'Assinatura de governança inválida.');
  return transaction(()=>{
    demand(evaluationChallenge(user,input).statement===statement,409,'A decisão ficou desatualizada.');
    const {study,cycle,target,evidence}=decision(user,input),previous=study.head;
    // Verify all bytes again; promotion/rollback changes only an isolated study pointer.
    checkoutArtifact(target,mkdtempSync(join(tmpdir(),'arkhe-decision-check-')));
    study.head=target;study.revision++;saveStudy(study);
    if(cycle){cycle.state='promoted';cycle.review={statement,signature:input.signature,publicKey:user.publicKey,at:now()};saveCycle(cycle);}
    record(study.id,{action:input.action,cycleId:cycle?.id||null,previous,target,revision:study.revision,evidenceDigest:evidence,statement,signature:input.signature,publicKey:user.publicKey});
    appendEvent(user.id,'evaluation_'+input.action,'evaluation:'+study.id,{previous,target,revision:study.revision});
    return {studyId:study.id,head:target,revision:study.revision,action:input.action,liveWorkspaceModified:false,grantedAuthorities:[],operationalAuthorityGranted:false,globalAgiStatus:PROTOCOL_VERDICTS.NOT_DEMONSTRATED,globalAgiValidated:false};
  });
}
