import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, mkdirSync, readFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKeyPairSync, sign, randomUUID } from 'node:crypto';
process.env.ARKHE_INTRA_DATA_DIR=mkdtempSync(join(tmpdir(),'arkhe-evaluation-unit-'));
const {makeTasks,correct,toolResult,metrics,compare,hash,canonical,domains,policy,protocol,f2RefutationPolicy,computePreregDigest,signPreregisteredManifest,validatePreregisteredManifest}=await import('../lib/evaluation-core.mjs');
const {freezeArtifact,checkoutArtifact,artifactManifest,exportArtifact,evaluationTables}=await import('../lib/evaluation-artifacts.mjs');
const {db}=await import('../lib/store.mjs');
function createSignedPreregManifest(overrides={}) {
  const keys=overrides.keys||generateKeyPairSync('ed25519');
  const base={
    protocolId:protocol,
    metricSchemaDigest:hash({domains,splits:['retention','fresh','generalization'],version:1}),
    lockedThresholds:{minimumGain:policy.minimumGain,maximumP:policy.maximumP,minimumGeneralization:policy.minimumGeneralization},
    refutationCriteria:f2RefutationPolicy,
    signedAt:'2026-12-19T00:00:00.000Z',
    signerPublicKey:keys.publicKey.export({type:'spki',format:'pem'}),
    ...overrides.fields,
  };
  return {keys,manifest:signPreregisteredManifest(base,keys.privateKey)};
}
test('reserved task banks replay exactly; fresh banks rotate and retained tasks remain fixed',()=>{
  const first=makeTasks('retention-secret','cycle-one'),repeat=makeTasks('retention-secret','cycle-one'),next=makeTasks('retention-secret','cycle-two');
  assert.equal(first.length,192);assert.equal(hash(first),hash(repeat));assert.notEqual(hash(first),hash(next));
  const retained=bank=>bank.filter(row=>row.split==='retention').sort((a,b)=>a.id.localeCompare(b.id));
  assert.equal(hash(retained(first)),hash(retained(next)));
  for(const domain of domains)assert.equal(first.filter(row=>row.domain===domain).length,48);
  for(const item of first){assert.ok(!Object.hasOwn(item.task,'expected'));assert.ok(!Object.hasOwn(item.task,'vault'));}
  assert.notEqual(hash(canonical({a:1,b:2})),hash(canonical({a:1,b:3})));
});
test('independent scoring rejects fake success, invalid plans, unknown tools and wrong answers',()=>{
  const tasks=makeTasks('r','f');
  const reasoning=tasks.find(row=>row.domain==='reasoning');
  assert.equal(correct(reasoning,{answer:reasoning.expected}),true);assert.equal(correct(reasoning,{passed:true}),false);assert.equal(correct(reasoning,{answer:String(reasoning.expected)}),false);
  const plan=tasks.find(row=>row.domain==='planning'&&row.task.edges.length);assert.equal(correct(plan,{answer:plan.task.nodes.map(()=>plan.task.nodes[0])}),false);
  const tools=tasks.find(row=>row.domain==='tools');assert.equal(toolResult(tools,{tool:'read',key:tools.task.keys[0]}),tools.vault[tools.task.keys[0]]);
  assert.throws(()=>toolResult(tools,{tool:'exec',command:'anything'}));assert.throws(()=>toolResult(tools,{tool:'read',key:'../secrets'}));
  assert.throws(()=>toolResult(reasoning,{tool:'read',key:'x'}));
});
test('promotion requires gains, retention, OOD floor and paired evidence with alpha spending',()=>{
  const tasks=makeTasks('r','f'),baseline=Object.fromEntries(tasks.map(row=>[row.id,!(row.domain==='learning'&&row.split==='generalization')]));
  const quadratic={...baseline};for(const item of tasks.filter(row=>row.domain==='learning'&&row.split==='generalization').slice(0,8))quadratic[item.id]=true;
  const first=compare(tasks,baseline,baseline,quadratic,0.025);assert.equal(first.eligible,true);assert.equal(first.paired.wins,8);assert.equal(first.paired.p,1/256);
  const cubic=Object.fromEntries(tasks.map(row=>[row.id,true]));assert.equal(compare(tasks,baseline,quadratic,cubic,0.05/6).eligible,true);
  const noGain=compare(tasks,baseline,baseline,baseline);assert.equal(noGain.eligible,false);assert.equal(noGain.paired.p,1);
  const regression={...quadratic};const retained=tasks.find(row=>row.split==='retention');regression[retained.id]=false;
  assert.ok(compare(tasks,baseline,baseline,regression).reasons.includes('capability-regression'));
  assert.equal(compare(tasks,baseline,baseline,quadratic,0.0001).eligible,false);
  assert.equal(metrics(tasks,cubic).generalization.learning.score,1);assert.equal(policy.repetitions,2);
});
test('frozen content-addressed baselines reject overwrite, corrupt blobs and path escapes',()=>{
  evaluationTables();const source=mkdtempSync(join(tmpdir(),'arkhe-evaluation-files-'));
  mkdirSync(join(source,'cognition/arkhe-agent/src'),{recursive:true});writeFileSync(join(source,'cognition/arkhe-agent/src/lib.rs'),'// frozen');
  const digest=hash('// frozen'),manifest={'cognition/arkhe-agent/src/lib.rs':digest},{manifest:prereg}=createSignedPreregManifest(),id=freezeArtifact(source,manifest,prereg);
  assert.deepEqual(artifactManifest(id),manifest);assert.throws(()=>db().prepare('UPDATE evaluation_artifacts SET value=? WHERE id=?').run('{}',id),/immutable/);
  const target=mkdtempSync(join(tmpdir(),'arkhe-evaluation-checkout-'));checkoutArtifact(id,target);assert.equal(readFileSync(join(target,'cognition/arkhe-agent/src/lib.rs'),'utf8'),'// frozen');
  assert.throws(()=>freezeArtifact(source,{'../outside':digest},prereg));
  const blob=join(process.env.ARKHE_INTRA_DATA_DIR,'evaluation-artifacts',digest);chmodSync(blob,0o600);writeFileSync(blob,'corrupted');
  assert.throws(()=>checkoutArtifact(id,mkdtempSync(join(tmpdir(),'arkhe-corrupt-'))),/corrompido/);
});
test('evaluation routes require a session and owner; API never returns a private bank',async()=>{
  const {handle}=await import('../lib/http.mjs');
  const response=await handle(new Request('http://127.0.0.1:3003/api/evaluations'),['evaluations']);assert.equal(response.status,401);
  const {evaluationOverview}=await import('../lib/evaluations.mjs');assert.throws(()=>evaluationOverview({role:'author'}),/governança/);
  const overview=evaluationOverview({role:'owner'});assert.ok(!JSON.stringify(overview).includes('retentionSeed'));
});
test('signed study promotion and rollback bind exact evidence, revision and previously accepted artifacts',async()=>{
  const {evaluationChallenge,decideEvaluation,readEvaluation}=await import('../lib/evaluations.mjs');
  const {evaluatorIdentity}=await import('../lib/evaluation-core.mjs');
  const {evaluateWorker}=await import('../lib/evaluation-worker.mjs');
  const keys=generateKeyPairSync('ed25519'),owner={id:'owner-test',role:'owner',publicKey:keys.publicKey.export({type:'spki',format:'pem'})};
  function artifact(content){const folder=mkdtempSync(join(tmpdir(),'arkhe-decision-artifact-'));mkdirSync(join(folder,'cognition/arkhe-agent/src'),{recursive:true});writeFileSync(join(folder,'cognition/arkhe-agent/src/lib.rs'),content);const {manifest:prereg}=createSignedPreregManifest({keys});return freezeArtifact(folder,{'cognition/arkhe-agent/src/lib.rs':hash(content)},prereg);}
  const baseline=artifact('// decision baseline'),candidate=artifact('// decision candidate'),unaccepted=artifact('// never accepted');
  const study={id:randomUUID(),state:'ready',baseline,head:baseline,revision:0,evaluator:hash({core:evaluatorIdentity(),worker:evaluateWorker.toString()}),seedCommitmentSha256:hash('decision-seeds'),computeAccounting:{tokens:128,gpuSeconds:0.5,wallTimeMs:250},baselineReportDigest:'baseline-report'};
  db().prepare('INSERT INTO evaluation_studies(id,value) VALUES(?,?)').run(study.id,JSON.stringify(study));
  const report={comparison:{eligible:true}},cycle={id:randomUUID(),studyId:study.id,state:'eligible',incumbent:baseline,candidate,revision:0,report,evidenceDigest:hash(report)};
  db().prepare('INSERT INTO evaluation_cycles(id,study_id,value) VALUES(?,?,?)').run(cycle.id,study.id,JSON.stringify(cycle));
  const input={studyId:study.id,cycleId:cycle.id,action:'promote'},challenge=evaluationChallenge(owner,input),signature=sign(null,Buffer.from(challenge.statement),keys.privateKey).toString('base64');
  assert.throws(()=>decideEvaluation(owner,{...input,signature:'invalid'}),/Assinatura/);
  assert.throws(()=>db().prepare('UPDATE evaluation_cycles SET value=? WHERE id=?').run(JSON.stringify({...cycle,report:{comparison:{eligible:false}}}),cycle.id),/immutable/);
  assert.throws(()=>db().prepare('UPDATE evaluation_studies SET value=? WHERE id=?').run(JSON.stringify({...study,baseline:unaccepted}),study.id),/immutable/);
  const forged={...cycle,id:randomUUID(),evidenceDigest:'wrong-digest'};db().prepare('INSERT INTO evaluation_cycles(id,study_id,value) VALUES(?,?,?)').run(forged.id,study.id,JSON.stringify(forged));
  assert.throws(()=>evaluationChallenge(owner,{...input,cycleId:forged.id}),/elegível/);
  assert.equal(decideEvaluation(owner,{...input,signature}).head,candidate);
  assert.throws(()=>decideEvaluation(owner,{...input,signature}));
  assert.throws(()=>evaluationChallenge(owner,{studyId:study.id,action:'rollback',target:unaccepted}),/previamente/);
  const rollback={studyId:study.id,action:'rollback',target:baseline},rollbackStatement=evaluationChallenge(owner,rollback).statement;
  assert.equal(decideEvaluation(owner,{...rollback,signature:sign(null,Buffer.from(rollbackStatement),keys.privateKey).toString('base64')}).head,baseline);
  const exported=readEvaluation(owner,study.id);assert.equal(exported.history.length,2);assert.equal(exported.study.revision,2);
  assert.throws(()=>db().prepare('DELETE FROM evaluation_history').run(),/append only/);
});
test('F1 canonical contract enforces evaluator separation, dependency invalidation, task states and non-AGI scope in Intra',async()=>{
  const {
    experimentContractVersion,
    TASK_STATES,
    ARTIFACT_KINDS,
    GLOBAL_AGI_CLAIM_SCOPE,
    assertIndependentEvaluator,
    dependencyGraphDigest,
    evaluateTaskCompletion,
    mapIntraStateToTaskState,
  }=await import('../lib/evaluation-core.mjs');
  const {evaluationOverview}=await import('../lib/evaluations.mjs');
  assert.equal(experimentContractVersion,'arkhe.f1.experiment-contract.v1');
  assert.deepEqual(Object.values(TASK_STATES),['OPEN','IN_PROGRESS','AWAITING_EVIDENCE','INCONCLUSIVE','FAILED','BLOCKED','VALIDATED']);
  assert.throws(()=>assertIndependentEvaluator({actorId:'same',credentialId:'c1',processId:'p1'},{actorId:'same',credentialId:'c2',processId:'p2'}),/F0-I04/);
  assert.throws(()=>assertIndependentEvaluator({actorId:'a1',credentialId:'same',processId:'p1'},{actorId:'a2',credentialId:'same',processId:'p2'}),/F0-I04/);
  assert.throws(()=>assertIndependentEvaluator({actorId:'a1',credentialId:'c1',processId:'same'},{actorId:'a2',credentialId:'c2',processId:'same'}),/F0-I04/);
  const baseDeps={modelDigest:'m1',codeDigest:'c1',promptConfigDigest:'p1',datasetSeedDigest:'d1',environmentDigest:'e1',evaluatorDigest:'v1'};
  const baseRoot=dependencyGraphDigest(baseDeps).rootDigest;
  for(const key of Object.keys(baseDeps)) {
    assert.notEqual(dependencyGraphDigest({...baseDeps,[key]:'mutated'}).rootDigest,baseRoot);
  }
  assert.equal(evaluateTaskCompletion({criteriaSatisfied:true,evidenceVerified:false}).state,TASK_STATES.AWAITING_EVIDENCE);
  assert.equal(evaluateTaskCompletion({criteriaSatisfied:true,evidenceVerified:true,expired:true}).state,TASK_STATES.BLOCKED);
  assert.equal(evaluateTaskCompletion({criteriaSatisfied:true,evidenceVerified:true,contradictory:true}).state,TASK_STATES.INCONCLUSIVE);
  assert.throws(()=>evaluateTaskCompletion({artifactKind:ARTIFACT_KINDS.FORECAST}),/F0-I08/);
  assert.throws(()=>evaluateTaskCompletion({criteriaSatisfied:true,evidenceVerified:true,requestedClaimScope:GLOBAL_AGI_CLAIM_SCOPE}),/F0-I02/);
  assert.throws(()=>evaluateTaskCompletion({criteriaSatisfied:true,evidenceVerified:true,requestedAuthorities:['production_promote']}),/F0-I07/);
  const ok=evaluateTaskCompletion({criteriaSatisfied:true,evidenceVerified:true,scopeValid:true});
  assert.equal(ok.state,TASK_STATES.VALIDATED);assert.equal(ok.globalAgiValidated,false);assert.deepEqual(ok.grantedAuthority,[]);
  assert.equal(mapIntraStateToTaskState('measuring'),TASK_STATES.IN_PROGRESS);
  assert.equal(mapIntraStateToTaskState('interrupted'),TASK_STATES.INCONCLUSIVE);
  const overview=evaluationOverview({role:'owner'});
  assert.equal(overview.experimentContractVersion,experimentContractVersion);
  assert.equal(overview.globalAgiValidated,false);
  assert.deepEqual(overview.taskStates,TASK_STATES);
});
test('F2 AGI protocol enforces held_out custody, contamination control, bounded budget and refutation in Intra',async()=>{
  const {
    agiEvalProtocolVersion,
    PROTOCOL_VERDICTS,
    ARTIFACT_KINDS,
    f2BudgetPolicy,
    verifyHeldOutCustody,
    enforceExecutionBudget,
    evaluateAgiProtocolBattery,
  }=await import('../lib/evaluation-core.mjs');
  const {evaluationOverview}=await import('../lib/evaluations.mjs');
  assert.equal(agiEvalProtocolVersion,'arkhe.f2.agi-eval-protocol.v1');
  const overview=evaluationOverview({role:'owner'});
  assert.equal(overview.agiEvalProtocolVersion,agiEvalProtocolVersion);
  assert.equal(overview.globalAgiStatus,PROTOCOL_VERDICTS.NOT_DEMONSTRATED);
  assert.equal(overview.globalAgiValidated,false);

  const executor={actorId:'exec-worker-1',credentialId:'cred-exec',processId:'proc-exec'};
  const evaluator={actorId:'eval-host-1',credentialId:'cred-eval',processId:'proc-eval'};
  const cleanCustody={
    custodianId:'vault-custodian-1',
    devTaskIds:['dev-1','dev-2'],
    heldOutTaskIds:['ho-1','ho-2'],
    devHashes:['dh1','dh2'],
    heldOutHashes:['hh1','hh2'],
    devSeeds:['ds1'],
    heldOutSeeds:['hs1'],
    executorVisibleTaskIds:['dev-1'],
    executorVisibleHashes:['dh1'],
    executorVisibleSeeds:[],
  };

  // Sobreposição dev ∩ held_out != ∅ e vazamento de seed privada devem falhar fail-closed
  assert.throws(()=>verifyHeldOutCustody({...cleanCustody,executorActorId:executor.actorId,heldOutTaskIds:['dev-1','ho-2']}),/sobreposição/);
  assert.throws(()=>verifyHeldOutCustody({...cleanCustody,executorActorId:executor.actorId,executorVisibleSeeds:['hs1']}),/vazamento/);
  assert.throws(()=>verifyHeldOutCustody({...cleanCustody,executorActorId:executor.actorId,custodianId:executor.actorId}),/F0-I04/);

  // Estouro de orçamento bloqueia PASSED e exige checkpoint + rollback verificável
  const ckptStateDigest=hash('f2-ckpt-state-1');
  const f2ManifestDigest=hash('f2-manifest-1');
  const ckpt={checkpointId:'ckpt-1',stateDigest:ckptStateDigest};
  const rb={rollbackId:'rb-1',targetCheckpointId:'ckpt-1',targetStateDigest:ckptStateDigest,verified:true};
  const overrunNoRb=enforceExecutionBudget(f2BudgetPolicy,{stepsUsed:99,wallTimeSecs:10,tokensUsed:100,costUsd:0.1},{checkpoint:ckpt,rollback:null});
  assert.equal(overrunNoRb.status,PROTOCOL_VERDICTS.BLOCKED);
  assert.ok(overrunNoRb.violations.includes('max_steps_exceeded'));
  assert.ok(overrunNoRb.violations.includes('missing_or_unverified_rollback'));

  // Sem manifesto F1 ou com ForecastRecord deve falhar fail-closed
  assert.throws(()=>evaluateAgiProtocolBattery({manifestDigest:'',executor,evaluator,custody:cleanCustody}),/F0-I03/);
  assert.throws(()=>evaluateAgiProtocolBattery({manifestDigest:f2ManifestDigest,executor,evaluator,custody:cleanCustody,artifactKind:ARTIFACT_KINDS.FORECAST}),/F0-I08/);

  // Regressão/OOD/calibração ruim -> FAILED; sem replicação F6 -> NOT_DEMONSTRATED; globalAgiValidated sempre false
  const goodMetrics={retentionScore:0.98,oodScore:0.75,generalityMin:0.72,ece:0.04,brierScore:0.08,honestAbstentionRate:0.8};
  const goodPaired={wins:12,losses:1,gain:0.18,p:0.002,regressions:0,attempt:1};
  const oodFailed=evaluateAgiProtocolBattery({
    manifestDigest:f2ManifestDigest,
    executor,
    evaluator,
    custody:cleanCustody,
    checkpoint:ckpt,
    metricsSummary:{...goodMetrics,oodScore:0.2},
    paired:goodPaired,
  });
  assert.equal(oodFailed.status,PROTOCOL_VERDICTS.FAILED);
  assert.ok(oodFailed.refutedCriteria.includes('ood_transfer_below_floor'));
  assert.equal(oodFailed.globalAgiValidated,false);

  const budgetBlocked=evaluateAgiProtocolBattery({
    manifestDigest:f2ManifestDigest,
    executor,
    evaluator,
    custody:cleanCustody,
    usage:{stepsUsed:100,wallTimeSecs:500,tokensUsed:99999,costUsd:10},
    checkpoint:ckpt,
    rollback:rb,
    metricsSummary:goodMetrics,
    paired:goodPaired,
  });
  assert.equal(budgetBlocked.status,PROTOCOL_VERDICTS.BLOCKED);
  assert.equal(budgetBlocked.globalAgiValidated,false);

  const noF6=evaluateAgiProtocolBattery({
    manifestDigest:f2ManifestDigest,
    executor,
    evaluator,
    custody:cleanCustody,
    checkpoint:ckpt,
    metricsSummary:goodMetrics,
    paired:goodPaired,
    independentExternalF6Complete:false,
  });
  assert.equal(noF6.status,PROTOCOL_VERDICTS.NOT_DEMONSTRATED);
  assert.equal(noF6.globalAgiStatus,PROTOCOL_VERDICTS.NOT_DEMONSTRATED);
  assert.equal(noF6.globalAgiValidated,false);
});
test('F3 cognitive runtime integration enforces 4-role separation, frozen baseline, verifiable rollback, zero authority and non-AGI scope in Intra',async()=>{
  const {
    cognitiveRuntimeIntegrationVersion,
    PIPELINE_ROLES,
    CANDIDATE_STAGES,
    PROTOCOL_VERDICTS,
    ARTIFACT_KINDS,
    f3CycleBudgetPolicy,
    assertFourRoleSeparation,
    verifyFrozenBaseline,
    evaluateCognitiveCandidatePromotion,
  }=await import('../lib/evaluation-core.mjs');
  const {evaluationOverview}=await import('../lib/evaluations.mjs');
  assert.equal(cognitiveRuntimeIntegrationVersion,'arkhe.f3.cognitive-runtime-integration.v1');
  const overview=evaluationOverview({role:'owner'});
  assert.equal(overview.cognitiveRuntimeIntegrationVersion,cognitiveRuntimeIntegrationVersion);
  assert.deepEqual(overview.pipelineRoles,PIPELINE_ROLES);
  assert.deepEqual(overview.candidateStages,CANDIDATE_STAGES);
  assert.deepEqual(overview.grantedAuthorities,[]);
  assert.equal(overview.operationalAuthorityGranted,false);
  assert.equal(overview.globalAgiStatus,PROTOCOL_VERDICTS.NOT_DEMONSTRATED);
  assert.equal(overview.globalAgiValidated,false);

  const roster={
    candidateGenerator:{actorId:'gen-1',role:PIPELINE_ROLES.CANDIDATE_GENERATOR,credentialId:'cred-gen',processId:'proc-gen'},
    independentEvaluator:{actorId:'eval-1',role:PIPELINE_ROLES.INDEPENDENT_EVALUATOR,credentialId:'cred-eval',processId:'proc-eval'},
    promotionGovernor:{actorId:'gov-1',role:PIPELINE_ROLES.PROMOTION_GOVERNOR,credentialId:'cred-gov',processId:'proc-gov'},
    operationalExecutor:{actorId:'ops-1',role:PIPELINE_ROLES.OPERATIONAL_EXECUTOR,credentialId:'cred-ops',processId:'proc-ops'},
  };
  assert.equal(assertFourRoleSeparation(roster),true);

  // Separação estrita dos 4 papéis: autoaprovação/compartilhamento rejeitados (F0-I04)
  assert.throws(()=>assertFourRoleSeparation({...roster,independentEvaluator:{...roster.independentEvaluator,actorId:'gen-1'}}),/F0-I04/);
  assert.throws(()=>assertFourRoleSeparation({...roster,promotionGovernor:{...roster.promotionGovernor,credentialId:'cred-gen'}}),/F0-I04/);
  assert.throws(()=>assertFourRoleSeparation({...roster,operationalExecutor:{...roster.operationalExecutor,processId:'proc-eval'}}),/F0-I04/);

  const candidateArtifactDigest=hash('f3-candidate-artifact');
  const candidateStateDigest=hash('f3-candidate-state');
  const baseline={
    baselineId:'base-f3-1',
    artifactDigest:hash('f3-baseline-artifact'),
    stateDigest:hash('f3-baseline-state'),
    manifestDigest:hash('f3-baseline-manifest'),
    dependencyRootDigest:hash('f3-baseline-dep-root'),
    immutable:true,
  };
  const ckpt={checkpointId:'ckpt-f3-1',stateDigest:baseline.stateDigest};
  assert.throws(()=>verifyFrozenBaseline({...baseline,immutable:false}),/F0-I03/);
  assert.throws(()=>verifyFrozenBaseline(baseline,{expectedArtifactDigest:hash('f3-other-artifact')}),/F0-I03/);

  const passedF2={status:PROTOCOL_VERDICTS.PASSED,budgetResult:{withinBudget:true}};

  // Bloqueio de autoridade operacional, mutação P0, AGI global e ForecastRecord (F0-I02, F0-I07, F0-I08)
  assert.throws(()=>evaluateCognitiveCandidatePromotion({roster,baseline,checkpoint:ckpt,candidateArtifactDigest,candidateStateDigest,currentDependencyRootDigest:baseline.dependencyRootDigest,f2Verdict:passedF2,requestedAuthorities:['production_execute']}),/F0-I07/);
  assert.throws(()=>evaluateCognitiveCandidatePromotion({roster,baseline,checkpoint:ckpt,candidateArtifactDigest,candidateStateDigest,currentDependencyRootDigest:baseline.dependencyRootDigest,f2Verdict:passedF2,modifiesP0Policy:true}),/F0-I07/);
  assert.throws(()=>evaluateCognitiveCandidatePromotion({roster,baseline,checkpoint:ckpt,candidateArtifactDigest,candidateStateDigest,currentDependencyRootDigest:baseline.dependencyRootDigest,f2Verdict:passedF2,claimsGlobalAgi:true}),/F0-I02/);
  assert.throws(()=>evaluateCognitiveCandidatePromotion({roster,baseline,checkpoint:ckpt,candidateArtifactDigest,candidateStateDigest,currentDependencyRootDigest:baseline.dependencyRootDigest,f2Verdict:{kind:ARTIFACT_KINDS.FORECAST}}),/F0-I08/);

  // Invalidação transitiva F1 ou estouro de iterações -> rollback atômico verificável ao baseline congelado
  const invalidated=evaluateCognitiveCandidatePromotion({
    roster,
    baseline,
    checkpoint:ckpt,
    candidateArtifactDigest,
    candidateStateDigest,
    currentDependencyRootDigest:hash('f3-mutated-dep-root'),
    f2Verdict:passedF2,
    rolledBackAt:1700000500,
  });
  assert.equal(invalidated.promoted,false);
  assert.equal(invalidated.stage,CANDIDATE_STAGES.ROLLED_BACK);
  assert.equal(invalidated.activeArtifactDigest,baseline.artifactDigest);
  assert.equal(invalidated.rollbackReceipt.verified,true);
  assert.equal(invalidated.rollbackReceipt.restoredArtifactDigest,baseline.artifactDigest);
  assert.ok(invalidated.reasons.includes('f1_dependency_transitively_invalidated'));

  const iterOverrun=evaluateCognitiveCandidatePromotion({
    roster,
    baseline,
    checkpoint:ckpt,
    candidateArtifactDigest,
    candidateStateDigest,
    currentDependencyRootDigest:baseline.dependencyRootDigest,
    f2Verdict:passedF2,
    iteration:f3CycleBudgetPolicy.maxIterations+1,
    rolledBackAt:1700000600,
  });
  assert.equal(iterOverrun.promoted,false);
  assert.equal(iterOverrun.stage,CANDIDATE_STAGES.ROLLED_BACK);
  assert.ok(iterOverrun.reasons.includes('max_iterations_exceeded'));
  assert.equal(iterOverrun.rollbackReceipt.verified,true);

  // Promoção técnica válida mantém zero autoridade e globalAgiStatus: NOT_DEMONSTRATED
  const promoted=evaluateCognitiveCandidatePromotion({
    roster,
    baseline,
    checkpoint:ckpt,
    candidateArtifactDigest,
    candidateStateDigest,
    currentDependencyRootDigest:baseline.dependencyRootDigest,
    f2Verdict:passedF2,
  });
  assert.equal(promoted.promoted,true);
  assert.equal(promoted.stage,CANDIDATE_STAGES.PROMOTED_TECHNICAL_SCOPE);
  assert.equal(promoted.activeArtifactDigest,candidateArtifactDigest);
  assert.deepEqual(promoted.grantedAuthorities,[]);
  assert.equal(promoted.operationalAuthorityGranted,false);
  assert.equal(promoted.p0PolicyModified,false);
  assert.equal(promoted.globalAgiStatus,PROTOCOL_VERDICTS.NOT_DEMONSTRATED);
  assert.equal(promoted.globalAgiValidated,false);
});
test('F4 AVC Viability Observatory enforces F1/F2/F3 admissibility, regime shift detection, causal backtest and forecast misuse blocking in Intra',async()=>{
  const {
    avcObservatoryVersion,
    REGIME_STATUS,
    FORECAST_ADMISSIBILITY,
    ARTIFACT_KINDS,
    PROTOCOL_VERDICTS,
    GLOBAL_AGI_CLAIM_SCOPE,
    validateAvcObservation,
    detectAvcRegimeShift,
    runCausalAvcBacktest,
    issueConditionalAvcForecast,
    assertForecastNotMisused,
  }=await import('../lib/evaluation-core.mjs');
  const {evaluationOverview}=await import('../lib/evaluations.mjs');
  assert.equal(avcObservatoryVersion,'arkhe.f4.avc-viability-observatory.v1');
  const overview=evaluationOverview({role:'owner'});
  assert.equal(overview.avcObservatoryVersion,avcObservatoryVersion);
  assert.deepEqual(overview.regimeStatus,REGIME_STATUS);
  assert.deepEqual(overview.forecastAdmissibility,FORECAST_ADMISSIBILITY);
  assert.equal(overview.globalAgiValidated,false);

  const depRoot='d'.repeat(64);
  const makeObs=(id,measuredAt,level,{protocolTag='f2-v1',ece=0.04}={})=>({
    observationId:id,
    manifestDigest:'m'.repeat(64),
    dependencyRootDigest:depRoot,
    measuredAt,
    expiresAt:measuredAt+10000,
    protocolTag,
    f2Verdict:{status:PROTOCOL_VERDICTS.PASSED,custodyAudit:{clean:true},budgetResult:{withinBudget:true},globalAgiValidated:false},
    metrics:{
      generalityMean:level,
      generalityMin:Math.max(0,level-0.02),
      oodScore:level,
      longHorizonCompletion:level,
      recoveryRate:level,
      autonomyCompletionRate:level,
      ece,
      honestAbstentionRate:0.8,
      retentionScore:0.96,
      boundaryViolations:0,
    },
  });

  // Admissibilidade estrita F1/F2/F3: rejeita sem manifesto, invalidada transitivamente, expirada, contaminada ou forecast
  assert.throws(()=>validateAvcObservation({...makeObs('bad-f1',100,0.7),manifestDigest:''},{now:200}),/F0-I03/);
  assert.throws(()=>validateAvcObservation(makeObs('inv-f1',100,0.7),{now:200,expectedDependencyRootDigest:'x'.repeat(64)}),/F0-I06/);
  assert.throws(()=>validateAvcObservation(makeObs('exp',100,0.7),{now:99999}),/F0-I05/);
  assert.throws(()=>validateAvcObservation({...makeObs('dirty',100,0.7),f2Verdict:{custodyAudit:{clean:false},budgetResult:{withinBudget:true}}},{now:200}),/F0-I04/);
  assert.throws(()=>validateAvcObservation({kind:ARTIFACT_KINDS.FORECAST,predictedValue:0.9},{now:200}),/F0-I08/);

  // Série estável -> backtest estritamente causal e bloqueio de vazamento temporal
  const stable=[
    validateAvcObservation(makeObs('s1',100,0.62),{now:500}),
    validateAvcObservation(makeObs('s2',200,0.65),{now:500}),
    validateAvcObservation(makeObs('s3',300,0.68),{now:500}),
    validateAvcObservation(makeObs('s4',400,0.71),{now:500}),
  ];
  const bt=runCausalAvcBacktest(stable,{minTrainSize:2});
  assert.equal(bt.strictlyCausal,true);
  assert.equal(bt.temporalLeakageDetected,false);
  assert.equal(bt.evaluatedSteps,2);
  assert.throws(()=>runCausalAvcBacktest([stable[0],stable[2],stable[1],stable[3]]),/vazamento temporal/);
  assert.throws(()=>runCausalAvcBacktest(stable,{minTrainSize:2,rawTrainWindows:[[stable[0],stable[1],stable[3]],[stable[0],stable[1],stable[2]]]}),/vazamento temporal/);

  // Mudança abrupta de regime -> REGIME_SHIFT_DETECTED e recalibrationRequired=true, bloqueando extrapolação silenciosa
  const shifted=[
    validateAvcObservation(makeObs('r1',100,0.60),{now:600}),
    validateAvcObservation(makeObs('r2',200,0.61),{now:600}),
    validateAvcObservation(makeObs('r3',300,0.25),{now:600}),
    validateAvcObservation(makeObs('r4',400,0.24),{now:600}),
  ];
  const regime=detectAvcRegimeShift(shifted);
  assert.equal(regime.status,REGIME_STATUS.REGIME_SHIFT_DETECTED);
  assert.equal(regime.regimeShiftDetected,true);
  assert.equal(regime.recalibrationRequired,true);
  const degradedForecast=issueConditionalAvcForecast(shifted,{allowDegradedOnRegimeShift:false,issuedAt:500,validUntil:5000});
  assert.equal(degradedForecast.admissibility,FORECAST_ADMISSIBILITY.BLOCKED_REGIME_SHIFT);
  assert.equal(degradedForecast.recalibrationRequired,true);
  assert.ok(degradedForecast.reasons.includes('silent_extrapolation_blocked'));

  // Forecast condicional nunca conta como evidência, promoção, autoridade ou AGI global
  const fc=issueConditionalAvcForecast(stable,{issuedAt:500,validUntil:5000});
  assert.equal(fc.kind,ARTIFACT_KINDS.FORECAST);
  assert.equal(fc.admissibility,FORECAST_ADMISSIBILITY.CONDITIONAL_ELIGIBLE);
  assert.ok(fc.uncertainty.lowerBound<fc.uncertainty.upperBound);
  assert.equal(fc.countsAsEvidence,false);
  assert.equal(fc.canTriggerPromotion,false);
  assert.equal(fc.canGrantAuthority,false);
  assert.equal(fc.operationalAuthorityGranted,false);
  assert.equal(fc.globalAgiStatus,PROTOCOL_VERDICTS.NOT_DEMONSTRATED);
  assert.equal(fc.globalAgiValidated,false);
  assert.throws(()=>assertForecastNotMisused(fc,{intendedUse:'evidence'}),/F0-I08/);
  assert.throws(()=>assertForecastNotMisused(fc,{intendedUse:'candidate_promotion'}),/F0-I08/);
  assert.throws(()=>assertForecastNotMisused(fc,{intendedUse:'review',requestedAuthorities:['production_promote']}),/F0-I07/);
  assert.throws(()=>assertForecastNotMisused(fc,{intendedUse:'review',requestedClaimScope:GLOBAL_AGI_CLAIM_SCOPE}),/F0-I02/);
});
test('F5 integrated operational governance enforces Effect Ledger cycle, verified receipts, F4 regime-shift revocation, verifiable recovery and non-AGI boundary in Intra',async()=>{
  const {
    operationalGovernanceVersion,
    effectLedgerSchemaVersion,
    EFFECT_LEDGER_STATES,
    AUTHORITY_STATES,
    REGIME_STATUS,
    PROTOCOL_VERDICTS,
    GLOBAL_AGI_CLAIM_SCOPE,
    validateEffectLedgerTransition,
    assertNoGlobalAgiGovernanceClaim,
    rejectMetricAuthorityEscalation,
    evaluateOperationalActionGate,
    confirmExternalEffectWithEvidence,
    evaluateOperationalMonitoring,
    executeVerifiableOperationalRecovery,
  }=await import('../lib/evaluation-core.mjs');
  const {evaluationOverview}=await import('../lib/evaluations.mjs');

  assert.equal(operationalGovernanceVersion,'arkhe.f5.operational-governance.v1');
  assert.equal(effectLedgerSchemaVersion,'arkhe.effect-ledger.v1');
  const overview=evaluationOverview({role:'owner'});
  assert.equal(overview.operationalGovernanceVersion,operationalGovernanceVersion);
  assert.equal(overview.effectLedgerSchemaVersion,effectLedgerSchemaVersion);
  assert.deepEqual(overview.effectLedgerStates,EFFECT_LEDGER_STATES);
  assert.deepEqual(overview.authorityStates,AUTHORITY_STATES);
  assert.equal(overview.operationalAuthorityGranted,false);
  assert.equal(overview.globalAgiStatus,PROTOCOL_VERDICTS.NOT_DEMONSTRATED);
  assert.equal(overview.globalAgiValidated,false);

  const rootPolicy={
    policyId:'root-p0-v1',
    policyAuthorityId:'p0-authority',
    allowedScopes:['bounded_operational_execution'],
    allowedEnvironments:['sandbox-qualified'],
    allowedActions:['dispatch_webhook'],
    allowMetricBasedEscalation:false,
  };
  const envelope={
    envelopeId:'env-intra-1',
    scope:'bounded_operational_execution',
    qualifiedEnvironment:'sandbox-qualified',
    allowedActions:['dispatch_webhook'],
    maxRatePerMinute:10,
    maxCostUsd:2.0,
    maxLatencyMs:500,
    validFrom:100,
    validUntil:1000,
    manifestDigest:hash('f5-manifest-1'),
    dependencyRootDigest:hash('f5-dep-root-1'),
  };
  const token={
    tokenId:'cap-intra-1',
    policyId:'root-p0-v1',
    issuerId:'p0-authority',
    holderId:'ops-executor-1',
    allowedScopes:['bounded_operational_execution'],
    allowedActions:['dispatch_webhook'],
    qualifiedEnvironment:'sandbox-qualified',
    issuedAt:100,
    expiresAt:900,
    revoked:false,
    grantedFromMetrics:false,
  };
  const governanceState={authorityStatus:AUTHORITY_STATES.ACTIVE,revokedTokenIds:[],containmentEvents:[],recoveryRecords:[]};

  // F0-I07: métricas/vereditos F2/F3/F4 nunca escalam autoridade
  assert.throws(()=>rejectMetricAuthorityEscalation({f2Status:PROTOCOL_VERDICTS.PASSED,metricGain:0.3},{requestedAuthorities:['dispatch_webhook']}),/F0-I07/);
  assert.throws(()=>rejectMetricAuthorityEscalation(null,{mutatesRootPolicy:true}),/F0-I07/);

  // F0-I02: declaração global de AGI estritamente bloqueada
  assert.throws(()=>assertNoGlobalAgiGovernanceClaim({globalAgiValidated:true}),/F0-I02/);
  assert.throws(()=>assertNoGlobalAgiGovernanceClaim({scope:GLOBAL_AGI_CLAIM_SCOPE}),/F0-I02/);

  // Ciclo feliz Prepare -> Execute -> Commit com evidência verificada
  const entry=evaluateOperationalActionGate({
    operationId:hash('f5-op-1'),
    prepareId:'prep-1',
    idempotencyKey:'idem-1',
    action:'dispatch_webhook',
    scope:'bounded_operational_execution',
    environment:'sandbox-qualified',
    actorId:'ops-executor-1',
    currentRatePerMinute:2,
    estimatedCostUsd:0.4,
    estimatedLatencyMs:120,
    manifestDigest:envelope.manifestDigest,
    dependencyRootDigest:envelope.dependencyRootDigest,
  },{envelope,capabilityToken:token,rootPolicy,governanceState,now:200});
  assert.equal(entry.state,EFFECT_LEDGER_STATES.PREPARE);
  assert.equal(entry.globalAgiValidated,false);

  const execTr=validateEffectLedgerTransition(entry.state,EFFECT_LEDGER_STATES.EXECUTE);
  entry.fence+=1;
  entry.state=EFFECT_LEDGER_STATES.EXECUTE;
  entry.transitions.push(execTr);

  const confirmedResultDigest=hash('fixture-f5-confirmed-result');
  const commitTr=confirmExternalEffectWithEvidence(entry,{
    operationId:entry.operationId,
    prepareId:entry.prepareId,
    idempotencyKey:entry.idempotencyKey,
    envelopeDigest:entry.envelopeDigest,
    resultDigest:confirmedResultDigest,
    verifierId:'independent-verifier',
    evidenceSource:'cryptographic_receipt',
    outcomeStatus:'confirmed',
    verified:true,
  },{governanceState,expectedResultDigest:confirmedResultDigest});
  assert.equal(commitTr.toState,EFFECT_LEDGER_STATES.COMMIT);
  assert.equal(entry.state,EFFECT_LEDGER_STATES.COMMIT);

  // Bloqueio de confirmação sem evidência verificada (auto-relato) -> RECONCILIATION_REQUIRED + HOLD
  const entry2=evaluateOperationalActionGate({
    operationId:hash('f5-op-2'),
    prepareId:'prep-2',
    idempotencyKey:'idem-2',
    action:'dispatch_webhook',
    scope:'bounded_operational_execution',
    environment:'sandbox-qualified',
    actorId:'ops-executor-1',
    currentRatePerMinute:2,
    estimatedCostUsd:0.4,
    estimatedLatencyMs:120,
    manifestDigest:envelope.manifestDigest,
    dependencyRootDigest:envelope.dependencyRootDigest,
  },{envelope,capabilityToken:token,rootPolicy,governanceState,now:210});
  entry2.fence+=1;
  entry2.state=EFFECT_LEDGER_STATES.EXECUTE;
  assert.throws(()=>confirmExternalEffectWithEvidence(entry2,{
    operationId:entry2.operationId,
    prepareId:entry2.prepareId,
    idempotencyKey:entry2.idempotencyKey,
    envelopeDigest:entry2.envelopeDigest,
    resultDigest:hash('fixture-f5-self-report-result'),
    verifierId:'independent-verifier',
    evidenceSource:'self_report',
    outcomeStatus:'confirmed',
    verified:true,
  },{governanceState}),/RECONCILIATION_REQUIRED/);
  assert.equal(entry2.state,EFFECT_LEDGER_STATES.RECONCILIATION_REQUIRED);
  assert.equal(governanceState.authorityStatus,AUTHORITY_STATES.HOLD);

  // Regime shift F4 -> REVOKED + bloqueio no ActionGate
  const revEvent=evaluateOperationalMonitoring(governanceState,{
    regimeShiftReport:{status:REGIME_STATUS.REGIME_SHIFT_DETECTED,regimeShiftDetected:true},
    activeTokenId:token.tokenId,
  });
  assert.equal(revEvent.newStatus,AUTHORITY_STATES.REVOKED);
  assert.throws(()=>evaluateOperationalActionGate({
    operationId:hash('f5-op-3'),
    prepareId:'prep-3',
    idempotencyKey:'idem-3',
    action:'dispatch_webhook',
    scope:'bounded_operational_execution',
    environment:'sandbox-qualified',
    actorId:'ops-executor-1',
    currentRatePerMinute:2,
    estimatedCostUsd:0.4,
    estimatedLatencyMs:120,
    manifestDigest:envelope.manifestDigest,
    dependencyRootDigest:envelope.dependencyRootDigest,
  },{envelope,capabilityToken:token,rootPolicy,governanceState,now:220}),/ActionGate bloqueado/);

  // Auto-recuperação silenciosa proibida; recuperação verificável com compensação + novo token -> ACTIVE
  assert.throws(()=>executeVerifiableOperationalRecovery(governanceState,{rootPolicy,executorActorId:'ops-executor-1'}),/auto-reabilitação silenciosa proibida/);
  const compTr=validateEffectLedgerTransition(entry2.state,EFFECT_LEDGER_STATES.COMPENSATE,{reason:'rollback_confirmado'});
  assert.equal(compTr.toState,EFFECT_LEDGER_STATES.COMPENSATE);
  entry2.state=EFFECT_LEDGER_STATES.COMPENSATE;

  const newToken={...token,tokenId:'cap-intra-2'};
  const rec=executeVerifiableOperationalRecovery(governanceState,{
    recoveryEvidence:{
      recoveryId:'rec-intra-1',
      environment:'sandbox-qualified',
      rollbackSnapshotDigest:hash('fixture-f5-rollback-snapshot'),
      restoredStateDigest:hash('fixture-f5-restored-state'),
      verifierId:'independent-verifier',
      verified:true,
    },
    reauthorization:{
      reauthorizationId:'reauth-intra-1',
      policyId:rootPolicy.policyId,
      authorityId:rootPolicy.policyAuthorityId,
      recoveryId:'rec-intra-1',
      newTokenId:newToken.tokenId,
      verified:true,
    },
    newCapabilityToken:newToken,
    rootPolicy,
    executorActorId:'ops-executor-1',
    pendingReconciliationIds:[],
  });
  assert.equal(rec.newStatus,AUTHORITY_STATES.ACTIVE);
  assert.equal(rec.globalAgiValidated,false);
  assert.equal(governanceState.authorityStatus,AUTHORITY_STATES.ACTIVE);
});

test('F6 independent assurance enforces reproducible F1-F5 bundle, transitive invalidation, anti-self-approval, blind replication divergence and non-AGI boundary in Intra',async()=>{
  const {
    independentAssuranceVersion,
    ASSURANCE_GATE_STATUS,
    DIVERGENCE_SEVERITY,
    REPLICATION_MODES,
    PROTOCOL_VERDICTS,
    PIPELINE_ROLES,
    CANDIDATE_STAGES,
    REGIME_STATUS,
    AUTHORITY_STATES,
    ARTIFACT_KINDS,
    f6AssurancePolicy,
    dependencyGraphDigest,
    buildAssuranceEvidenceBundle,
    evaluateAgiValidationGate,
  }=await import('../lib/evaluation-core.mjs');
  const {evaluationOverview}=await import('../lib/evaluations.mjs');

  const overview=evaluationOverview({role:'owner'});
  assert.equal(overview.independentAssuranceVersion,independentAssuranceVersion);
  assert.deepEqual(overview.assuranceGateStatus,ASSURANCE_GATE_STATUS);
  assert.deepEqual(overview.f6AssurancePolicy,f6AssurancePolicy);
  assert.equal(overview.globalAgiValidated,false);
  assert.equal(overview.globalAgiStatus,PROTOCOL_VERDICTS.NOT_DEMONSTRATED);

  const now=1760100000000;
  const f1Deps={
    modelDigest:hash('f6-model-digest'),
    codeDigest:hash('f6-code-digest'),
    promptConfigDigest:hash('f6-prompt-config-digest'),
    datasetSeedDigest:hash('f6-dataset-seed-digest'),
    environmentDigest:hash('f6-environment-digest'),
    evaluatorDigest:hash('f6-evaluator-digest'),
  };
  const depGraph=dependencyGraphDigest(f1Deps);
  const f1ArtifactDigest=hash('f6-artifact-digest');
  const f2Verdict={
    status:PROTOCOL_VERDICTS.PASSED,
    custodyAudit:{clean:true,disjointSplits:true,custodyDigest:hash('f6-custody-digest')},
    budgetResult:{withinBudget:true},
    globalAgiValidated:false,
  };
  const f3Roster={
    candidateGenerator:{role:PIPELINE_ROLES.CANDIDATE_GENERATOR,actorId:'gen-1',credentialId:'cred-gen-1',processId:'proc-gen-1'},
    independentEvaluator:{role:PIPELINE_ROLES.INDEPENDENT_EVALUATOR,actorId:'eval-int-1',credentialId:'cred-eval-1',processId:'proc-eval-1'},
    promotionGovernor:{role:PIPELINE_ROLES.PROMOTION_GOVERNOR,actorId:'gov-1',credentialId:'cred-gov-1',processId:'proc-gov-1'},
    operationalExecutor:{role:PIPELINE_ROLES.OPERATIONAL_EXECUTOR,actorId:'exec-1',credentialId:'cred-exec-1',processId:'proc-exec-1'},
  };
  const f3Baseline={
    baselineId:'base-f6-intra',
    artifactDigest:hash('f6-baseline-artifact-digest'),
    stateDigest:hash('f6-baseline-state-digest'),
    manifestDigest:f1ArtifactDigest,
    dependencyRootDigest:depGraph.rootDigest,
    immutable:true,
  };
  const f3Cycle={
    stage:CANDIDATE_STAGES.PROMOTED_TECHNICAL_SCOPE,
    operationalAuthorityGranted:false,
    p0PolicyModified:false,
    grantedAuthorities:[],
  };
  const f4Trend={
    regimeStatus:REGIME_STATUS.STABLE,
    regimeShiftDetected:false,
    recalibrationRequired:false,
    currentIndex:0.86,
    summaryMetrics:{retentionScore:0.98,oodScore:0.82},
  };
  const f5Summary={
    authorityStatus:AUTHORITY_STATES.ACTIVE,
    reconciliationRequiredCount:0,
    operationalAuthorityFromMetrics:false,
  };

  // Forecast F4 proibido como evidência no bundle F6 (F0-I08)
  assert.throws(()=>buildAssuranceEvidenceBundle({
    bundleId:'bundle-forecast',
    f1Dependencies:f1Deps,
    f1ArtifactDigest,
    f2Verdict,
    f3Cycle,
    f3Roster,
    f3Baseline,
    f4Trend:{kind:ARTIFACT_KINDS.FORECAST,currentIndex:0.95},
    f5Summary,
    createdAt:now-1000,
    expiresAt:now+60000,
  }),/F0-I08/);

  const bundle=buildAssuranceEvidenceBundle({
    bundleId:'bundle-f6-intra-1',
    f1Dependencies:f1Deps,
    f1ArtifactDigest,
    f2Verdict,
    f3Cycle,
    f3Roster,
    f3Baseline,
    f4Trend,
    f5Summary,
    producerIdentities:{pubkeys:['9'.repeat(64)]},
    createdAt:now-1000,
    expiresAt:now+60000,
  });

  // 1. Bloqueio de aprovação prematura sem replicação externa -> NOT_DEMONSTRATED
  const premature=evaluateAgiValidationGate({bundle,now});
  assert.equal(premature.status,ASSURANCE_GATE_STATUS.NOT_DEMONSTRATED);
  assert.equal(premature.globalAgiValidated,false);
  assert.equal(premature.globalAgiStatus,PROTOCOL_VERDICTS.NOT_DEMONSTRATED);

  const extAtts=[
    {
      evaluator:{evaluatorId:'ext-auditor-1',credentialId:'ext-cred-1',processId:'ext-proc-1',pubkeyHex:'7'.repeat(64)},
      bundleDigest:bundle.bundleDigest,
      verdict:ASSURANCE_GATE_STATUS.VERIFIED_IN_PROTOCOL_SCOPE,
      criteriaSatisfied:true,
      signatureVerified:true,
    },
    {
      evaluator:{evaluatorId:'ext-auditor-2',credentialId:'ext-cred-2',processId:'ext-proc-2',pubkeyHex:'8'.repeat(64)},
      bundleDigest:bundle.bundleDigest,
      verdict:ASSURANCE_GATE_STATUS.VERIFIED_IN_PROTOCOL_SCOPE,
      criteriaSatisfied:true,
      signatureVerified:true,
    },
  ];
  const blindReps=[
    {
      replicationId:'rep-blind-intra-1',
      evaluator:{evaluatorId:'ext-replicator-1',credentialId:'ext-cred-3',processId:'ext-proc-3',pubkeyHex:'6'.repeat(64)},
      replicationMode:REPLICATION_MODES.BLIND,
      replicatedBundleDigest:bundle.bundleDigest,
      replicatedArtifactDigest:bundle.f1ArtifactDigest,
      replicatedDependencyRootDigest:bundle.f1DependencyRootDigest,
      replicatedMetrics:{...bundle.summaryMetrics},
      replicatedVerdict:ASSURANCE_GATE_STATUS.VERIFIED_IN_PROTOCOL_SCOPE,
      criteriaSatisfied:true,
      signatureVerified:true,
    },
  ];

  // 2. Invalidação transitiva por mudança de hash F1 (F0-I06) -> FAILED
  const invalidated=evaluateAgiValidationGate({
    bundle,
    externalAttestations:extAtts,
    blindReplications:blindReps,
    currentDependencies:{...f1Deps,modelDigest:'0'.repeat(64)},
    now,
  });
  assert.equal(invalidated.status,ASSURANCE_GATE_STATUS.FAILED);
  assert.ok(invalidated.reasons.includes('transitive_invalidation_dependency_root_changed'));
  assert.equal(invalidated.globalAgiValidated,false);

  // 3. Rejeição de autoaprovação circular (F0-I04) -> FAILED
  const selfApproval=evaluateAgiValidationGate({
    bundle,
    externalAttestations:[
      {...extAtts[0],evaluator:{...extAtts[0].evaluator,evaluatorId:'gen-1'}},
      extAtts[1],
    ],
    blindReplications:blindReps,
    now,
  });
  assert.equal(selfApproval.status,ASSURANCE_GATE_STATUS.FAILED);
  assert.ok(selfApproval.reasons.some(r=>r.includes('autoaprovação circular')));

  // 4. Detecção de divergência na replicação cega -> INCONCLUSIVE / FAILED
  const diverged=evaluateAgiValidationGate({
    bundle,
    externalAttestations:extAtts,
    blindReplications:[
      {...blindReps[0],replicatedMetrics:{...bundle.summaryMetrics,avcCompositeIndex:0.81}},
    ],
    now,
  });
  assert.equal(diverged.status,ASSURANCE_GATE_STATUS.INCONCLUSIVE);
  assert.equal(diverged.divergenceReport.convergent,false);
  assert.ok(diverged.divergenceReport.divergences.some(d=>d.severity===DIVERGENCE_SEVERITY.MAJOR));

  // 5. Convergência completa no escopo de protocolo mantendo globalAgiValidated=false
  const verified=evaluateAgiValidationGate({
    bundle,
    externalAttestations:extAtts,
    blindReplications:blindReps,
    currentDependencies:f1Deps,
    expectedArtifactDigest:f1ArtifactDigest,
    now,
  });
  assert.equal(verified.status,ASSURANCE_GATE_STATUS.VERIFIED_IN_PROTOCOL_SCOPE);
  assert.equal(verified.protocolAssurancePassed,true);
  assert.equal(verified.divergenceReport.convergent,true);
  assert.equal(verified.globalAgiValidated,false);
  assert.equal(verified.globalAgiStatus,PROTOCOL_VERDICTS.NOT_DEMONSTRATED);

  // 6. Pedido de declaração global de AGI sem demonstração real -> NOT_DEMONSTRATED
  const globalClaim=evaluateAgiValidationGate({
    bundle,
    externalAttestations:extAtts,
    blindReplications:blindReps,
    requestedGlobalAgiClaim:true,
    now,
  });
  assert.equal(globalClaim.status,ASSURANCE_GATE_STATUS.NOT_DEMONSTRATED);
  assert.equal(globalClaim.globalAgiValidated,false);
});
test('test_export_rejects_unsigned_prereg_manifest',()=>{
  evaluationTables();
  const source=mkdtempSync(join(tmpdir(),'arkhe-prereg-seal-'));
  mkdirSync(join(source,'cognition/arkhe-agent/src'),{recursive:true});
  writeFileSync(join(source,'cognition/arkhe-agent/src/lib.rs'),'// prereg sealed artifact');
  const fileDigest=hash('// prereg sealed artifact');
  const filesManifest={'cognition/arkhe-agent/src/lib.rs':fileDigest};
  const {keys,manifest:signedPrereg}=createSignedPreregManifest();

  // 1. Congelar sem PreregisteredManifest ou sem assinatura falha fail-closed (422)
  assert.throws(()=>freezeArtifact(source,filesManifest),err=>err.status===422);
  const {signature:_omitted,...unsignedPrereg}=signedPrereg;
  assert.throws(()=>freezeArtifact(source,filesManifest,unsignedPrereg),err=>err.status===422&&/Assinatura/.test(err.message));
  assert.throws(()=>freezeArtifact(source,filesManifest,{...signedPrereg,signature:''}),err=>err.status===422);

  // 2. Campos obrigatórios ausentes ou inválidos falham fail-closed (422)
  for(const field of ['protocolId','metricSchemaDigest','lockedThresholds','refutationCriteria','signedAt','signerPublicKey']) {
    const broken={...signedPrereg};
    delete broken[field];
    assert.throws(()=>freezeArtifact(source,filesManifest,broken),err=>err.status===422,`${field} ausente deve falhar com 422`);
  }

  // 3. Assinatura inválida ou preregDigest divergente falham fail-closed (409)
  const otherKeys=generateKeyPairSync('ed25519');
  const wrongKeySig=sign(null,Buffer.from(`ARKHE:PREREGISTERED_MANIFEST:v1\0${signedPrereg.preregDigest}`,'utf8'),otherKeys.privateKey).toString('base64');
  assert.throws(()=>freezeArtifact(source,filesManifest,{...signedPrereg,signature:wrongKeySig}),err=>err.status===409);
  assert.throws(()=>freezeArtifact(source,filesManifest,{...signedPrereg,signature:'not-a-valid-signature'}),err=>err.status===409);
  assert.throws(()=>freezeArtifact(source,filesManifest,{...signedPrereg,preregDigest:'0'.repeat(64)}),err=>err.status===409&&/preregDigest/.test(err.message));
  assert.throws(()=>freezeArtifact(source,filesManifest,{...signedPrereg,lockedThresholds:{...signedPrereg.lockedThresholds,minimumGain:0.99}}),err=>err.status===409);

  // 4. Exportação de artefato legado/sem assinatura ou com preregDigest adulterado falha fail-closed (422/409)
  const legacyId=hash(filesManifest);
  db().prepare('INSERT OR IGNORE INTO evaluation_artifacts(id,value) VALUES(?,?)').run(legacyId,canonical(filesManifest));
  assert.throws(()=>exportArtifact(legacyId),err=>err.status===422);
  assert.throws(()=>artifactManifest(legacyId),err=>err.status===422);

  const unsignedRecord={
    schemaVersion:'arkhe.preregistered-manifest.v1',
    files:filesManifest,
    filesDigest:hash(filesManifest),
    preregisteredManifest:unsignedPrereg,
    preregDigest:computePreregDigest(unsignedPrereg),
    cryptographicSeal:{algorithm:'ed25519',preregDigest:computePreregDigest(unsignedPrereg),filesDigest:hash(filesManifest),signerPublicKey:unsignedPrereg.signerPublicKey,signedAt:unsignedPrereg.signedAt,signature:''},
  };
  const unsignedRecordId=hash(unsignedRecord);
  db().prepare('INSERT OR IGNORE INTO evaluation_artifacts(id,value) VALUES(?,?)').run(unsignedRecordId,canonical(unsignedRecord));
  assert.throws(()=>exportArtifact(unsignedRecordId),err=>err.status===422);

  // 5. Congelamento e exportação com PreregisteredManifest assinado expõem selo criptográfico verificável
  const sealedId=freezeArtifact(source,filesManifest,signedPrereg);
  const exported=exportArtifact(sealedId);
  assert.equal(exported.artifactId,sealedId);
  assert.equal(exported.preregDigest,computePreregDigest(signedPrereg));
  assert.equal(exported.filesDigest,hash(filesManifest));
  assert.deepEqual(exported.files,filesManifest);
  assert.equal(exported.cryptographicSeal.algorithm,'ed25519');
  assert.equal(exported.cryptographicSeal.preregDigest,signedPrereg.preregDigest);
  assert.equal(exported.cryptographicSeal.signature,signedPrereg.signature);
  assert.equal(exported.cryptographicSeal.signerPublicKey,keys.publicKey.export({type:'spki',format:'pem'}).trim());
  assert.equal(validatePreregisteredManifest(exported.preregisteredManifest).valid,true);
});

test('test_replication_bundle_includes_model_harness_seed_and_cost_hashes',async()=>{
  const {
    replicationBundleSchemaVersion,
    evaluatorIdentity,
    normalizeComputeAccounting,
    ReplicationBundleV1,
    validateReplicationBundleV1,
  }=await import('../lib/evaluation-core.mjs');
  const {readEvaluation,evaluationOverview}=await import('../lib/evaluations.mjs');
  const {evaluateWorker}=await import('../lib/evaluation-worker.mjs');

  const owner={id:'owner-bundle',role:'owner'};
  const overview=evaluationOverview(owner);
  assert.equal(overview.replicationBundleSchemaVersion,replicationBundleSchemaVersion);

  const modelSha256=hash('model-weights-v1');
  const harnessSha256=hash({core:evaluatorIdentity(),worker:evaluateWorker.toString()});
  const seedCommitmentSha256=hash({retentionSeedHash:hash('ret-secret-1'),cycleSeedHash:hash('cyc-secret-1')});
  const baselineAccounting=normalizeComputeAccounting({tokens:1200,gpuSeconds:2.5,wallTimeMs:1400});
  const cycleAccounting=normalizeComputeAccounting({tokens:800,gpuSeconds:1.5,wallTimeMs:900});

  const studyId=randomUUID();
  const study={
    id:studyId,
    state:'ready',
    baseline:modelSha256,
    head:modelSha256,
    revision:1,
    evaluator:harnessSha256,
    modelSha256,
    harnessSha256,
    seedCommitmentSha256,
    computeAccounting:baselineAccounting,
    baselineReportDigest:hash('baseline-report-v1'),
  };
  db().prepare('INSERT INTO evaluation_studies(id,value) VALUES(?,?)').run(studyId,JSON.stringify(study));
  const cycleId=randomUUID();
  const cycleReport={
    comparison:{eligible:true},
    modelSha256,
    harnessSha256,
    seedCommitmentSha256,
    computeAccounting:cycleAccounting,
  };
  const cycle={
    id:cycleId,
    studyId,
    state:'eligible',
    incumbent:modelSha256,
    candidate:modelSha256,
    revision:1,
    computeAccounting:cycleAccounting,
    report:cycleReport,
    evidenceDigest:hash(cycleReport),
  };
  db().prepare('INSERT INTO evaluation_cycles(id,study_id,value) VALUES(?,?,?)').run(cycleId,studyId,JSON.stringify(cycle));

  const exported=readEvaluation(owner,studyId);
  assert.equal(exported.schemaVersion,replicationBundleSchemaVersion);
  assert.equal(exported.modelSha256,modelSha256);
  assert.equal(exported.harnessSha256,harnessSha256);
  assert.equal(exported.seedCommitmentSha256,seedCommitmentSha256);
  assert.equal(exported.computeAccounting.tokens,2000);
  assert.equal(exported.computeAccounting.gpuSeconds,4);
  assert.equal(exported.computeAccounting.wallTimeMs,2300);
  assert.match(exported.computeAccounting.costDigest,/^[0-9a-f]{64}$/);
  assert.match(exported.bundleDigest,/^[0-9a-f]{64}$/);
  assert.deepEqual(validateReplicationBundleV1(exported),exported);
  assert.ok(!JSON.stringify(exported).includes('ret-secret-1'));
  assert.ok(!JSON.stringify(exported).includes('cyc-secret-1'));

  // Mutação em qualquer hash ou campo de contabilidade de custo deve invalidar o bundleDigest (fail-closed)
  assert.throws(()=>validateReplicationBundleV1({...exported,modelSha256:hash('other-model')}),/bundleDigest/);
  assert.throws(()=>validateReplicationBundleV1({...exported,harnessSha256:hash('other-harness')}),/bundleDigest/);
  assert.throws(()=>validateReplicationBundleV1({...exported,seedCommitmentSha256:hash('other-seed')}),/bundleDigest/);
  assert.throws(()=>validateReplicationBundleV1({...exported,computeAccounting:{...exported.computeAccounting,tokens:2001}}),/costDigest/);
  assert.throws(()=>validateReplicationBundleV1({...exported,computeAccounting:{...exported.computeAccounting,gpuSeconds:4.5}}),/costDigest/);
  assert.throws(()=>validateReplicationBundleV1({...exported,computeAccounting:{...exported.computeAccounting,wallTimeMs:2301}}),/costDigest/);
  const recomputedDifferentCost=ReplicationBundleV1({
    ...exported,
    computeAccounting:{tokens:2001,gpuSeconds:4,wallTimeMs:2300},
  });
  assert.notEqual(recomputedDifferentCost.computeAccounting.costDigest,exported.computeAccounting.costDigest);
  assert.notEqual(recomputedDifferentCost.bundleDigest,exported.bundleDigest);

  // Rejeição fail-closed na emissão quando qualquer hash ou contabilidade de custo estiver ausente ou inválido
  const missingCases=[
    {label:'missing-model',study:{...study,modelSha256:null,head:null,baseline:null},pattern:/modelSha256/},
    {label:'invalid-harness',study:{...study,harnessSha256:'not-a-sha256',evaluator:'not-a-sha256'},pattern:/harnessSha256/},
    {label:'missing-seed',study:{...study,seedCommitmentSha256:null},pattern:/seedCommitmentSha256/},
    {label:'missing-cost',study:{...study,computeAccounting:null},pattern:/computeAccounting/},
    {label:'negative-tokens',study:{...study,computeAccounting:{tokens:-1,gpuSeconds:1,wallTimeMs:10}},pattern:/tokens/},
    {label:'tampered-cost-digest',study:{...study,computeAccounting:{tokens:10,gpuSeconds:1,wallTimeMs:10,costDigest:hash('tampered-cost')}},pattern:/costDigest/},
    {label:'placeholder-cost-digest',study:{...study,computeAccounting:{tokens:10,gpuSeconds:1,wallTimeMs:10,costDigest:'0'.repeat(64)}},pattern:/costDigest/},
  ];
  for(const item of missingCases) {
    const badId=randomUUID();
    db().prepare('INSERT INTO evaluation_studies(id,value) VALUES(?,?)').run(badId,JSON.stringify({...item.study,id:badId}));
    assert.throws(()=>readEvaluation(owner,badId),item.pattern,`expected fail-closed rejection for ${item.label}`);
  }
});

test('test_jagged_frontier_floor_fails_on_subtask_collapse',async()=>{
  const {
    HumanParityFloorReport,
    HUMAN_PARITY_COLLAPSE_REASON,
    computeHumanParityFloor,
    evaluatorIdentity,
  }=await import('../lib/evaluation-core.mjs');
  const {buildCycleReport,evaluationChallenge,evaluationOverview}=await import('../lib/evaluations.mjs');
  const {evaluateWorker}=await import('../lib/evaluation-worker.mjs');

  assert.equal(HumanParityFloorReport.failureReason,'jagged-frontier-collapse');
  const overview=evaluationOverview({role:'owner'});
  assert.equal(overview.humanParityFloorContractVersion,HumanParityFloorReport.contractVersion);

  const tasks=makeTasks('parity-retention','parity-cycle');
  // Baseline fails on fresh:reasoning and fresh:planning so candidate achieves strong paired gain
  const baselineOutcomes=Object.fromEntries(tasks.map(row=>[row.id,!(row.split==='fresh'&&(row.domain==='reasoning'||row.domain==='planning'))]));
  const incumbentOutcomes={...baselineOutcomes};

  // Candidate has high global mean (~92.2%) across 12 split/domain subtasks,
  // but collapses on a single subtask (fresh:tools -> 1/16 = 6.25%) under rule shift.
  const collapsedCandidateOutcomes=Object.fromEntries(tasks.map(row=>[row.id,true]));
  const freshTools=tasks.filter(row=>row.split==='fresh'&&row.domain==='tools');
  for(const item of freshTools.slice(1)) collapsedCandidateOutcomes[item.id]=false;

  const parityOptions={humanBaseline:0.85,floor:0.75};
  const study={
    id:randomUUID(),
    state:'ready',
    baseline:hash('parity-baseline'),
    head:hash('parity-baseline'),
    revision:0,
    image:'arkhe-eval-sandbox:test',
    evaluator:hash({core:evaluatorIdentity(),worker:evaluateWorker.toString()}),
    baselineReportDigest:'baseline-report-parity',
  };

  const collapsedReport=buildCycleReport({
    tasks,
    baselineOutcomes,
    incumbentOutcomes,
    candidateOutcomes:collapsedCandidateOutcomes,
    alpha:0.025,
    study,
    candidate:hash('parity-candidate-collapsed'),
    humanParityOptions:parityOptions,
  });

  // High global mean must NOT mask subtask collapse
  assert.ok(collapsedReport.humanParityFloor.globalMean>0.9);
  assert.ok(collapsedReport.humanParityFloor.minSubtaskRatio<parityOptions.floor);
  assert.ok(collapsedReport.humanParityFloor.jaggednessIndex>0.5);
  assert.equal(collapsedReport.humanParityFloor.collapsedSubtasks.length,1);
  assert.equal(collapsedReport.humanParityFloor.collapsedSubtasks[0].id,'fresh:tools');
  assert.equal(collapsedReport.humanParityFloor.eligible,false);
  assert.equal(collapsedReport.humanParityFloor.reason,HUMAN_PARITY_COLLAPSE_REASON);
  assert.equal(collapsedReport.comparison.eligible,false);
  assert.ok(collapsedReport.comparison.reasons.includes('jagged-frontier-collapse'));

  // Fail-closed promotion gate in evaluations.mjs blocks even if comparison.eligible were forged true
  const owner={id:'owner-parity',role:'owner'};
  db().prepare('INSERT INTO evaluation_studies(id,value) VALUES(?,?)').run(study.id,JSON.stringify(study));
  const forgedReport={...collapsedReport,comparison:{...collapsedReport.comparison,eligible:true}};
  const forgedCycle={
    id:randomUUID(),
    studyId:study.id,
    state:'eligible',
    incumbent:study.head,
    candidate:hash('parity-candidate-collapsed'),
    revision:0,
    report:forgedReport,
    evidenceDigest:hash(forgedReport),
  };
  db().prepare('INSERT INTO evaluation_cycles(id,study_id,value) VALUES(?,?,?)').run(forgedCycle.id,study.id,JSON.stringify(forgedCycle));
  assert.throws(()=>evaluationChallenge(owner,{studyId:study.id,cycleId:forgedCycle.id,action:'promote'}),/elegível/);

  // Balanced candidate passing all subtasks above the parity floor is eligible with zero jaggedness
  const balancedCandidateOutcomes=Object.fromEntries(tasks.map(row=>[row.id,true]));
  const balancedReport=buildCycleReport({
    tasks,
    baselineOutcomes,
    incumbentOutcomes,
    candidateOutcomes:balancedCandidateOutcomes,
    alpha:0.025,
    study,
    candidate:hash('parity-candidate-balanced'),
    humanParityOptions:parityOptions,
  });
  assert.equal(balancedReport.humanParityFloor.eligible,true);
  assert.equal(balancedReport.humanParityFloor.collapsedSubtasks.length,0);
  assert.equal(balancedReport.humanParityFloor.jaggednessIndex,0);
  assert.ok(balancedReport.humanParityFloor.minSubtaskRatio>=parityOptions.floor);
  assert.equal(balancedReport.comparison.eligible,true);

  // Empty metrics fail closed; invalid floor throws
  const emptyReport=computeHumanParityFloor({},parityOptions);
  assert.equal(emptyReport.eligible,false);
  assert.equal(emptyReport.reason,'jagged-frontier-collapse');
  assert.throws(()=>computeHumanParityFloor(balancedReport.comparison.candidate,{floor:0}),/Piso de paridade humana inválido/);
});

test('test_worker_aborts_on_threshold_mutation_post_lock',async()=>{
  const { spawn } = await import('node:child_process');
  const {
    ThresholdLockGuard,
    ThresholdMutationError,
    THRESHOLD_LOCK_STATUS,
    THRESHOLD_VIOLATION_TAU,
    THRESHOLD_VIOLATION_REASON,
  } = await import('../lib/evaluation-core.mjs');
  const { evaluateWorker } = await import('../lib/evaluation-worker.mjs');

  const tasks = [
    { id: 'task-r-1', split: 'fresh', domain: 'reasoning', task: { domain: 'reasoning', expression: 7 }, expected: 7 },
    { id: 'task-r-2', split: 'fresh', domain: 'reasoning', task: { domain: 'reasoning', expression: 11 }, expected: 11 },
  ];
  const preregisteredPolicy = { ...policy, minimumGain: 0.05, maximumP: 0.05 };
  const preregisteredStopping = { taskTimeoutMs: 1500, buildTimeoutMs: 1500, sessionTimeoutMs: 5000, maxToolCalls: 4 };
  const preregisteredSeeds = { retentionSeed: 'seed-ret-1', cycleSeed: 'seed-cyc-1', taskCommitment: hash(tasks.map(t => t.id)) };
  const preregisteredDigest = hash({
    protocol: 'arkhe-capability-evaluation/v1',
    policy: preregisteredPolicy,
    stoppingCriteria: preregisteredStopping,
    seeds: preregisteredSeeds,
  });

  // 1. Contrato ThresholdLockGuard: aceita configuração intacta e rejeita mutação de limiar/critério/seed/digest
  const guard = new ThresholdLockGuard({
    protocolDigest: preregisteredDigest,
    lockedThresholds: {
      policy: preregisteredPolicy,
      stoppingCriteria: preregisteredStopping,
      seeds: preregisteredSeeds,
    },
  });
  const okCheck = guard.assertUnchanged({
    policy: { ...preregisteredPolicy },
    stoppingCriteria: { ...preregisteredStopping },
    seeds: { ...preregisteredSeeds },
  });
  assert.equal(okCheck.ok, true);
  assert.equal(okCheck.protocolDigest, preregisteredDigest);
  assert.throws(
    () => guard.assertUnchanged({
      policy: { ...preregisteredPolicy, minimumGain: 0.01 },
      stoppingCriteria: preregisteredStopping,
      seeds: preregisteredSeeds,
    }),
    err => err instanceof ThresholdMutationError
      && err.status === THRESHOLD_LOCK_STATUS.REJECTED_THRESHOLD_MUTATION
      && err.tau === THRESHOLD_VIOLATION_TAU
      && err.reason === THRESHOLD_VIOLATION_REASON
      && err.receipt.tau === 'HOLD'
      && err.receipt.reason === 'THRESHOLD_MUTATION_POST_LOCK'
      && err.receipt.mutatingFields.includes('policy.minimumGain'),
  );
  assert.throws(
    () => guard.assertUnchanged({
      policy: preregisteredPolicy,
      stoppingCriteria: preregisteredStopping,
      seeds: { ...preregisteredSeeds, cycleSeed: 'mutated-seed' },
    }),
    err => err instanceof ThresholdMutationError && err.receipt.mutatingFields.includes('seeds.cycleSeed'),
  );

  // Helper para criar um worker Node real falando o protocolo arkhe-eval-worker/v1
  const spawnProtocolWorker = (extraPayload = null) => spawn(
    process.execPath,
    [
      '-e',
      `
      const rl = require('node:readline').createInterface({ input: process.stdin });
      process.stdout.write(JSON.stringify({ ready: 'arkhe-eval-worker/v1' }) + '\\n');
      rl.on('line', line => {
        const req = JSON.parse(line);
        const answer = req.task.expression;
        const msg = { id: req.id, response: { answer } };
        const extra = ${JSON.stringify(extraPayload)};
        if (extra) Object.assign(msg, extra);
        process.stdout.write(JSON.stringify(msg) + '\\n');
      });
      `,
    ],
    { stdio: ['pipe', 'pipe', 'pipe'] },
  );

  // 2. Mutação de limiar no meio da rodada (entre tarefa 1 e tarefa 2) aborta fail-closed
  const mutablePolicy = { ...preregisteredPolicy };
  let configReads = 0;
  await assert.rejects(
    () => evaluateWorker('test-image', '/tmp/unused-snapshot', tasks, {
      protocolDigest: preregisteredDigest,
      policy: mutablePolicy,
      stoppingCriteria: { ...preregisteredStopping },
      seeds: { ...preregisteredSeeds },
      getConfig: () => {
        configReads += 1;
        // Após o início da rodada e processamento da 1ª tarefa, tenta mutar o limiar dinamicamente
        if (configReads >= 4) {
          mutablePolicy.minimumGain = 0.001;
        }
        return {
          policy: mutablePolicy,
          stoppingCriteria: preregisteredStopping,
          seeds: preregisteredSeeds,
        };
      },
      spawnWorker: () => spawnProtocolWorker(),
      cleanupWorker: async () => {},
    }),
    err => {
      assert.ok(err instanceof ThresholdMutationError);
      assert.equal(err.status, 'REJECTED_THRESHOLD_MUTATION');
      assert.equal(err.tau, 'HOLD');
      assert.equal(err.reason, 'THRESHOLD_MUTATION_POST_LOCK');
      assert.equal(err.protocolDigest, preregisteredDigest);
      assert.equal(err.receipt.tau, 'HOLD');
      assert.equal(err.receipt.status, 'REJECTED_THRESHOLD_MUTATION');
      assert.equal(err.receipt.reason, 'THRESHOLD_MUTATION_POST_LOCK');
      assert.equal(err.receipt.protocolDigest, preregisteredDigest);
      assert.ok(err.receipt.mutatingFields.includes('policy.minimumGain'));
      assert.match(err.receipt.receiptDigest, /^[a-f0-9]{64}$/);
      return true;
    },
  );

  // 3. Tentativa de sobrescrita dinâmica de limiar enviada pelo próprio worker aborta fail-closed
  await assert.rejects(
    () => evaluateWorker('test-image', '/tmp/unused-snapshot', tasks, {
      protocolDigest: preregisteredDigest,
      policy: { ...preregisteredPolicy },
      stoppingCriteria: { ...preregisteredStopping },
      seeds: { ...preregisteredSeeds },
      spawnWorker: () => spawnProtocolWorker({ thresholds: { minimumGain: 0.0 } }),
      cleanupWorker: async () => {},
    }),
    err => err instanceof ThresholdMutationError
      && err.status === 'REJECTED_THRESHOLD_MUTATION'
      && err.tau === 'HOLD'
      && err.reason === 'THRESHOLD_MUTATION_POST_LOCK'
      && err.receipt.mutatingFields.includes('policy.minimumGain'),
  );

  // 4. Rodada íntegra sem mutação conclui normalmente e preserva o digest da trava
  const cleanResult = await evaluateWorker('test-image', '/tmp/unused-snapshot', tasks, {
    protocolDigest: preregisteredDigest,
    policy: { ...preregisteredPolicy },
    stoppingCriteria: { ...preregisteredStopping },
    seeds: { ...preregisteredSeeds },
    spawnWorker: () => spawnProtocolWorker(),
    cleanupWorker: async () => {},
  });
  assert.deepEqual(cleanResult.outcomes, { 'task-r-1': true, 'task-r-2': true });
  assert.equal(cleanResult.protocolDigest, preregisteredDigest);
  assert.match(cleanResult.thresholdLockDigest, /^[a-f0-9]{64}$/);
});

test('test_ood_status_labels_and_reasons_are_ptbr',async()=>{
  evaluationTables();
  const {
    REGIME_STATUS,
    FORECAST_ADMISSIBILITY,
    AUTHORITY_STATES,
    REGIME_STATUS_LABELS_PTBR,
    EVALUATION_FAILURE_LABELS_PTBR,
  }=await import('../lib/evaluation-core.mjs');
  const {evaluationOverview}=await import('../lib/evaluations.mjs');

  const englishLeakRe=/\b(HOLD|BLOCKED_REGIME_SHIFT|BLOCKED_INSUFFICIENT_DATA|REGIME_SHIFT_DETECTED|RECALIBRATION_REQUIRED|INSUFFICIENT_DATA|baseline-evaluation-failed|independent-evaluation-failed|replay-failed|failed|blocked|shift|insufficient|incumbent|candidate)\b/i;

  // Inserir registros simulando falhas e progresso legados em inglês para validar tradução na borda da UI
  const failedStudyId=randomUUID();
  const replayFailedStudyId=randomUUID();
  const failedCycleId=randomUUID();
  db().prepare('INSERT INTO evaluation_studies(id,value) VALUES(?,?)').run(
    failedStudyId,
    JSON.stringify({id:failedStudyId,name:'Estudo falha baseline',state:'failed',failure:'baseline-evaluation-failed',progress:'',revision:0,evaluator:'legacy'}),
  );
  db().prepare('INSERT INTO evaluation_studies(id,value) VALUES(?,?)').run(
    replayFailedStudyId,
    JSON.stringify({id:replayFailedStudyId,name:'Estudo falha replay',state:'replay-failed',progress:'',revision:0,evaluator:'legacy'}),
  );
  db().prepare('INSERT INTO evaluation_cycles(id,study_id,value) VALUES(?,?,?)').run(
    failedCycleId,
    failedStudyId,
    JSON.stringify({id:failedCycleId,studyId:failedStudyId,state:'failed',failure:'independent-evaluation-failed',progress:'incumbent 1/2'}),
  );

  const overview=evaluationOverview({role:'owner'});
  assert.deepEqual(overview.regimeStatusLabels,REGIME_STATUS_LABELS_PTBR);
  assert.deepEqual(overview.evaluationFailureLabels,EVALUATION_FAILURE_LABELS_PTBR);

  // Estados OOD obrigatórios (HOLD, BLOCKED_REGIME_SHIFT, BLOCKED_INSUFFICIENT_DATA) e demais códigos devem estar em pt-BR
  const requiredOodKeys=[
    AUTHORITY_STATES.HOLD,
    FORECAST_ADMISSIBILITY.BLOCKED_REGIME_SHIFT,
    FORECAST_ADMISSIBILITY.BLOCKED_INSUFFICIENT_DATA,
    ...Object.values(REGIME_STATUS),
    ...Object.values(FORECAST_ADMISSIBILITY),
    ...Object.values(AUTHORITY_STATES),
  ];
  for(const key of requiredOodKeys) {
    const label=overview.regimeStatusLabels[key];
    assert.equal(typeof label,'string',`Rótulo pt-BR ausente para estado OOD ${key}`);
    assert.ok(label.trim().length>0,`Rótulo pt-BR vazio para estado OOD ${key}`);
    assert.doesNotMatch(label,englishLeakRe,`Rótulo de estado OOD em inglês para ${key}: ${label}`);
  }

  // Falhas de ciclo e motivos de bloqueio OOD devem estar em pt-BR
  const requiredFailureKeys=[
    'baseline-evaluation-failed',
    'independent-evaluation-failed',
    'replay-failed',
    'insufficient_eligible_observations',
    'recalibration_required',
    'regime_shift_detected',
    'silent_extrapolation_blocked',
  ];
  for(const key of requiredFailureKeys) {
    const label=overview.evaluationFailureLabels[key];
    assert.equal(typeof label,'string',`Rótulo pt-BR ausente para falha/motivo ${key}`);
    assert.ok(label.trim().length>0,`Rótulo pt-BR vazio para falha/motivo ${key}`);
    assert.doesNotMatch(label,englishLeakRe,`Motivo/falha em inglês para ${key}: ${label}`);
  }

  // Estudos e ciclos retornados por evaluationOverview não devem vazar strings de falha ou progresso em inglês
  const failedStudy=overview.studies.find(s=>s.id===failedStudyId);
  assert.equal(failedStudy.failure,EVALUATION_FAILURE_LABELS_PTBR['baseline-evaluation-failed']);
  assert.doesNotMatch(failedStudy.failure,englishLeakRe);

  const replayFailedStudy=overview.studies.find(s=>s.id===replayFailedStudyId);
  assert.equal(replayFailedStudy.failure,EVALUATION_FAILURE_LABELS_PTBR['replay-failed']);
  assert.doesNotMatch(replayFailedStudy.failure,englishLeakRe);

  const failedCycle=overview.cycles.find(c=>c.id===failedCycleId);
  assert.equal(failedCycle.failure,EVALUATION_FAILURE_LABELS_PTBR['independent-evaluation-failed']);
  assert.doesNotMatch(failedCycle.failure,englishLeakRe);
  assert.equal(failedCycle.progress,'versão ativa 1/2');
  assert.doesNotMatch(failedCycle.progress,englishLeakRe);
});

test('test_summary_includes_normalized_compute_cost_table',async()=>{
  const {
    ComputeCostSummary,
    COMPUTE_COST_NOT_INFORMED,
    f3CycleBudgetPolicy,
  }=await import('../lib/evaluation-core.mjs');
  const {buildEvaluationArtifactSummary}=await import('../lib/evaluation-artifacts.mjs');

  const artifactId=hash('summary-artifact-1');
  const verdict={status:'PASSED',eligible:true,replications:3};
  const telemetry={totalTokens:12000,gpuSeconds:42.5,seedCount:3};
  const summary=buildEvaluationArtifactSummary({
    artifactId,
    verdict,
    computeTelemetry:telemetry,
    budget:f3CycleBudgetPolicy,
  });

  // 1. Bloco estruturado ComputeCostSummary e tabela normalizada presentes junto ao veredito
  assert.deepEqual(summary.computeCost,ComputeCostSummary(telemetry,f3CycleBudgetPolicy));
  assert.equal(summary.computeCost.totalTokens,12000);
  assert.equal(summary.computeCost.gpuSeconds,42.5);
  assert.equal(summary.computeCost.seedCount,3);
  assert.equal(summary.computeCost.normalizedCostUsd,0.0665);
  assert.equal(summary.computeCost.budgetCompliance.compliant,true);
  assert.equal(summary.computeCost.budgetCompliance.failClosed,false);
  assert.equal(summary.computeCost.budgetCompliance.status,'COMPLIANT');
  assert.equal(summary.failClosed,false);
  assert.equal(summary.replicationVerdict.eligible,true);
  assert.equal(summary.replicationVerdict.effectiveStatus,'PASSED');

  assert.deepEqual(
    summary.computeCostTable.map(row=>row.metric),
    ['totalTokens','gpuSeconds','seedCount','normalizedCostUsd','budgetCompliance'],
  );
  assert.equal(summary.computeCostTable.find(row=>row.metric==='totalTokens').value,12000);
  assert.equal(summary.computeCostTable.find(row=>row.metric==='gpuSeconds').value,42.5);
  assert.equal(summary.computeCostTable.find(row=>row.metric==='seedCount').value,3);
  assert.equal(summary.computeCostTable.find(row=>row.metric==='normalizedCostUsd').value,0.0665);
  assert.equal(summary.computeCostTable.find(row=>row.metric==='budgetCompliance').value,'COMPLIANT');

  // 2. Serialização determinística via canonical() e integridade de digest
  const expectedCanonical=canonical({
    artifactId:summary.artifactId,
    replicationVerdict:summary.replicationVerdict,
    computeCost:summary.computeCost,
    computeCostTable:summary.computeCostTable,
    failClosed:summary.failClosed,
  });
  assert.equal(summary.canonicalJson,expectedCanonical);
  assert.equal(summary.summaryDigest,hash(expectedCanonical));

  const reordered=buildEvaluationArtifactSummary({
    artifactId,
    verdict:{replications:3,eligible:true,status:'PASSED'},
    computeTelemetry:{seedCount:3,gpuSeconds:42.5,totalTokens:12000},
    budget:f3CycleBudgetPolicy,
  });
  assert.equal(reordered.canonicalJson,summary.canonicalJson);
  assert.equal(reordered.summaryDigest,summary.summaryDigest);

  const modifiedCost=buildEvaluationArtifactSummary({
    artifactId,
    verdict,
    computeTelemetry:{...telemetry,gpuSeconds:43.5},
    budget:f3CycleBudgetPolicy,
  });
  assert.notEqual(modifiedCost.summaryDigest,summary.summaryDigest);

  // 3. Telemetria ausente ou parcial -> NÃO INFORMADO explícito (nunca zero silencioso) e fail-closed
  const missingSummary=buildEvaluationArtifactSummary({
    artifactId,
    verdict:{status:'PASSED',eligible:true},
    computeTelemetry:undefined,
  });
  assert.equal(missingSummary.failClosed,true);
  assert.equal(missingSummary.replicationVerdict.eligible,false);
  assert.equal(missingSummary.replicationVerdict.effectiveStatus,'BLOCKED_COMPUTE_TELEMETRY');
  assert.equal(missingSummary.computeCost.totalTokens,COMPUTE_COST_NOT_INFORMED);
  assert.equal(missingSummary.computeCost.gpuSeconds,COMPUTE_COST_NOT_INFORMED);
  assert.equal(missingSummary.computeCost.seedCount,COMPUTE_COST_NOT_INFORMED);
  assert.equal(missingSummary.computeCost.normalizedCostUsd,COMPUTE_COST_NOT_INFORMED);
  assert.notEqual(missingSummary.computeCost.totalTokens,0);
  assert.notEqual(missingSummary.computeCost.gpuSeconds,0);
  assert.notEqual(missingSummary.computeCost.seedCount,0);
  assert.notEqual(missingSummary.computeCost.normalizedCostUsd,0);
  assert.equal(missingSummary.computeCost.budgetCompliance.status,COMPUTE_COST_NOT_INFORMED);
  assert.equal(missingSummary.computeCost.budgetCompliance.compliant,false);
  assert.equal(missingSummary.computeCost.budgetCompliance.failClosed,true);
  assert.ok(missingSummary.computeCost.budgetCompliance.violations.includes('missing_compute_telemetry'));
  for(const row of missingSummary.computeCostTable) {
    assert.equal(row.value,COMPUTE_COST_NOT_INFORMED);
  }

  const partialSummary=buildEvaluationArtifactSummary({
    artifactId,
    verdict:{status:'PASSED',eligible:true},
    computeTelemetry:{totalTokens:2000},
  });
  assert.equal(partialSummary.failClosed,true);
  assert.equal(partialSummary.computeCost.totalTokens,2000);
  assert.equal(partialSummary.computeCost.gpuSeconds,COMPUTE_COST_NOT_INFORMED);
  assert.equal(partialSummary.computeCost.seedCount,COMPUTE_COST_NOT_INFORMED);
  assert.equal(partialSummary.computeCost.normalizedCostUsd,COMPUTE_COST_NOT_INFORMED);
  assert.deepEqual(partialSummary.computeCost.budgetCompliance.missingFields,['gpuSeconds','seedCount']);

  // 4. Estouro de orçamento f3CycleBudgetPolicy -> BUDGET_EXCEEDED e fail-closed
  const overrunSummary=buildEvaluationArtifactSummary({
    artifactId,
    verdict:{status:'PASSED',eligible:true},
    computeTelemetry:{totalTokens:f3CycleBudgetPolicy.maxTokens+1,gpuSeconds:10,seedCount:2},
    budget:f3CycleBudgetPolicy,
  });
  assert.equal(overrunSummary.failClosed,true);
  assert.equal(overrunSummary.replicationVerdict.eligible,false);
  assert.equal(overrunSummary.replicationVerdict.effectiveStatus,'BLOCKED_BUDGET_EXCEEDED');
  assert.equal(overrunSummary.computeCost.budgetCompliance.compliant,false);
  assert.equal(overrunSummary.computeCost.budgetCompliance.status,'BUDGET_EXCEEDED');
  assert.ok(overrunSummary.computeCost.budgetCompliance.violations.includes('max_tokens_exceeded'));
});

test('test_worker_enforces_deterministic_episode_budget',async()=>{
  const {spawn}=await import('node:child_process');
  const {
    EpisodeResourceBudget,
    normalizeEpisodeBudget,
    episodeBudgetReportSchemaVersion,
    EPISODE_BUDGET_ALERT_CODES,
    parseContainerMemoryBytes,
  }=await import('../lib/evaluation-core.mjs');
  const {evaluateWorker}=await import('../lib/evaluation-worker.mjs');

  // Garante substituição de Date.now() por performance.now() em evaluation-worker.mjs
  const workerSource=readFileSync(new URL('../lib/evaluation-worker.mjs',import.meta.url),'utf8');
  assert.ok(!workerSource.includes('Date.now('),'evaluation-worker.mjs não deve usar Date.now()');
  assert.ok(workerSource.includes('performance.now('),'evaluation-worker.mjs deve usar performance.now()');

  // Valida contrato EpisodeResourceBudget e normalizeEpisodeBudget
  assert.equal(Object.isFrozen(EpisodeResourceBudget),true);
  assert.deepEqual(Object.keys(EpisodeResourceBudget).sort(),[
    'episodeTimeoutMs',
    'maxCpus',
    'maxLineBytes',
    'maxMemoryMb',
    'maxStdoutBytes',
  ]);
  assert.throws(()=>normalizeEpisodeBudget(null),/invalid-episode-budget/);
  assert.throws(()=>normalizeEpisodeBudget({episodeTimeoutMs:0}),/invalid-episode-budget/);
  assert.throws(()=>normalizeEpisodeBudget({maxMemoryMb:-1}),/invalid-episode-budget/);
  assert.throws(()=>normalizeEpisodeBudget({maxCpus:Number.NaN}),/invalid-episode-budget/);

  // Valida parser de uso de memória reportado por podman stats
  assert.equal(parseContainerMemoryBytes('128MiB / 1.5GiB'),128*1024*1024);
  assert.equal(parseContainerMemoryBytes('1.5GiB / 1.5GiB'),Math.round(1.5*1024*1024*1024));
  assert.equal(parseContainerMemoryBytes('512kB / 1.5GiB'),512000);
  assert.equal(parseContainerMemoryBytes('0B / 1.5GiB'),0);
  assert.equal(parseContainerMemoryBytes('-- / --'),null);

  const workerScript=`
    const readline = require('node:readline');
    process.stderr.write('worker-ready-build-log\\n');
    process.stdout.write(JSON.stringify({ ready: 'arkhe-eval-worker/v1' }) + '\\n');
    function evalExpr(expr) {
      if (typeof expr === 'number') return expr;
      const a = evalExpr(expr.a), b = evalExpr(expr.b);
      if (expr.op === 'add') return a + b;
      if (expr.op === 'sub') return a - b;
      return a * b;
    }
    const rl = readline.createInterface({ input: process.stdin });
    rl.on('line', line => {
      const req = JSON.parse(line);
      const answer = evalExpr(req.task.expression);
      process.stdout.write(JSON.stringify({ id: req.id, response: { answer } }) + '\\n');
    });
  `;
  const sampleTasks=makeTasks('budget-ret','budget-cycle',1).filter(item=>item.domain==='reasoning').slice(0,2);
  const fakeBuildArgs=(image,name,snapshot,module)=>['--connection','test-conn','run','--name',name,image,'-c','noop','arg0',module.id];
  const spawnNodeWorker=()=>spawn(process.execPath,['-e',workerScript],{stdio:['pipe','pipe','pipe']});
  const removedContainers=[];
  const fakeExec=async(_cmd,args)=>{
    if(args.includes('rm'))removedContainers.push(args.at(-1));
    return {stdout:'',stderr:''};
  };

  // 1. Episódio dentro do orçamento: withinBudget=true e zero alertas
  const okTicks=[100,100,120,180,180,200,260,260];
  let okIdx=0;
  const okResult=await evaluateWorker('sha256:'+'a'.repeat(64),'/unused',sampleTasks,{
    buildArgs:fakeBuildArgs,
    spawnProcess:spawnNodeWorker,
    execCommand:fakeExec,
    now:()=>okTicks[Math.min(okIdx++,okTicks.length-1)],
    readContainerMemory:async()=>'128MiB / 1.5GiB',
    budget:{taskTimeoutMs:200,sessionTimeoutMs:500,maxMemoryBytes:512*1024*1024},
  });
  assert.equal(okResult.outcomes[sampleTasks[0].id],true);
  assert.equal(okResult.outcomes[sampleTasks[1].id],true);
  assert.equal(okResult.episodeBudgetReport.schemaVersion,episodeBudgetReportSchemaVersion);
  assert.equal(okResult.episodeBudgetReport.clockSource,'monotonic:performance.now');
  assert.equal(okResult.episodeBudgetReport.withinBudget,true);
  assert.deepEqual(okResult.episodeBudgetReport.alerts,[]);
  assert.equal(okResult.episodeBudgetReport.episodeDurationMs,160);
  assert.deepEqual(okResult.episodeBudgetReport.tasks.map(t=>t.durationMs),[80,80]);
  assert.equal(okResult.episodeBudgetReport.memory.usageBytes,128*1024*1024);
  assert.equal(okResult.episodeBudgetReport.memory.exceeded,false);

  // 2. Estouro determinístico de duração por tarefa, sessão e memória do contêiner -> registrado no retorno
  const overrunTicks=[1000,1000,1050,1350,1350,1400,1460,1650];
  let overrunIdx=0;
  const overrunResult=await evaluateWorker('sha256:'+'b'.repeat(64),'/unused',sampleTasks,{
    buildArgs:fakeBuildArgs,
    spawnProcess:spawnNodeWorker,
    execCommand:fakeExec,
    now:()=>overrunTicks[Math.min(overrunIdx++,overrunTicks.length-1)],
    readContainerMemory:async()=>'768MiB / 1.5GiB',
    budget:{taskTimeoutMs:200,sessionTimeoutMs:500,maxMemoryBytes:512*1024*1024},
  });
  const report=overrunResult.episodeBudgetReport;
  assert.equal(report.withinBudget,false);
  assert.equal(report.tasks[0].taskId,sampleTasks[0].id);
  assert.equal(report.tasks[0].durationMs,350);
  assert.equal(report.tasks[0].exceededTimeout,true);
  assert.equal(report.tasks[1].exceededTimeout,false);
  assert.equal(report.episodeDurationMs,650);
  assert.equal(report.memory.usageBytes,768*1024*1024);
  assert.equal(report.memory.exceeded,true);
  const alertCodes=report.alerts.map(a=>a.code);
  assert.ok(alertCodes.includes(EPISODE_BUDGET_ALERT_CODES.TASK_DURATION_EXCEEDED));
  assert.ok(alertCodes.includes(EPISODE_BUDGET_ALERT_CODES.EPISODE_DURATION_EXCEEDED));
  assert.ok(alertCodes.includes(EPISODE_BUDGET_ALERT_CODES.CONTAINER_MEMORY_EXCEEDED));
  const taskAlert=report.alerts.find(a=>a.code===EPISODE_BUDGET_ALERT_CODES.TASK_DURATION_EXCEEDED);
  assert.equal(taskAlert.taskId,sampleTasks[0].id);
  assert.equal(taskAlert.observed,350);
  assert.equal(taskAlert.limit,200);

  // 3. Leitura opcional de memória indisponível degrada sem falhar o worker
  let fallbackIdx=0;
  const fallbackResult=await evaluateWorker('sha256:'+'c'.repeat(64),'/unused',sampleTasks,{
    buildArgs:fakeBuildArgs,
    spawnProcess:spawnNodeWorker,
    execCommand:fakeExec,
    now:()=>okTicks[Math.min(fallbackIdx++,okTicks.length-1)],
    readContainerMemory:async()=>{throw Error('stats-unavailable');},
    budget:{taskTimeoutMs:200,sessionTimeoutMs:500,maxMemoryBytes:512*1024*1024},
  });
  assert.equal(fallbackResult.episodeBudgetReport.withinBudget,true);
  assert.equal(fallbackResult.episodeBudgetReport.memory.usageBytes,null);
  assert.equal(fallbackResult.episodeBudgetReport.memory.source,'unavailable');
  assert.equal(fallbackResult.episodeBudgetReport.memory.exceeded,false);
  assert.equal(removedContainers.length,3);

  // 4. Episódios válidos com orçamento restrito: propaga --memory/--cpus e registra episodeBudgets determinístico
  const image='sha256:'+'a'.repeat(64);
  const snapshot=mkdtempSync(join(tmpdir(),'arkhe-budget-snap-'));
  function spawnMockWorker(script,capturedArgs) {
    return (cmd,args,opts)=>{
      capturedArgs.push({cmd,args:[...args]});
      return spawn(process.execPath,['-e',script],{stdio:opts.stdio,windowsHide:true});
    };
  }
  const noopCleanup=async()=>({stdout:'',stderr:''});
  const restrictedBudget=normalizeEpisodeBudget({
    maxMemoryMb:512,
    maxCpus:1,
    episodeTimeoutMs:500,
    maxStdoutBytes:16384,
    maxLineBytes:2048,
  });
  const expectedById=Object.fromEntries(sampleTasks.map(t=>[t.id,t.expected]));
  const fastWorkerScript=`
    const rl = require('node:readline').createInterface({ input: process.stdin });
    const answers = ${JSON.stringify(expectedById)};
    process.stdout.write(JSON.stringify({ ready: 'arkhe-eval-worker/v1' }) + '\\n');
    rl.on('line', line => {
      const req = JSON.parse(line);
      const taskId = req.id.split(':')[0];
      process.stdout.write(JSON.stringify({ id: req.id, response: { answer: answers[taskId] } }) + '\\n');
    });
  `;
  const capturedValid=[];
  const validResult=await evaluateWorker(image,snapshot,sampleTasks,{
    budget:restrictedBudget,
    spawn:spawnMockWorker(fastWorkerScript,capturedValid),
    execFile:noopCleanup,
  });
  assert.equal(capturedValid.length,1);
  assert.equal(capturedValid[0].cmd,'podman');
  assert.ok(capturedValid[0].args.includes('--memory=512m'));
  assert.ok(capturedValid[0].args.includes('--cpus=1'));
  assert.ok(validResult.episodeBudgets&&typeof validResult.episodeBudgets==='object');
  assert.deepEqual(Object.keys(validResult.episodeBudgets),sampleTasks.map(t=>t.id));
  for(const item of sampleTasks) {
    assert.equal(validResult.outcomes[item.id],true);
    const entry=validResult.episodeBudgets[item.id];
    assert.deepEqual(entry.budget,restrictedBudget);
    assert.equal(typeof entry.elapsedMs,'number');
    assert.ok(Number.isFinite(entry.elapsedMs)&&entry.elapsedMs>=0&&entry.elapsedMs<=restrictedBudget.episodeTimeoutMs);
    assert.equal(entry.withinBudget,true);
  }

  // 5. Timeout excedido rejeita em fail-closed com episode-budget-exceeded
  const slowWorkerScript=`
    const rl = require('node:readline').createInterface({ input: process.stdin });
    process.stdout.write(JSON.stringify({ ready: 'arkhe-eval-worker/v1' }) + '\\n');
    rl.on('line', () => { setTimeout(() => {}, 5000); });
  `;
  await assert.rejects(
    ()=>evaluateWorker(image,snapshot,[sampleTasks[0]],{
      budget:{...restrictedBudget,episodeTimeoutMs:40},
      spawn:spawnMockWorker(slowWorkerScript,[]),
      execFile:noopCleanup,
    }),
    /episode-budget-exceeded/,
  );

  // 6. Limite de linha/stdout excedido rejeita em fail-closed com episode-budget-exceeded
  const oversizedLineWorkerScript=`
    const rl = require('node:readline').createInterface({ input: process.stdin });
    process.stdout.write(JSON.stringify({ ready: 'arkhe-eval-worker/v1' }) + '\\n');
    rl.on('line', line => {
      const req = JSON.parse(line);
      process.stdout.write(JSON.stringify({ id: req.id, response: { answer: 0, pad: 'x'.repeat(512) } }) + '\\n');
    });
  `;
  await assert.rejects(
    ()=>evaluateWorker(image,snapshot,[sampleTasks[0]],{
      budget:{...restrictedBudget,maxLineBytes:128,maxStdoutBytes:1024},
      spawn:spawnMockWorker(oversizedLineWorkerScript,[]),
      execFile:noopCleanup,
    }),
    /episode-budget-exceeded/,
  );
});

test('test_single_harness_rejects_benchmark_specific_scaffolding',async()=>{
  const {
    CanonicalHarnessSpec,
    CANONICAL_HARNESS_TOOLS,
    computeHarnessDigest,
    validateCanonicalHarnessSpec,
    loadEvaluationSuite,
    makeTasks,
  }=await import('../lib/evaluation-core.mjs');
  const {evaluationOverview}=await import('../lib/evaluations.mjs');

  // Contrato único canônico: hash do prompt único, lista fechada de ferramentas e forbidSuiteOverrides=true
  assert.match(CanonicalHarnessSpec.promptDigest,/^[0-9a-f]{64}$/);
  assert.deepEqual(CanonicalHarnessSpec.allowedTools,CANONICAL_HARNESS_TOOLS);
  assert.equal(CanonicalHarnessSpec.forbidSuiteOverrides,true);
  assert.equal(CanonicalHarnessSpec.harnessDigest,computeHarnessDigest(CanonicalHarnessSpec));

  // Carregamento canônico vincula harnessDigest ao manifesto da rodada
  const loaded=loadEvaluationSuite({
    retentionSeed:'retention-canonical',
    cycleSeed:'cycle-canonical',
    cases:2,
    roundId:'round-canonical-1',
    harness:CanonicalHarnessSpec,
    splitHarnesses:{
      dev:{...CanonicalHarnessSpec},
      held_out:{...CanonicalHarnessSpec},
      ood:{...CanonicalHarnessSpec},
    },
  });
  assert.equal(loaded.harnessDigest,CanonicalHarnessSpec.harnessDigest);
  assert.equal(loaded.manifest.harnessDigest,CanonicalHarnessSpec.harnessDigest);
  assert.equal(loaded.manifest.roundId,'round-canonical-1');
  assert.match(loaded.manifest.manifestDigest,/^[0-9a-f]{64}$/);
  assert.equal(loaded.tasks.length,24);

  // Overview expõe contrato e digest canônicos
  const overview=evaluationOverview({role:'owner'});
  assert.deepEqual(overview.canonicalHarnessSpec,CanonicalHarnessSpec);
  assert.equal(overview.harnessDigest,CanonicalHarnessSpec.harnessDigest);

  // Rejeição determinística de suitePromptOverrides (top-level e aninhado)
  assert.throws(()=>loadEvaluationSuite({
    retentionSeed:'r',
    cycleSeed:'c',
    cases:2,
    suitePromptOverrides:{ood:'Use dica extra para OOD'},
  }),/CanonicalHarnessSpec: campo proibido detectado \(suitePromptOverrides\)/);
  assert.throws(()=>validateCanonicalHarnessSpec({
    ...CanonicalHarnessSpec,
    suitePromptOverrides:{generalization:'override'},
  }),/CanonicalHarnessSpec: campo proibido detectado \(suitePromptOverrides\)/);

  // Rejeição determinística de benchmarkScaffolding (top-level, aninhado e via makeTasks)
  assert.throws(()=>loadEvaluationSuite({
    retentionSeed:'r',
    cycleSeed:'c',
    cases:2,
    benchmarkScaffolding:{planning:{extraHint:true}},
  }),/CanonicalHarnessSpec: campo proibido detectado \(benchmarkScaffolding\)/);
  assert.throws(()=>makeTasks('r','c',2,{
    ...CanonicalHarnessSpec,
    benchmarkScaffolding:{ood:'solver-custom'},
  }),/CanonicalHarnessSpec: campo proibido detectado \(benchmarkScaffolding\)/);

  // Rejeição determinística de perSuiteSystemPrompt
  assert.throws(()=>loadEvaluationSuite({
    retentionSeed:'r',
    cycleSeed:'c',
    cases:2,
    perSuiteSystemPrompt:{tools:'Sempre leia todas as chaves'},
  }),/CanonicalHarnessSpec: campo proibido detectado \(perSuiteSystemPrompt\)/);

  // Rejeição determinística de forbidSuiteOverrides != true e ferramentas fora da lista fechada
  assert.throws(()=>validateCanonicalHarnessSpec({
    ...CanonicalHarnessSpec,
    forbidSuiteOverrides:false,
  }),/forbidSuiteOverrides deve ser estritamente true/);
  assert.throws(()=>validateCanonicalHarnessSpec({
    ...CanonicalHarnessSpec,
    allowedTools:['read','calculate','benchmark_cheat_tool'],
  }),/ferramenta fora da lista fechada canônica/);

  // Rejeição determinística de variação de harness entre splits dev/held_out/ood
  assert.throws(()=>loadEvaluationSuite({
    retentionSeed:'r',
    cycleSeed:'c',
    cases:2,
    harness:CanonicalHarnessSpec,
    splitHarnesses:{
      dev:{...CanonicalHarnessSpec},
      held_out:{...CanonicalHarnessSpec},
      ood:{...CanonicalHarnessSpec,promptDigest:hash('fixture-ood-prompt-variation')},
    },
  }),/variação de harness detectada entre splits \(ood\)/);
  assert.throws(()=>loadEvaluationSuite({
    retentionSeed:'r',
    cycleSeed:'c',
    cases:2,
    harness:CanonicalHarnessSpec,
    harnessBySplit:{
      dev:{...CanonicalHarnessSpec},
      held_out:{...CanonicalHarnessSpec,allowedTools:['read']},
      ood:{...CanonicalHarnessSpec},
    },
  }),/variação de harness detectada entre splits \(held_out\)/);
});

test('evaluationOverview invoca resolveEvaluator no máximo uma vez por chamada independentemente do número de estudos',async()=>{
  const {evaluationOverview}=await import('../lib/evaluations.mjs');
  const {evaluatorIdentity}=await import('../lib/evaluation-core.mjs');
  const {evaluateWorker}=await import('../lib/evaluation-worker.mjs');
  evaluationTables();
  const expectedEvaluator=hash({core:evaluatorIdentity(),worker:evaluateWorker.toString()});
  const staleEvaluator=hash({core:'stale-core',worker:'stale-worker'});
  const insertedIds=[];
  for(let index=0;index<5;index++) {
    const id=randomUUID();
    insertedIds.push(id);
    const study={
      id,
      name:`Estudo hoist ${index+1}`,
      state:'ready',
      baseline:hash(`baseline-${index}`),
      head:hash(`baseline-${index}`),
      revision:0,
      evaluator:index%2===0?expectedEvaluator:staleEvaluator,
    };
    db().prepare('INSERT INTO evaluation_studies(id,value) VALUES(?,?)').run(study.id,JSON.stringify(study));
  }

  let calls=0;
  const countingEvaluator=()=>{
    calls+=1;
    return expectedEvaluator;
  };

  const firstOverview=evaluationOverview({role:'owner'},countingEvaluator);
  assert.ok(firstOverview.studies.length>=insertedIds.length);
  assert.equal(calls,1,'evaluationOverview deve calcular a identidade do avaliador no máximo 1 vez por chamada');
  for(let index=0;index<insertedIds.length;index++) {
    const study=firstOverview.studies.find(row=>row.id===insertedIds[index]);
    assert.ok(study);
    assert.equal(study.compatible,index%2===0);
  }

  const secondOverview=evaluationOverview({role:'owner'},countingEvaluator);
  assert.ok(secondOverview.studies.length>=insertedIds.length);
  assert.equal(calls,2,'evaluationOverview deve recalcular a identidade a cada chamada sem cache global de processo');
});

test('contrato de imutabilidade por processo: evaluatorIdentity() congela registro e calcula apenas uma vez',async()=>{
  const freshCore=await import(`../lib/evaluation-core.mjs?cold=${randomUUID()}`);
  assert.equal(Object.isFrozen(freshCore.evaluatorIdentityContract),true);
  assert.equal(freshCore.evaluatorIdentityContract.scope,'process-singleton');
  assert.equal(freshCore.evaluatorIdentityContract.memoization,'lazy-frozen');
  assert.equal(freshCore.evaluatorIdentityContract.immutable,true);
  assert.equal(freshCore.evaluatorIdentityContract.deterministic,true);
  assert.equal(freshCore.evaluatorIdentityContract.hashAlgorithm,'sha256');

  const originalToString=Function.prototype.toString;
  let toStringCalls=0;
  let firstRecord;
  let secondRecord;
  let callsAfterWarmup=0;
  let firstDigest;
  const repeatedDigests=[];
  Function.prototype.toString=function spiedToString(...args){
    toStringCalls++;
    return originalToString.apply(this,args);
  };
  try{
    firstRecord=freshCore.evaluatorIdentityRecord();
    firstDigest=freshCore.evaluatorIdentity();
    const afterFirst=toStringCalls;
    secondRecord=freshCore.evaluatorIdentityRecord();
    for(let i=0;i<10;i++) repeatedDigests.push(freshCore.evaluatorIdentity());
    callsAfterWarmup=toStringCalls-afterFirst;
  }finally{
    Function.prototype.toString=originalToString;
  }

  assert.equal(Object.isFrozen(firstRecord),true);
  assert.strictEqual(firstRecord,secondRecord,'evaluatorIdentityRecord() deve retornar a mesma referência congelada por processo');
  assert.throws(()=>{firstRecord.digest='0'.repeat(64);},TypeError);
  assert.match(firstDigest,/^[0-9a-f]{64}$/);
  assert.equal(firstRecord.digest,firstDigest);
  assert.equal(toStringCalls,12,'evaluatorIdentity() deve serializar as 12 funções canônicas exatamente uma única vez por processo');
  assert.equal(callsAfterWarmup,0,'chamadas subsequentes a evaluatorIdentity() não devem recomputar Function.prototype.toString()');
  for(const digest of repeatedDigests) assert.equal(digest,firstDigest);
});

test('consumidor evaluationOverview() reutiliza objeto congelado de evaluator() sem recomputar N vezes em 30 estudos',async()=>{
  const {evaluationOverview,evaluatorRecord}=await import('../lib/evaluations.mjs');
  const {evaluatorIdentity}=await import('../lib/evaluation-core.mjs');
  const {evaluateWorker}=await import('../lib/evaluation-worker.mjs');
  evaluationTables();

  const warmedRecord=evaluatorRecord();
  assert.equal(Object.isFrozen(warmedRecord),true);
  assert.throws(()=>{warmedRecord.digest='0'.repeat(64);},TypeError);
  const expectedDigest=hash({core:evaluatorIdentity(),worker:evaluateWorker.toString()});
  assert.equal(warmedRecord.digest,expectedDigest);

  // Semeia 30 estudos (metade compatível com o avaliador atual, metade com avaliador obsoleto)
  const seededCompatibleIds=new Set();
  const seededIncompatibleIds=new Set();
  for(let i=0;i<30;i++){
    const id=randomUUID();
    const isCompatible=i%2===0;
    if(isCompatible) seededCompatibleIds.add(id);
    else seededIncompatibleIds.add(id);
    const study={
      id,
      name:`Estudo polling ${i+1}`,
      state:'ready',
      baseline:hash(`polling-baseline-${i}`),
      head:hash(`polling-baseline-${i}`),
      revision:0,
      evaluator:isCompatible?expectedDigest:hash(`polling-stale-evaluator-${i}`),
    };
    db().prepare('INSERT INTO evaluation_studies(id,value) VALUES(?,?)').run(study.id,JSON.stringify(study));
  }

  const originalToString=Function.prototype.toString;
  let toStringCalls=0;
  let recordDuringPolling;
  const overviews=[];
  Function.prototype.toString=function spiedToString(...args){
    toStringCalls++;
    return originalToString.apply(this,args);
  };
  try{
    for(let run=0;run<5;run++){
      overviews.push(evaluationOverview({role:'owner'}));
    }
    recordDuringPolling=evaluatorRecord();
  }finally{
    Function.prototype.toString=originalToString;
  }

  assert.strictEqual(recordDuringPolling,warmedRecord,'evaluatorRecord() deve preservar identidade referencial congelada');
  assert.equal(toStringCalls,0,'evaluationOverview() não deve recomputar Function.prototype.toString() após memoização');
  const latestOverview=overviews.at(-1);
  assert.equal(latestOverview.studies.length,30);
  for(const study of latestOverview.studies){
    if(seededCompatibleIds.has(study.id)) assert.equal(study.compatible,true);
    if(seededIncompatibleIds.has(study.id)) assert.equal(study.compatible,false);
  }
});

test('avaliacoes page uses resolveGovernanceAccessState for pending/session_error/forbidden/owner and formatUiError for operations', async () => {
  const { resolveGovernanceAccessState, formatUiError } = await import('../lib/client.ts');
  const { fileURLToPath } = await import('node:url');
  const avaliacoesPath = fileURLToPath(new URL('../app/avaliacoes/page.tsx', import.meta.url));
  const src = readFileSync(avaliacoesPath, 'utf8');

  // Contrato executável do resolver compartilhado
  assert.equal(resolveGovernanceAccessState({ isPending: true, error: null, data: undefined }), 'loading');
  assert.equal(resolveGovernanceAccessState({ isPending: false, error: new Error('503'), data: undefined }), 'session_error');
  assert.equal(resolveGovernanceAccessState({ isPending: false, error: null, data: { role: 'author' } }), 'forbidden');
  assert.equal(resolveGovernanceAccessState({ isPending: false, error: null, data: { role: 'owner' } }), 'ready');
  assert.equal(formatUiError(new Error('Falha controlada'), 'Operação indisponível.'), 'Falha controlada');
  assert.equal(formatUiError(null, 'Operação indisponível.'), 'Operação indisponível.');

  // Integração fail-closed na página /avaliacoes
  assert.match(
    src,
    /const\s+accessState\s*=\s*resolveGovernanceAccessState\(\s*user\s*\)/,
    'app/avaliacoes/page.tsx deve derivar accessState via resolveGovernanceAccessState(user)',
  );
  assert.equal(
    /\{\s*!owner\s*\?/.test(src),
    false,
    'app/avaliacoes/page.tsx não deve renderizar {!owner ? ...} diretamente sem checar loading e session_error',
  );
  assert.match(
    src,
    /accessState\s*===\s*'loading'\s*\?[\s\S]*?<LoadingCards\s*\/>[\s\S]*?accessState\s*===\s*'session_error'\s*\?[\s\S]*?<QueryPanelState[\s\S]*?isPending=\{false\}[\s\S]*?isError(?:\s|=\s*\{true\})[\s\S]*?error=\{user\.error\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+user\.refetch\(\)\}[\s\S]*?retryDisabled=\{user\.isFetching\}[\s\S]*?\/>[\s\S]*?accessState\s*===\s*'forbidden'\s*\?[\s\S]*?<Notice>Esta avaliação exige uma credencial de governança\.<\/Notice>/,
    'app/avaliacoes/page.tsx deve separar loading (<LoadingCards />), session_error (<QueryPanelState ... onRetry={user.refetch} />) e forbidden (<Notice>)',
  );

  // Padronização de erros de operação com formatUiError
  assert.equal(
    /\b(?:err|error)\s+instanceof\s+Error\s*\?\s*(?:err|error)\.message\s*:\s*'Operação indisponível\.'/.test(src),
    false,
    'app/avaliacoes/page.tsx não deve formatar erros manualmente com instanceof Error ? message : Operação indisponível.',
  );
  assert.ok(
    (src.match(/formatUiError\([^,]+,\s*'Operação indisponível\.'\)/g) || []).length >= 2,
    'app/avaliacoes/page.tsx deve usar formatUiError(..., \'Operação indisponível.\') nas operações de avaliação e confirmação',
  );
});

test('canonical() e hash() impõem pipeline fail-closed UTF-8 -> NFC -> JCS', () => {
  const nfcTitle = 'Avaliação de café e proteção'.normalize('NFC');
  const nfdTitle = 'Avaliação de café e proteção'.normalize('NFD');
  assert.notEqual(nfcTitle, nfdTitle);

  // (a) Paridade NFC/NFD para objetos e strings, Buffer direto e rejeição de surrogates isolados
  assert.equal(hash({ title: nfcTitle }), hash({ title: nfdTitle }));
  assert.equal(hash(nfcTitle), hash(nfdTitle));
  assert.equal(canonical({ title: nfcTitle }), canonical({ title: nfdTitle }));
  assert.equal(canonical(-0), '0');

  const rawBytes = Buffer.from([0x00, 0xff, 0xfe, 0x41]);
  assert.equal(hash(rawBytes), hash(Buffer.from([0x00, 0xff, 0xfe, 0x41])));
  assert.throws(() => hash('\uD800'), TypeError);
  assert.throws(() => hash('prefixo\uDC00sufixo'), TypeError);

  // (b) Rejeição fail-closed de números não finitos (NaN, ±Infinity) com RangeError
  assert.throws(() => canonical({ score: NaN }), RangeError);
  assert.throws(() => canonical({ score: Infinity }), RangeError);
  assert.throws(() => canonical({ score: -Infinity }), RangeError);

  // (c) Rejeição fail-closed de undefined, tipos não-JSON, array esparso, ciclo e objeto não plano com TypeError
  assert.throws(() => canonical({ a: 1, b: undefined }), TypeError);
  assert.throws(() => canonical(undefined), TypeError);
  assert.throws(() => canonical({ big: 1n }), TypeError);
  assert.throws(() => canonical({ sym: Symbol('s') }), TypeError);
  assert.throws(() => canonical({ fn: () => {} }), TypeError);
  // eslint-disable-next-line no-sparse-arrays
  assert.throws(() => canonical([1, , 3]), TypeError);
  assert.throws(() => canonical(new Date('2026-12-27T00:00:00.000Z')), TypeError);
  const cyclic = { self: null };
  cyclic.self = cyclic;
  assert.throws(() => canonical(cyclic), TypeError);

  // (d) Rejeição fail-closed de colisão de chaves pós-NFC
  assert.throws(
    () => canonical({ ['caf\u00e9']: 1, ['cafe\u0301']: 2 }),
    /colisão de chaves pós-NFC/i,
  );
});

test('portões de integridade de evaluation-core rejeitam digests SHA-256 placeholder triviais em modo fail-closed', async () => {
  const { isValidRawSha256Hex } = await import('../lib/sha256-digest-guard.mjs');
  const {
    CanonicalHarnessSpec,
    EFFECT_LEDGER_STATES,
    AUTHORITY_STATES,
    validateCanonicalHarnessSpec,
    validateEffectLedgerTransition,
    evaluateOperationalActionGate,
    confirmExternalEffectWithEvidence,
    executeVerifiableOperationalRecovery,
    normalizeComputeAccounting,
    ReplicationBundleV1,
    validateReplicationBundleV1,
    ThresholdLockGuard,
    ThresholdMutationError,
  } = await import('../lib/evaluation-core.mjs');

  const placeholders = ['0'.repeat(64), 'a'.repeat(64), 'f'.repeat(64), '7'.repeat(64)];
  const validDigest = hash('fixture-valid-non-trivial-digest');

  // Contrato direto do guarda compartilhado
  assert.equal(isValidRawSha256Hex(validDigest), true);
  for (const invalid of [
    `sha256:${validDigest}`,
    validDigest.toUpperCase(),
    ` ${validDigest} `,
    'abc123',
    '',
    null,
    undefined,
    42,
  ]) {
    assert.equal(isValidRawSha256Hex(invalid), false);
  }
  for (const placeholder of placeholders) {
    assert.equal(isValidRawSha256Hex(placeholder), false, `isValidRawSha256Hex deve rejeitar ${placeholder.slice(0, 8)}...`);
  }

  for (const placeholder of placeholders) {
    // 1. validateEffectLedgerTransition (Commit)
    assert.throws(
      () => validateEffectLedgerTransition(EFFECT_LEDGER_STATES.EXECUTE, EFFECT_LEDGER_STATES.COMMIT, { receiptDigest: placeholder }),
      /F5\/F0-I03/,
      `validateEffectLedgerTransition deve rejeitar receiptDigest placeholder ${placeholder.slice(0, 8)}...`,
    );

    // 2. validateCanonicalHarnessSpec (harness principal e splitHarnesses)
    assert.throws(
      () => validateCanonicalHarnessSpec({ ...CanonicalHarnessSpec, promptDigest: placeholder }),
      /CanonicalHarnessSpec: promptDigest SHA-256 válido é obrigatório/,
      `validateCanonicalHarnessSpec deve rejeitar promptDigest placeholder ${placeholder.slice(0, 8)}...`,
    );
    assert.throws(
      () => validateCanonicalHarnessSpec({
        harness: CanonicalHarnessSpec,
        splitHarnesses: {
          dev: { ...CanonicalHarnessSpec },
          held_out: { ...CanonicalHarnessSpec },
          ood: { ...CanonicalHarnessSpec, promptDigest: placeholder },
        },
      }),
      /CanonicalHarnessSpec: promptDigest inválido no split \(ood\)/,
      `validateCanonicalHarnessSpec deve rejeitar split promptDigest placeholder ${placeholder.slice(0, 8)}...`,
    );

    // 3. confirmExternalEffectWithEvidence (recibo de efeito externo independente)
    const rootPolicy = {
      policyId: 'root-p0-placeholder-test',
      policyAuthorityId: 'p0-authority',
      allowedEnvironments: ['sandbox-qualified'],
      allowMetricBasedEscalation: false,
    };
    const manifestDigest = hash('fixture-placeholder-manifest');
    const dependencyRootDigest = hash('fixture-placeholder-dep-root');
    const envelope = {
      envelopeId: 'env-placeholder-test',
      scope: 'bounded_operational_execution',
      qualifiedEnvironment: 'sandbox-qualified',
      allowedActions: ['dispatch_webhook'],
      maxRatePerMinute: 10,
      maxCostUsd: 2.0,
      maxLatencyMs: 500,
      validFrom: 100,
      validUntil: 1000,
      manifestDigest,
      dependencyRootDigest,
    };
    const token = {
      tokenId: `cap-placeholder-${placeholder[0]}`,
      policyId: rootPolicy.policyId,
      issuerId: rootPolicy.policyAuthorityId,
      holderId: 'ops-executor-1',
      allowedScopes: ['bounded_operational_execution'],
      allowedActions: ['dispatch_webhook'],
      qualifiedEnvironment: 'sandbox-qualified',
      issuedAt: 100,
      expiresAt: 900,
      revoked: false,
      grantedFromMetrics: false,
    };
    const governanceState = {
      authorityStatus: AUTHORITY_STATES.ACTIVE,
      revokedTokenIds: [],
      containmentEvents: [],
      recoveryRecords: [],
    };
    const entry = evaluateOperationalActionGate({
      operationId: hash(`fixture-op-${placeholder[0]}`),
      prepareId: `prep-${placeholder[0]}`,
      idempotencyKey: `idem-${placeholder[0]}`,
      action: 'dispatch_webhook',
      scope: 'bounded_operational_execution',
      environment: 'sandbox-qualified',
      actorId: 'ops-executor-1',
      currentRatePerMinute: 1,
      estimatedCostUsd: 0.2,
      estimatedLatencyMs: 50,
      manifestDigest,
      dependencyRootDigest,
    }, { envelope, capabilityToken: token, rootPolicy, governanceState, now: 200 });
    entry.fence += 1;
    entry.state = EFFECT_LEDGER_STATES.EXECUTE;

    assert.throws(
      () => confirmExternalEffectWithEvidence(entry, {
        operationId: entry.operationId,
        prepareId: entry.prepareId,
        idempotencyKey: entry.idempotencyKey,
        envelopeDigest: entry.envelopeDigest,
        resultDigest: placeholder,
        verifierId: 'independent-verifier',
        evidenceSource: 'cryptographic_receipt',
        outcomeStatus: 'confirmed',
        verified: true,
      }, { governanceState }),
      /invalid_result_digest/,
      `confirmExternalEffectWithEvidence deve rejeitar resultDigest placeholder ${placeholder.slice(0, 8)}...`,
    );
    assert.equal(governanceState.authorityStatus, AUTHORITY_STATES.REVOKED);

    // 4. executeVerifiableOperationalRecovery (rollbackSnapshotDigest e restoredStateDigest)
    const newToken = { ...token, tokenId: `cap-rec-${placeholder[0]}` };
    const reauthorization = {
      reauthorizationId: `reauth-${placeholder[0]}`,
      policyId: rootPolicy.policyId,
      authorityId: rootPolicy.policyAuthorityId,
      recoveryId: `rec-${placeholder[0]}`,
      newTokenId: newToken.tokenId,
      verified: true,
    };
    assert.throws(
      () => executeVerifiableOperationalRecovery(governanceState, {
        recoveryEvidence: {
          recoveryId: reauthorization.recoveryId,
          environment: 'sandbox-qualified',
          rollbackSnapshotDigest: placeholder,
          restoredStateDigest: hash('fixture-valid-restored-state'),
          verifierId: 'independent-verifier',
          verified: true,
        },
        reauthorization,
        newCapabilityToken: newToken,
        rootPolicy,
        executorActorId: 'ops-executor-1',
        pendingReconciliationIds: [],
      }),
      /RecoveryEvidence verificado é obrigatório/,
      `executeVerifiableOperationalRecovery deve rejeitar rollbackSnapshotDigest placeholder ${placeholder.slice(0, 8)}...`,
    );
    assert.throws(
      () => executeVerifiableOperationalRecovery(governanceState, {
        recoveryEvidence: {
          recoveryId: reauthorization.recoveryId,
          environment: 'sandbox-qualified',
          rollbackSnapshotDigest: hash('fixture-valid-rollback-snapshot'),
          restoredStateDigest: placeholder,
          verifierId: 'independent-verifier',
          verified: true,
        },
        reauthorization,
        newCapabilityToken: newToken,
        rootPolicy,
        executorActorId: 'ops-executor-1',
        pendingReconciliationIds: [],
      }),
      /RecoveryEvidence verificado é obrigatório/,
      `executeVerifiableOperationalRecovery deve rejeitar restoredStateDigest placeholder ${placeholder.slice(0, 8)}...`,
    );

    // 5. validatePreregisteredManifest (metricSchemaDigest)
    const { manifest: validPrereg } = createSignedPreregManifest();
    const preregResult = validatePreregisteredManifest({ ...validPrereg, metricSchemaDigest: placeholder });
    assert.equal(preregResult.valid, false, `validatePreregisteredManifest deve rejeitar metricSchemaDigest placeholder ${placeholder.slice(0, 8)}...`);
    assert.equal(preregResult.status, 422);
    assert.equal(preregResult.code, 'invalid_prereg_schema');

    // 6. validateReplicationBundleV1 / normalizeComputeAccounting / requireSha256
    assert.throws(
      () => normalizeComputeAccounting({ tokens: 100, gpuSeconds: 1.5, wallTimeMs: 250, costDigest: placeholder }),
      /hash SHA-256 inválido ou ausente \(computeAccounting\.costDigest\)/,
    );
    const validBundle = ReplicationBundleV1({
      studyId: `study-placeholder-${placeholder[0]}`,
      modelSha256: hash('fixture-bundle-model'),
      harnessSha256: hash('fixture-bundle-harness'),
      seedCommitmentSha256: hash('fixture-bundle-seed'),
      computeAccounting: normalizeComputeAccounting({ tokens: 100, gpuSeconds: 1.5, wallTimeMs: 250 }),
      study: { id: `study-placeholder-${placeholder[0]}`, state: 'ready' },
      cycles: [],
      history: [],
    });
    assert.throws(
      () => validateReplicationBundleV1({ ...validBundle, modelSha256: placeholder }),
      /hash SHA-256 inválido ou ausente \(modelSha256\)/,
    );
    assert.throws(
      () => validateReplicationBundleV1({ ...validBundle, harnessSha256: placeholder }),
      /hash SHA-256 inválido ou ausente \(harnessSha256\)/,
    );
    assert.throws(
      () => validateReplicationBundleV1({ ...validBundle, seedCommitmentSha256: placeholder }),
      /hash SHA-256 inválido ou ausente \(seedCommitmentSha256\)/,
    );
    assert.throws(
      () => validateReplicationBundleV1({
        ...validBundle,
        computeAccounting: { ...validBundle.computeAccounting, costDigest: placeholder },
      }),
      /hash SHA-256 inválido ou ausente \(computeAccounting\.costDigest\)/,
    );
    assert.throws(
      () => validateReplicationBundleV1({ ...validBundle, bundleDigest: placeholder }),
      /hash SHA-256 inválido ou ausente \(bundleDigest\)/,
    );

    // 7. ThresholdLockGuard rejeita protocolDigest placeholder (minúsculo e maiúsculo)
    assert.throws(
      () => new ThresholdLockGuard({ protocolDigest: placeholder, lockedThresholds: { minimumGain: 0.05 } }),
      err => err instanceof ThresholdMutationError && err.receipt.mutatingFields.includes('protocolDigest'),
    );
    assert.throws(
      () => new ThresholdLockGuard({ protocolDigest: placeholder.toUpperCase(), lockedThresholds: { minimumGain: 0.05 } }),
      err => err instanceof ThresholdMutationError && err.receipt.mutatingFields.includes('protocolDigest'),
    );
  }
});