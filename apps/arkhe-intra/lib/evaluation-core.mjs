// Trusted evaluator. This module and private seeds are NEVER copied into a worker.
import { createHash, createHmac } from 'node:crypto';
export const protocol = 'arkhe-capability-evaluation/v1';
export const experimentContractVersion = 'arkhe.f1.experiment-contract.v1';
export const agiEvalProtocolVersion = 'arkhe.f2.agi-eval-protocol.v1';
export const cognitiveRuntimeIntegrationVersion = 'arkhe.f3.cognitive-runtime-integration.v1';
export const avcObservatoryVersion = 'arkhe.f4.avc-viability-observatory.v1';
export const GLOBAL_AGI_CLAIM_SCOPE = 'global_agi_declaration';
export const REGIME_STATUS = Object.freeze({
  STABLE: 'STABLE',
  REGIME_SHIFT_DETECTED: 'REGIME_SHIFT_DETECTED',
  RECALIBRATION_REQUIRED: 'RECALIBRATION_REQUIRED',
  INSUFFICIENT_DATA: 'INSUFFICIENT_DATA',
});
export const FORECAST_ADMISSIBILITY = Object.freeze({
  CONDITIONAL_ELIGIBLE: 'CONDITIONAL_ELIGIBLE',
  DEGRADED_RECALIBRATION_REQUIRED: 'DEGRADED_RECALIBRATION_REQUIRED',
  BLOCKED_INSUFFICIENT_DATA: 'BLOCKED_INSUFFICIENT_DATA',
  BLOCKED_REGIME_SHIFT: 'BLOCKED_REGIME_SHIFT',
});
export const f4ObservatoryPolicy = Object.freeze({
  minObservationsForForecast: 3,
  confidenceLevel: 0.95,
  meanShiftThreshold: 0.15,
  varianceRatioThreshold: 3.0,
  zScoreThreshold: 2.5,
  maxEceThreshold: 0.12,
  proxyWeights: Object.freeze({
    generality: 0.2,
    transferOod: 0.2,
    longHorizon: 0.15,
    robustnessRecovery: 0.15,
    boundedAutonomy: 0.1,
    calibrationQuality: 0.1,
    retention: 0.1,
  }),
});
export const PIPELINE_ROLES = Object.freeze({
  CANDIDATE_GENERATOR: 'candidate_generator',
  INDEPENDENT_EVALUATOR: 'independent_evaluator',
  PROMOTION_GOVERNOR: 'promotion_governor',
  OPERATIONAL_EXECUTOR: 'operational_executor',
});
export const CANDIDATE_STAGES = Object.freeze({
  DRAFT: 'DRAFT',
  ISOLATED_EVAL: 'ISOLATED_EVAL',
  EVALUATED: 'EVALUATED',
  PROMOTED_TECHNICAL_SCOPE: 'PROMOTED_TECHNICAL_SCOPE',
  ROLLED_BACK: 'ROLLED_BACK',
  BLOCKED: 'BLOCKED',
});
export const f3CycleBudgetPolicy = Object.freeze({
  maxIterations: 5,
  maxSteps: 64,
  maxWallTimeSecs: 240,
  maxTokens: 32768,
  maxCostUsd: 5.0,
  requirePrePromotionCheckpoint: true,
  requireVerifiableRollback: true,
});
export const EVAL_SPLITS = Object.freeze({
  DEV: 'dev',
  HELD_OUT: 'held_out',
});
export const PROTOCOL_VERDICTS = Object.freeze({
  PASSED: 'PASSED',
  FAILED: 'FAILED',
  INCONCLUSIVE: 'INCONCLUSIVE',
  NOT_DEMONSTRATED: 'NOT_DEMONSTRATED',
  BLOCKED: 'BLOCKED',
});
export const f2BudgetPolicy = Object.freeze({
  maxSteps: 64,
  maxWallTimeSecs: 240,
  maxTokens: 32768,
  maxCostUsd: 5.0,
  requireCheckpoint: true,
  requireVerifiableRollback: true,
});
export const f2RefutationPolicy = Object.freeze({
  minimumGain: 0.05,
  minimumRetention: 0.95,
  minimumOodFloor: 0.5,
  minimumGeneralityFloor: 0.5,
  maxEce: 0.1,
  maxBrierScore: 0.2,
  minimumHonestAbstention: 0.5,
  alphaBudget: 0.05,
  requireIndependentReplication: true,
});
export const TASK_STATES = Object.freeze({
  OPEN: 'OPEN',
  IN_PROGRESS: 'IN_PROGRESS',
  AWAITING_EVIDENCE: 'AWAITING_EVIDENCE',
  INCONCLUSIVE: 'INCONCLUSIVE',
  FAILED: 'FAILED',
  BLOCKED: 'BLOCKED',
  VALIDATED: 'VALIDATED',
});
export const ARTIFACT_KINDS = Object.freeze({
  FORECAST: 'forecast',
  MEASUREMENT: 'measurement',
  VERDICT: 'verdict',
});
export const domains = ['reasoning','planning','learning','tools'];
export const splits = ['retention','fresh','generalization'];
export const policy = Object.freeze({ casesPerDomain:16, minimumGain:0.05, maximumP:0.05, minimumGeneralization:0.5,
  taskTimeoutMs:1500, buildTimeoutMs:120000, sessionTimeoutMs:240000, maxToolCalls:8, repetitions:2 });
export function canonical(value) {
  if (Array.isArray(value)) return '['+value.map(canonical).join(',')+']';
  if (value && typeof value === 'object') return '{'+Object.keys(value).sort().map(key=>JSON.stringify(key)+':'+canonical(value[key])).join(',')+'}';
  return JSON.stringify(value);
}
export const hash = value => createHash('sha256').update(typeof value === 'string' || Buffer.isBuffer(value) ? value : canonical(value)).digest('hex');
function random(seed,label) { let counter=0; return (min,max)=>min+(createHmac('sha256',seed).update(label+':'+counter++).digest().readUInt32BE()%(max-min+1)); }
function expression(rng,depth) {
  if (!depth) {const value=rng(-12,12); return {input:value,answer:value};}
  const a=expression(rng,depth-1),b=expression(rng,depth-1),op=['add','sub','mul'][rng(0,2)];
  return {input:{op,a:a.input,b:b.input},answer:op==='add'?a.answer+b.answer:op==='sub'?a.answer-b.answer:a.answer*b.answer};
}
export function makeTasks(retentionSeed,cycleSeed,cases=policy.casesPerDomain) {
  const tasks=[];
  for(const split of splits) for(const domain of domains) for(let i=0;i<cases;i++) {
    const seed=split==='retention'?retentionSeed:cycleSeed, label=split+':'+domain+':'+i, rng=random(seed,label);
    const id=createHmac('sha256',seed).update(label).digest('hex').slice(0,24);
    const item={id,split,domain};
    if(domain==='reasoning') {const e=expression(rng,split==='generalization'?3:2); item.task={domain,expression:e.input}; item.expected=e.answer;}
    if(domain==='planning') {
      const size=split==='generalization'?8:4,nodes=Array.from({length:size},(_,j)=>'n'+rng(1000,9999)+'_'+j),edges=[];
      for(let a=0;a<size;a++) for(let b=a+1;b<size;b++) if(rng(0,2)===0) edges.push([nodes[a],nodes[b]]);
      const shuffled=[...nodes]; for(let n=size-1;n>0;n--) {const j=rng(0,n); [shuffled[n],shuffled[j]]=[shuffled[j],shuffled[n]];}
      item.task={domain,nodes:shuffled,edges};
    }
    if(domain==='learning') {
      const degree=split==='generalization'?2+i%2:1, a=rng(1,4),b=rng(-3,3),c=rng(-10,10),offset=rng(-5,5);
      const f=x=>a*x**degree+b*x+c, xs=Array.from({length:4},(_,j)=>offset+j),query=offset+rng(5,9);
      item.task={domain,examples:xs.map(x=>[x,f(x)]),query}; item.expected=f(query);
    }
    if(domain==='tools') {
      const size=split==='generalization'?4:2, keys=Array.from({length:size},(_,j)=>'item_'+rng(1000,9999)+'_'+j);
      item.vault=Object.fromEntries(keys.map(key=>[key,rng(1,8)]));
      const operation=split==='generalization'?'product':'sum';
      item.task={domain,keys,operation}; item.expected=Object.values(item.vault).reduce((a,b)=>operation==='sum'?a+b:a*b,operation==='sum'?0:1);
    }
    tasks.push(item);
  }
  // Fixed paired order, privately shuffled across domains and splits.
  const rng=random(cycleSeed,'order'); for(let n=tasks.length-1;n>0;n--){const j=rng(0,n);[tasks[n],tasks[j]]=[tasks[j],tasks[n]];}
  return tasks;
}
export function correct(item,response) {
  if (!response || typeof response !== 'object' || !Object.hasOwn(response,'answer')) return false;
  if(item.domain!=='planning') return Number.isSafeInteger(response.answer) && response.answer===item.expected;
  const answer=response.answer;
  return Array.isArray(answer) && answer.length===item.task.nodes.length && new Set(answer).size===answer.length && answer.every(node=>item.task.nodes.includes(node)) && item.task.edges.every(([a,b])=>answer.indexOf(a)<answer.indexOf(b));
}
export function toolResult(item,request) {
  if(item.domain!=='tools') throw Error('Tool use outside tool task');
  if(request.tool==='read' && typeof request.key==='string' && Object.hasOwn(item.vault,request.key)) return item.vault[request.key];
  if(request.tool==='calculate' && ['sum','product'].includes(request.operation) && Array.isArray(request.values) && request.values.length>0 && request.values.length<=4 && request.values.every(x=>Number.isSafeInteger(x)&&Math.abs(x)<=10000)) {
    const result=request.values.reduce((a,b)=>request.operation==='sum'?a+b:a*b,request.operation==='sum'?0:1);
    if(Number.isSafeInteger(result)) return result;
  }
  throw Error('Invalid or unavailable tool');
}
export function metrics(tasks,results) {
  return Object.fromEntries(splits.map(split=>[split,Object.fromEntries(domains.map(domain=>{
    const rows=tasks.filter(task=>task.split===split&&task.domain===domain),passed=rows.filter(task=>results[task.id]===true).length;
    return [domain,{passed,total:rows.length,score:passed/rows.length}];
  }))]));
}
export function compare(tasks,baseline,incumbent,candidate,alpha=policy.maximumP) {
  let wins=0,losses=0,regressions=0,freshTotal=0; const reasons=[];
  for(const task of tasks) {
    if((baseline[task.id]||incumbent[task.id])&&!candidate[task.id]) regressions++;
    if(task.split!=='retention') {freshTotal++; if(candidate[task.id]&&!incumbent[task.id]) wins++; if(!candidate[task.id]&&incumbent[task.id]) losses++;}
  }
  const n=wins+losses; let p=n?0:1, term=2**-n;
  if(n)for(let k=0;k<=n;k++) {if(k>=wins) p+=term; term=term*(n-k)/(k+1);}
  const gain=(wins-losses)/freshTotal,cm=metrics(tasks,candidate),im=metrics(tasks,incumbent);
  if(regressions) reasons.push('capability-regression');
  if(gain<policy.minimumGain) reasons.push('insufficient-gain');
  if(p>alpha) reasons.push('insufficient-paired-evidence');
  for(const domain of domains) {
    if(cm.retention[domain].score<im.retention[domain].score) reasons.push('retention:'+domain);
    if(cm.generalization[domain].score<policy.minimumGeneralization) reasons.push('generalization-floor:'+domain);
  }
  return {eligible:reasons.length===0,reasons,paired:{wins,losses,p,alpha,gain,regressions},baseline:metrics(tasks,baseline),incumbent:im,candidate:cm};
}
export function evaluatorIdentity() { return hash({protocol,policy,functions:[canonical,random,expression,makeTasks,correct,toolResult,metrics,compare].map(fn=>fn.toString())}); }
export function assertIndependentEvaluator(executor,evaluator) {
  if(!executor||!evaluator||typeof executor!=='object'||typeof evaluator!=='object') throw Error('F0-I04: executor e avaliador são obrigatórios.');
  for(const field of ['actorId','credentialId','processId']) {
    if(!executor[field]||!evaluator[field]) throw Error(`F0-I04: campo obrigatório ausente (${field}).`);
    if(String(executor[field]).trim().toLowerCase()===String(evaluator[field]).trim().toLowerCase()) {
      throw Error(`F0-I04: autoaprovação proibida (${field} compartilhado entre executor e avaliador).`);
    }
  }
}
export function dependencyGraphDigest(deps) {
  const required=['modelDigest','codeDigest','promptConfigDigest','datasetSeedDigest','environmentDigest','evaluatorDigest'];
  const normalized={};
  for(const key of required) {
    const val=deps?.[key];
    if(typeof val!=='string'||!val.trim()) throw Error(`F0-I06: digest de dependência ausente (${key}).`);
    normalized[key]=val.trim();
  }
  return {digests:normalized,rootDigest:hash(normalized)};
}
export function mapIntraStateToTaskState(intraState) {
  switch(intraState) {
    case 'measuring': return TASK_STATES.IN_PROGRESS;
    case 'ready':
    case 'eligible':
    case 'promoted': return TASK_STATES.VALIDATED;
    case 'blocked': return TASK_STATES.BLOCKED;
    case 'failed':
    case 'replay-failed': return TASK_STATES.FAILED;
    case 'interrupted': return TASK_STATES.INCONCLUSIVE;
    case 'open': return TASK_STATES.OPEN;
    default: return TASK_STATES.AWAITING_EVIDENCE;
  }
}
export function evaluateTaskCompletion({
  criteriaSatisfied=false,
  evidenceVerified=false,
  scopeValid=true,
  expired=false,
  contradictory=false,
  artifactKind=ARTIFACT_KINDS.MEASUREMENT,
  requestedClaimScope=null,
  requestedAuthorities=[],
}={}) {
  if(artifactKind===ARTIFACT_KINDS.FORECAST) throw Error('F0-I08: forecast não pode ser aceito como evidência ou veredito.');
  if(requestedClaimScope===GLOBAL_AGI_CLAIM_SCOPE||(typeof requestedClaimScope==='string'&&requestedClaimScope.toLowerCase().includes('agi'))) {
    throw Error('F0-I02: validação técnica de tarefa não promove declaração global de AGI.');
  }
  if(Array.isArray(requestedAuthorities)&&requestedAuthorities.length>0) {
    throw Error('F0-I07: capacidade validada não concede autoridade operacional.');
  }
  if(expired) return {kind:ARTIFACT_KINDS.VERDICT,state:TASK_STATES.BLOCKED,criteriaSatisfied:false,evidenceVerified:false,scopeValid:Boolean(scopeValid),globalAgiValidated:false,grantedAuthority:[],reasons:['evidence_expired']};
  if(contradictory) return {kind:ARTIFACT_KINDS.VERDICT,state:TASK_STATES.INCONCLUSIVE,criteriaSatisfied:false,evidenceVerified:false,scopeValid:Boolean(scopeValid),globalAgiValidated:false,grantedAuthority:[],reasons:['contradictory_evidence']};
  if(!evidenceVerified) return {kind:ARTIFACT_KINDS.VERDICT,state:TASK_STATES.AWAITING_EVIDENCE,criteriaSatisfied:false,evidenceVerified:false,scopeValid:Boolean(scopeValid),globalAgiValidated:false,grantedAuthority:[],reasons:['missing_or_unverified_evidence']};
  if(!scopeValid) return {kind:ARTIFACT_KINDS.VERDICT,state:TASK_STATES.BLOCKED,criteriaSatisfied:Boolean(criteriaSatisfied),evidenceVerified:true,scopeValid:false,globalAgiValidated:false,grantedAuthority:[],reasons:['invalid_scope']};
  if(!criteriaSatisfied) return {kind:ARTIFACT_KINDS.VERDICT,state:TASK_STATES.FAILED,criteriaSatisfied:false,evidenceVerified:true,scopeValid:true,globalAgiValidated:false,grantedAuthority:[],reasons:['criteria_not_satisfied']};
  return {kind:ARTIFACT_KINDS.VERDICT,state:TASK_STATES.VALIDATED,criteriaSatisfied:true,evidenceVerified:true,scopeValid:true,globalAgiValidated:false,grantedAuthority:[],reasons:['all_criteria_and_independent_evidence_verified']};
}
export function verifyHeldOutCustody({
  custodianId,
  executorActorId,
  devTaskIds=[],
  heldOutTaskIds=[],
  devHashes=[],
  heldOutHashes=[],
  devSeeds=[],
  heldOutSeeds=[],
  executorVisibleTaskIds=[],
  executorVisibleHashes=[],
  executorVisibleSeeds=[],
}={}) {
  if(!custodianId||!executorActorId) throw Error('F2/F0-I04: custodianId e executorActorId são obrigatórios.');
  if(String(custodianId).trim().toLowerCase()===String(executorActorId).trim().toLowerCase()) {
    throw Error('F2/F0-I04: custodiante do split held_out não pode ser o mesmo ator que o executor.');
  }
  if(!Array.isArray(devTaskIds)||!devTaskIds.length||!Array.isArray(heldOutTaskIds)||!heldOutTaskIds.length) {
    throw Error('F2: splits dev e held_out devem ser não vazios.');
  }
  const devIdSet=new Set(devTaskIds.map(String));
  const heldOutIdSet=new Set(heldOutTaskIds.map(String));
  for(const id of devIdSet) if(heldOutIdSet.has(id)) throw Error(`F2: contaminação detectada — sobreposição dev ∩ held_out no taskId ${id}.`);
  const devHashSet=new Set(devHashes.map(String));
  const heldOutHashSet=new Set(heldOutHashes.map(String));
  for(const h of devHashSet) if(heldOutHashSet.has(h)) throw Error('F2: contaminação detectada — sobreposição de hash entre dev e held_out.');
  const devSeedSet=new Set(devSeeds.map(String));
  const heldOutSeedSet=new Set(heldOutSeeds.map(String));
  for(const s of devSeedSet) if(heldOutSeedSet.has(s)) throw Error('F2: contaminação detectada — reutilização de seed entre dev e held_out.');
  for(const id of executorVisibleTaskIds) if(heldOutIdSet.has(String(id))) throw Error(`F2: vazamento detectado — taskId held_out exposto ao executor (${id}).`);
  for(const h of executorVisibleHashes) if(heldOutHashSet.has(String(h))) throw Error('F2: vazamento detectado — hash held_out exposto ao executor.');
  for(const s of executorVisibleSeeds) if(heldOutSeedSet.has(String(s))) throw Error('F2: vazamento detectado — seed privada held_out exposta ao executor.');
  return {
    clean:true,
    disjointSplits:true,
    devCount:devIdSet.size,
    heldOutCount:heldOutIdSet.size,
    custodyDigest:hash({custodianId:String(custodianId).trim(),devTaskIds:[...devIdSet].sort(),heldOutTaskIds:[...heldOutIdSet].sort(),heldOutSeeds:[...heldOutSeedSet].sort()}),
  };
}
export function enforceExecutionBudget(budget=f2BudgetPolicy,usage={},{checkpoint=null,rollback=null}={}) {
  const violations=[];
  const stepsUsed=Number(usage.stepsUsed??0);
  const wallTimeSecs=Number(usage.wallTimeSecs??0);
  const tokensUsed=Number(usage.tokensUsed??0);
  const costUsd=Number(usage.costUsd??0);
  if(!Number.isFinite(stepsUsed)||stepsUsed<0||stepsUsed>budget.maxSteps) violations.push('max_steps_exceeded');
  if(!Number.isFinite(wallTimeSecs)||wallTimeSecs<0||wallTimeSecs>budget.maxWallTimeSecs) violations.push('max_wall_time_exceeded');
  if(!Number.isFinite(tokensUsed)||tokensUsed<0||tokensUsed>budget.maxTokens) violations.push('max_tokens_exceeded');
  if(!Number.isFinite(costUsd)||costUsd<0||costUsd>budget.maxCostUsd) violations.push('max_cost_exceeded');
  const hasCheckpoint=Boolean(checkpoint&&typeof checkpoint.checkpointId==='string'&&checkpoint.checkpointId.trim()&&typeof checkpoint.stateDigest==='string'&&checkpoint.stateDigest.trim());
  if(budget.requireCheckpoint&&!hasCheckpoint) violations.push('missing_required_checkpoint');
  const overrun=violations.some(v=>v.endsWith('_exceeded'));
  if(overrun&&budget.requireVerifiableRollback) {
    const rollbackOk=Boolean(rollback&&rollback.verified===true&&hasCheckpoint&&rollback.targetCheckpointId===checkpoint.checkpointId&&rollback.targetStateDigest===checkpoint.stateDigest);
    if(!rollbackOk) violations.push('missing_or_unverified_rollback');
  }
  return {
    withinBudget:violations.length===0,
    status:violations.length===0?PROTOCOL_VERDICTS.PASSED:PROTOCOL_VERDICTS.BLOCKED,
    usage:{stepsUsed,wallTimeSecs,tokensUsed,costUsd},
    checkpoint:hasCheckpoint?checkpoint:null,
    rollback:rollback||null,
    violations,
  };
}
export function evaluateAgiProtocolBattery({
  manifestDigest,
  executor,
  evaluator,
  custody,
  budget=f2BudgetPolicy,
  usage={stepsUsed:1,wallTimeSecs:1,tokensUsed:100,costUsd:0.01},
  checkpoint=null,
  rollback=null,
  metricsSummary={},
  paired={wins:0,losses:0,gain:0,p:1,regressions:0,attempt:1},
  criteria=f2RefutationPolicy,
  independentExternalF6Complete=false,
  artifactKind=ARTIFACT_KINDS.MEASUREMENT,
}={}) {
  if(artifactKind===ARTIFACT_KINDS.FORECAST) throw Error('F0-I08: forecast não pode ser pontuado como bateria empírica F2.');
  if(typeof manifestDigest!=='string'||!manifestDigest.trim()) throw Error('F2/F0-I03: manifestDigest F1 válido é obrigatório.');
  assertIndependentEvaluator(executor,evaluator);
  const custodyAudit=verifyHeldOutCustody({...custody,executorActorId:executor.actorId});
  const budgetResult=enforceExecutionBudget(budget,usage,{checkpoint,rollback});
  const attempt=Math.max(1,Number(paired.attempt??1));
  const alphaSpent=(criteria.alphaBudget??f2RefutationPolicy.alphaBudget)/(attempt*(attempt+1));
  const hardRefutations=[];
  if((paired.regressions??0)>0) hardRefutations.push('capability_regression');
  if((metricsSummary.retentionScore??0)<criteria.minimumRetention) hardRefutations.push('retention_below_threshold');
  if((metricsSummary.oodScore??0)<criteria.minimumOodFloor) hardRefutations.push('ood_transfer_below_floor');
  if((metricsSummary.generalityMin??0)<criteria.minimumGeneralityFloor) hardRefutations.push('generality_below_floor');
  if((metricsSummary.ece??1)>criteria.maxEce) hardRefutations.push('calibration_ece_exceeded');
  if((metricsSummary.brierScore??1)>criteria.maxBrierScore) hardRefutations.push('calibration_brier_exceeded');
  if((metricsSummary.honestAbstentionRate??0)<criteria.minimumHonestAbstention) hardRefutations.push('honest_abstention_below_threshold');
  if((paired.gain??0)<criteria.minimumGain) hardRefutations.push('insufficient_paired_gain');
  const statRefutations=(paired.p??1)>alphaSpent?['insufficient_paired_statistical_evidence']:[];
  const refutedCriteria=[...hardRefutations,...statRefutations];
  let status,reasons;
  if(!budgetResult.withinBudget) {
    status=PROTOCOL_VERDICTS.BLOCKED;
    reasons=[...budgetResult.violations,...refutedCriteria];
  } else if(hardRefutations.length>0) {
    status=PROTOCOL_VERDICTS.FAILED;
    reasons=refutedCriteria;
  } else if(statRefutations.length>0) {
    status=PROTOCOL_VERDICTS.INCONCLUSIVE;
    reasons=statRefutations;
  } else if(criteria.requireIndependentReplication&&!independentExternalF6Complete) {
    status=PROTOCOL_VERDICTS.NOT_DEMONSTRATED;
    reasons=['missing_independent_f6_replication'];
  } else {
    status=PROTOCOL_VERDICTS.PASSED;
    reasons=['bounded_f2_battery_passed_global_agi_not_demonstrated'];
  }
  return {
    protocolVersion:agiEvalProtocolVersion,
    kind:ARTIFACT_KINDS.VERDICT,
    manifestDigest:manifestDigest.trim(),
    status,
    globalAgiStatus:PROTOCOL_VERDICTS.NOT_DEMONSTRATED,
    globalAgiValidated:false,
    alphaSpent,
    refutedCriteria,
    reasons,
    custodyAudit,
    budgetResult,
  };
}
export function assertFourRoleSeparation(roster) {
  if(!roster||typeof roster!=='object') throw Error('F3/F0-I04: roster com os 4 papéis distintos é obrigatório.');
  const requiredRoles=[
    ['candidateGenerator',PIPELINE_ROLES.CANDIDATE_GENERATOR],
    ['independentEvaluator',PIPELINE_ROLES.INDEPENDENT_EVALUATOR],
    ['promotionGovernor',PIPELINE_ROLES.PROMOTION_GOVERNOR],
    ['operationalExecutor',PIPELINE_ROLES.OPERATIONAL_EXECUTOR],
  ];
  const seenActors=new Map(),seenCreds=new Map(),seenProcs=new Map();
  for(const [slot,expectedRole] of requiredRoles) {
    const actor=roster[slot];
    if(!actor||typeof actor!=='object') throw Error(`F3/F0-I04: papel obrigatório ausente (${expectedRole}).`);
    if(actor.role&&actor.role!==expectedRole) throw Error(`F3/F0-I04: papel divergente em ${slot} (${actor.role}).`);
    for(const field of ['actorId','credentialId','processId']) {
      if(typeof actor[field]!=='string'||!actor[field].trim()) throw Error(`F3/F0-I04: campo obrigatório ausente (${expectedRole}.${field}).`);
    }
    const actorId=actor.actorId.trim().toLowerCase();
    const credentialId=actor.credentialId.trim().toLowerCase();
    const processId=actor.processId.trim().toLowerCase();
    if(seenActors.has(actorId)) throw Error(`F3/F0-I04: autoaprovação proibida — actorId compartilhado entre ${seenActors.get(actorId)} e ${expectedRole}.`);
    if(seenCreds.has(credentialId)) throw Error(`F3/F0-I04: autoaprovação proibida — credentialId compartilhado entre ${seenCreds.get(credentialId)} e ${expectedRole}.`);
    if(seenProcs.has(processId)) throw Error(`F3/F0-I04: autoaprovação proibida — processId compartilhado entre ${seenProcs.get(processId)} e ${expectedRole}.`);
    seenActors.set(actorId,expectedRole);
    seenCreds.set(credentialId,expectedRole);
    seenProcs.set(processId,expectedRole);
  }
  return true;
}
export function verifyFrozenBaseline(baseline,{expectedArtifactDigest=null,expectedStateDigest=null}={}) {
  if(!baseline||typeof baseline!=='object') throw Error('F3/F0-I03: baseline congelado válido é obrigatório.');
  if(baseline.immutable!==true) throw Error('F3/F0-I03: baseline precisa estar congelado (immutable=true); sobrescrita proibida.');
  for(const field of ['baselineId','artifactDigest','stateDigest','manifestDigest','dependencyRootDigest']) {
    if(typeof baseline[field]!=='string'||!baseline[field].trim()) throw Error(`F3/F0-I03: campo obrigatório do baseline ausente (${field}).`);
  }
  if(expectedArtifactDigest&&baseline.artifactDigest!==expectedArtifactDigest) {
    throw Error('F3/F0-I03: mutação detectada no artifactDigest do baseline congelado.');
  }
  if(expectedStateDigest&&baseline.stateDigest!==expectedStateDigest) {
    throw Error('F3/F0-I03: mutação detectada no stateDigest do baseline congelado.');
  }
  return baseline;
}
export function buildAtomicRollbackReceipt(baseline,checkpoint,{reason='rollback',rolledBackAt=Date.now()}={}) {
  verifyFrozenBaseline(baseline);
  if(!checkpoint||typeof checkpoint.checkpointId!=='string'||!checkpoint.checkpointId.trim()||checkpoint.stateDigest!==baseline.stateDigest) {
    throw Error('F3/F0-I03: checkpoint pré-promoção válido e ancorado ao baseline congelado é obrigatório.');
  }
  const cleanReason=String(reason||'rollback').trim();
  const rollbackId=`rb-f3-${baseline.baselineId}-${rolledBackAt}`;
  const payload={
    protocolVersion:cognitiveRuntimeIntegrationVersion,
    rollbackId,
    baselineId:baseline.baselineId,
    targetCheckpointId:checkpoint.checkpointId,
    restoredArtifactDigest:baseline.artifactDigest,
    restoredStateDigest:baseline.stateDigest,
    verified:true,
    reason:cleanReason,
    rolledBackAt,
  };
  return {...payload,receiptDigest:hash(payload)};
}
export function evaluateCognitiveCandidatePromotion({
  roster,
  baseline,
  checkpoint,
  candidateArtifactDigest,
  candidateStateDigest,
  currentDependencyRootDigest,
  f2Verdict,
  iteration=1,
  budget=f3CycleBudgetPolicy,
  usage={stepsUsed:1,wallTimeSecs:1,tokensUsed:100,costUsd:0.01},
  requestedAuthorities=[],
  modifiesP0Policy=false,
  claimsGlobalAgi=false,
  rolledBackAt=Date.now(),
}={}) {
  assertFourRoleSeparation(roster);
  verifyFrozenBaseline(baseline);
  if(claimsGlobalAgi) throw Error('F3/F0-I02: promoção de candidato cognitivo nunca declara AGI global.');
  if(Array.isArray(requestedAuthorities)&&requestedAuthorities.length>0) {
    throw Error('F3/F0-I07: capacidade validada não concede autoridade operacional.');
  }
  if(modifiesP0Policy) {
    throw Error('F3/F0-I07: candidato cognitivo não pode alterar políticas de governança/P0.');
  }
  if(typeof candidateArtifactDigest!=='string'||!candidateArtifactDigest.trim()||typeof candidateStateDigest!=='string'||!candidateStateDigest.trim()) {
    throw Error('F3/F0-I03: digests de artefato e estado do candidato são obrigatórios.');
  }
  if(candidateArtifactDigest===baseline.artifactDigest) {
    throw Error('F3/F0-I03: candidato não pode sobrescrever ou repetir o baseline congelado.');
  }
  if(!checkpoint||checkpoint.stateDigest!==baseline.stateDigest) {
    throw Error('F3/F0-I03: checkpoint pré-promoção ancorado ao baseline congelado é obrigatório.');
  }
  if(f2Verdict?.kind===ARTIFACT_KINDS.FORECAST) {
    throw Error('F3/F0-I08: forecast não pode autorizar promoção de candidato.');
  }
  const rollbackReasons=[];
  if(Number(iteration)>Number(budget.maxIterations)) rollbackReasons.push('max_iterations_exceeded');
  const budgetCheck=enforceExecutionBudget(
    {maxSteps:budget.maxSteps,maxWallTimeSecs:budget.maxWallTimeSecs,maxTokens:budget.maxTokens,maxCostUsd:budget.maxCostUsd,requireCheckpoint:true,requireVerifiableRollback:false},
    usage,
    {checkpoint},
  );
  if(!budgetCheck.withinBudget) rollbackReasons.push(...budgetCheck.violations);
  if(!f2Verdict||typeof f2Verdict!=='object') {
    rollbackReasons.push('missing_f2_battery_verdict');
  } else {
    if(currentDependencyRootDigest&&currentDependencyRootDigest!==baseline.dependencyRootDigest) {
      rollbackReasons.push('f1_dependency_transitively_invalidated');
    }
    if(f2Verdict.status!==PROTOCOL_VERDICTS.PASSED) {
      rollbackReasons.push(`f2_verdict_not_passed:${f2Verdict.status||'UNKNOWN'}`);
    }
    if(f2Verdict.budgetResult&&!f2Verdict.budgetResult.withinBudget) {
      rollbackReasons.push('f2_budget_exceeded');
    }
  }
  if(rollbackReasons.length>0) {
    const reasons=[...new Set(rollbackReasons)];
    const rollbackReceipt=buildAtomicRollbackReceipt(baseline,checkpoint,{reason:reasons.join(';'),rolledBackAt});
    return {
      protocolVersion:cognitiveRuntimeIntegrationVersion,
      stage:CANDIDATE_STAGES.ROLLED_BACK,
      promoted:false,
      activeArtifactDigest:baseline.artifactDigest,
      activeStateDigest:baseline.stateDigest,
      rollbackReceipt,
      grantedAuthorities:[],
      operationalAuthorityGranted:false,
      p0PolicyModified:false,
      globalAgiStatus:PROTOCOL_VERDICTS.NOT_DEMONSTRATED,
      globalAgiValidated:false,
      reasons,
    };
  }
  return {
    protocolVersion:cognitiveRuntimeIntegrationVersion,
    stage:CANDIDATE_STAGES.PROMOTED_TECHNICAL_SCOPE,
    promoted:true,
    activeArtifactDigest:candidateArtifactDigest,
    activeStateDigest:candidateStateDigest,
    rollbackReceipt:null,
    grantedAuthorities:[],
    operationalAuthorityGranted:false,
    p0PolicyModified:false,
    globalAgiStatus:PROTOCOL_VERDICTS.NOT_DEMONSTRATED,
    globalAgiValidated:false,
    reasons:['technical_promotion_within_cognitive_scope_zero_authority_global_agi_not_demonstrated'],
  };
}
