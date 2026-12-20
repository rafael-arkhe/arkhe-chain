export const MAX_FRAME = 65536;
const isObject=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const text=(v,max=128)=>typeof v==='string'&&v.length>0&&v.length<=max;
const count=v=>Number.isSafeInteger(v)&&v>=0;
const ratio=v=>typeof v==='number'&&Number.isFinite(v)&&v>=0&&v<=1;
const COUNTS=new Set(['cycle','cycle_count','prompt_version','execution_attestations','identity_ttl','evidence_count','evidence_verified','evidence_pending','evidence_rejected','wer_count','mmr_leaves']);
const RATIOS=new Set(['phiInterop','phi','rTeam','r_dsa','confidence','phi_confidence','identity_confidence','multiplicity_ambiguity','multiplicity_discrepancy','multiplicity_rashomon_capacity']);
const BOOLS=new Set(['wer_linked','safety_approved','identity_verified','deadman_active','multiplicity_passed']);
const TEXTS=new Set(['route','safety_reason','orchestrator_status','threat_level','biometric_status','contingency_status','gate_reason','mmr_profile']);
const HASHES=new Set(['mmr_root','wer_last_hash']);
const MAX_ADAPTATION_LATENCY_MS = 3600000;
const nonEmptyId = (v, max = 128) => text(v, max) && v.trim().length > 0;
export function validGoalShiftMarker(value) {
  if (!isObject(value) || !boundedValue(value)) return false;
  if (!count(value.timestampMs)) return false;
  if (!nonEmptyId(value.previousGoalId, 128) || !nonEmptyId(value.nextGoalId, 128)) return false;
  if (value.previousGoalId.trim() === value.nextGoalId.trim()) return false;
  if (typeof value.adaptationLatencyMs !== 'number' || !Number.isFinite(value.adaptationLatencyMs) || value.adaptationLatencyMs < 0 || value.adaptationLatencyMs > MAX_ADAPTATION_LATENCY_MS) return false;
  if (typeof value.stabilized !== 'boolean') return false;
  return true;
}
export function parseGoalShiftMarker(raw) {
  if (!validGoalShiftMarker(raw)) return null;
  return Object.freeze({
    timestampMs: raw.timestampMs,
    previousGoalId: raw.previousGoalId.trim(),
    nextGoalId: raw.nextGoalId.trim(),
    adaptationLatencyMs: raw.adaptationLatencyMs,
    stabilized: raw.stabilized,
  });
}
export const GoalShiftTimelineMarker = Object.freeze({
  schema: 'GoalShiftTimelineMarker',
  fields: Object.freeze(['timestampMs', 'previousGoalId', 'nextGoalId', 'adaptationLatencyMs', 'stabilized']),
  validate: validGoalShiftMarker,
  parse: parseGoalShiftMarker,
});
export function extractGoalShiftMarker(frameOrRaw) {
  let frame = frameOrRaw;
  if (typeof frameOrRaw === 'string') {
    try {
      frame = parseFrame(frameOrRaw);
    } catch {
      return null;
    }
  }
  if (!isObject(frame)) return null;
  if (frame.type === 'goal_shift') return parseGoalShiftMarker(frame.data);
  if (frame.type === 'signal' && isObject(frame.data) && frame.data.metric === 'goal_shift') {
    return parseGoalShiftMarker(frame.data.value);
  }
  return null;
}
export const OOD_RECOVERY_STATUS=Object.freeze({
  NO_EVIDENCE:'SEM_EVIDENCIA_OOD',
  HEALTHY:'ESTAVEL_OOD',
  DEGRADED:'DEGRADADO_OOD',
  CRITICAL:'CRITICO_OOD',
});
const OOD_STATUS_VALUES=new Set(Object.values(OOD_RECOVERY_STATUS));
const OOD_ALLOWED_KEYS=new Set(['nominalSuccessRate','oodEpisodes','oodRecovered','oodRecoveryRate','status']);
function deriveOodStatus(oodEpisodes,oodRecoveryRate) {
  if(oodEpisodes===0||oodRecoveryRate===null)return OOD_RECOVERY_STATUS.NO_EVIDENCE;
  if(oodRecoveryRate>=0.8)return OOD_RECOVERY_STATUS.HEALTHY;
  if(oodRecoveryRate>=0.5)return OOD_RECOVERY_STATUS.DEGRADED;
  return OOD_RECOVERY_STATUS.CRITICAL;
}
export function validOodRecoveryMetric(value) {
  if(value===null||value===undefined)return true;
  if(!isObject(value))return false;
  for(const k of Object.keys(value))if(!OOD_ALLOWED_KEYS.has(k))return false;
  if(value.nominalSuccessRate!==undefined&&value.nominalSuccessRate!==null&&!ratio(value.nominalSuccessRate))return false;
  const hasEpisodes=value.oodEpisodes!==undefined&&value.oodEpisodes!==null;
  const hasRecovered=value.oodRecovered!==undefined&&value.oodRecovered!==null;
  if(hasEpisodes&&!count(value.oodEpisodes))return false;
  if(hasRecovered&&!count(value.oodRecovered))return false;
  const episodes=hasEpisodes?value.oodEpisodes:0;
  const recovered=hasRecovered?value.oodRecovered:0;
  if(recovered>episodes)return false;
  if(episodes===0) {
    if(value.oodRecoveryRate!==undefined&&value.oodRecoveryRate!==null)return false;
    if(value.status!==undefined&&value.status!==null&&value.status!==OOD_RECOVERY_STATUS.NO_EVIDENCE)return false;
    return true;
  }
  const derivedRate=recovered/episodes;
  if(value.oodRecoveryRate!==undefined&&value.oodRecoveryRate!==null) {
    if(!ratio(value.oodRecoveryRate)||Math.abs(value.oodRecoveryRate-derivedRate)>1e-6)return false;
  }
  if(value.status!==undefined&&value.status!==null) {
    if(!OOD_STATUS_VALUES.has(value.status)||value.status===OOD_RECOVERY_STATUS.NO_EVIDENCE)return false;
  }
  return true;
}
export function normalizeOodRecoveryMetric(value) {
  if(!isObject(value)) {
    return {
      nominalSuccessRate:null,
      oodEpisodes:0,
      oodRecovered:0,
      oodRecoveryRate:null,
      status:OOD_RECOVERY_STATUS.NO_EVIDENCE,
    };
  }
  const nominalSuccessRate=ratio(value.nominalSuccessRate)?value.nominalSuccessRate:null;
  const oodEpisodes=count(value.oodEpisodes)?value.oodEpisodes:0;
  const oodRecovered=count(value.oodRecovered)&&value.oodRecovered<=oodEpisodes?value.oodRecovered:0;
  if(oodEpisodes===0) {
    return {
      nominalSuccessRate,
      oodEpisodes:0,
      oodRecovered:0,
      oodRecoveryRate:null,
      status:OOD_RECOVERY_STATUS.NO_EVIDENCE,
    };
  }
  const oodRecoveryRate=oodRecovered/oodEpisodes;
  const status=OOD_STATUS_VALUES.has(value.status)&&value.status!==OOD_RECOVERY_STATUS.NO_EVIDENCE
    ?value.status
    :deriveOodStatus(oodEpisodes,oodRecoveryRate);
  return {
    nominalSuccessRate,
    oodEpisodes,
    oodRecovered,
    oodRecoveryRate,
    status,
  };
}
function normalizeSignal(signal) {
  if(!isObject(signal))return signal;
  if(signal.metric==='ood_recovery'||signal.metric==='oodRecovery') {
    signal.value=normalizeOodRecoveryMetric(signal.value);
  } else if(signal.metric==='cycle_stats'&&isObject(signal.value)) {
    if(Object.prototype.hasOwnProperty.call(signal.value,'ood_recovery')) {
      signal.value.ood_recovery=normalizeOodRecoveryMetric(signal.value.ood_recovery);
    }
    if(Object.prototype.hasOwnProperty.call(signal.value,'oodRecovery')) {
      signal.value.oodRecovery=normalizeOodRecoveryMetric(signal.value.oodRecovery);
    }
  }
  return signal;
}
export const DEFAULT_MAX_METRIC_DIVERGENCE = 0.02;
const finiteNumber=v=>typeof v==='number'&&Number.isFinite(v);
const nonNegativeNumber=v=>finiteNumber(v)&&v>=0;
function normalizeSeedsMap(seeds) {
  const out = new Map();
  if (Array.isArray(seeds)) {
    for (const entry of seeds) {
      if (!isObject(entry)) continue;
      const seedId = entry.seed ?? entry.id;
      if ((typeof seedId !== 'string' && typeof seedId !== 'number') || String(seedId).trim() === '') continue;
      const key = String(seedId).trim();
      const metric = text(entry.metric, 64) ? entry.metric : 'phiInterop';
      const value = finiteNumber(entry.value) ? entry.value : null;
      out.set(key, { seed: key, metric, value });
    }
  } else if (isObject(seeds)) {
    for (const [rawKey, entry] of Object.entries(seeds)) {
      if (['__proto__', 'prototype', 'constructor'].includes(rawKey)) continue;
      const key = String(rawKey).trim();
      if (!key) continue;
      if (finiteNumber(entry)) {
        out.set(key, { seed: key, metric: 'phiInterop', value: entry });
      } else if (isObject(entry)) {
        const metric = text(entry.metric, 64) ? entry.metric : 'phiInterop';
        const value = finiteNumber(entry.value) ? entry.value : null;
        out.set(key, { seed: key, metric, value });
      }
    }
  }
  return out;
}
function normalizeReplicationRun(run) {
  if (!isObject(run)) return null;
  const seedsMap = normalizeSeedsMap(run.seeds);
  const nonCoiDeclaration = isObject(run.nonCoiDeclaration)
    ? {
        attested: run.nonCoiDeclaration.attested === true,
        verified: run.nonCoiDeclaration.verified === true,
        signer: text(run.nonCoiDeclaration.signer, 128) ? run.nonCoiDeclaration.signer : null,
        statement: text(run.nonCoiDeclaration.statement, 512) ? run.nonCoiDeclaration.statement : null,
        digest: text(run.nonCoiDeclaration.digest, 128) ? run.nonCoiDeclaration.digest : null,
      }
    : null;
  return {
    runId: text(run.runId, 128) ? run.runId : 'sem-id',
    source: text(run.source, 128) ? run.source : 'desconhecida',
    evaluator: text(run.evaluator, 128) ? run.evaluator : null,
    totalCostUsd: nonNegativeNumber(run.totalCostUsd) ? run.totalCostUsd : null,
    computeTimeMs: nonNegativeNumber(run.computeTimeMs) ? run.computeTimeMs : null,
    seeds: Array.from(seedsMap.values()),
    nonCoiDeclaration,
  };
}
function computeSeedDivergences(originalRun, independentRun, maxMetricDivergence, explicitDivergences) {
  if (Array.isArray(explicitDivergences)) {
    return explicitDivergences
      .filter(isObject)
      .map((item) => {
        const seed = (typeof item.seed === 'string' || typeof item.seed === 'number') ? String(item.seed) : 'desconhecida';
        const metric = text(item.metric, 64) ? item.metric : 'phiInterop';
        const originalValue = finiteNumber(item.originalValue) ? item.originalValue : null;
        const independentValue = finiteNumber(item.independentValue) ? item.independentValue : null;
        const divergence = finiteNumber(item.divergence)
          ? Math.abs(item.divergence)
          : (originalValue !== null && independentValue !== null ? Math.abs(independentValue - originalValue) : null);
        const exceedsPolicy = divergence === null || divergence > maxMetricDivergence;
        return { seed, metric, originalValue, independentValue, divergence, exceedsPolicy };
      });
  }
  if (!originalRun && !independentRun) return [];
  const origMap = normalizeSeedsMap(originalRun?.seeds);
  const indMap = normalizeSeedsMap(independentRun?.seeds);
  const allSeeds = Array.from(new Set([...origMap.keys(), ...indMap.keys()]));
  return allSeeds.map((seed) => {
    const o = origMap.get(seed) || null;
    const ind = indMap.get(seed) || null;
    const metric = ind?.metric || o?.metric || 'phiInterop';
    const originalValue = o && finiteNumber(o.value) ? o.value : null;
    const independentValue = ind && finiteNumber(ind.value) ? ind.value : null;
    const divergence = originalValue !== null && independentValue !== null
      ? Math.abs(independentValue - originalValue)
      : null;
    const exceedsPolicy = divergence === null || divergence > maxMetricDivergence;
    return { seed, metric, originalValue, independentValue, divergence, exceedsPolicy };
  });
}
function computeCostDelta(originalRun, independentRun, explicitCostDelta) {
  if (isObject(explicitCostDelta)) {
    const originalCostUsd = nonNegativeNumber(explicitCostDelta.originalCostUsd) ? explicitCostDelta.originalCostUsd : (originalRun?.totalCostUsd ?? null);
    const independentCostUsd = nonNegativeNumber(explicitCostDelta.independentCostUsd) ? explicitCostDelta.independentCostUsd : (independentRun?.totalCostUsd ?? null);
    const deltaUsd = finiteNumber(explicitCostDelta.deltaUsd)
      ? explicitCostDelta.deltaUsd
      : (originalCostUsd !== null && independentCostUsd !== null ? independentCostUsd - originalCostUsd : null);
    const deltaRatio = finiteNumber(explicitCostDelta.deltaRatio)
      ? explicitCostDelta.deltaRatio
      : (originalCostUsd !== null && originalCostUsd > 0 && deltaUsd !== null ? deltaUsd / originalCostUsd : null);
    const originalComputeMs = nonNegativeNumber(explicitCostDelta.originalComputeMs) ? explicitCostDelta.originalComputeMs : (originalRun?.computeTimeMs ?? null);
    const independentComputeMs = nonNegativeNumber(explicitCostDelta.independentComputeMs) ? explicitCostDelta.independentComputeMs : (independentRun?.computeTimeMs ?? null);
    const deltaComputeMs = finiteNumber(explicitCostDelta.deltaComputeMs)
      ? explicitCostDelta.deltaComputeMs
      : (originalComputeMs !== null && independentComputeMs !== null ? independentComputeMs - originalComputeMs : null);
    return { originalCostUsd, independentCostUsd, deltaUsd, deltaRatio, originalComputeMs, independentComputeMs, deltaComputeMs };
  }
  const originalCostUsd = originalRun?.totalCostUsd ?? null;
  const independentCostUsd = independentRun?.totalCostUsd ?? null;
  const deltaUsd = finiteNumber(explicitCostDelta)
    ? explicitCostDelta
    : (originalCostUsd !== null && independentCostUsd !== null ? independentCostUsd - originalCostUsd : null);
  const deltaRatio = originalCostUsd !== null && originalCostUsd > 0 && deltaUsd !== null ? deltaUsd / originalCostUsd : null;
  const originalComputeMs = originalRun?.computeTimeMs ?? null;
  const independentComputeMs = independentRun?.computeTimeMs ?? null;
  const deltaComputeMs = originalComputeMs !== null && independentComputeMs !== null ? independentComputeMs - originalComputeMs : null;
  return { originalCostUsd, independentCostUsd, deltaUsd, deltaRatio, originalComputeMs, independentComputeMs, deltaComputeMs };
}
function resolveNonCoiState(originalRun, independentRun, explicitAttested) {
  if (!independentRun) {
    return { nonCoiAttested: false, nonCoiStatus: 'MISSING', nonCoiReason: 'no_independent_run' };
  }
  if (
    originalRun?.evaluator &&
    independentRun.evaluator &&
    originalRun.evaluator.trim().toLowerCase() === independentRun.evaluator.trim().toLowerCase()
  ) {
    return { nonCoiAttested: false, nonCoiStatus: 'UNVERIFIED', nonCoiReason: 'circular_evaluator' };
  }
  const decl = independentRun.nonCoiDeclaration;
  if (decl) {
    if (decl.attested === true && decl.verified === true) {
      return { nonCoiAttested: true, nonCoiStatus: 'VERIFIED', nonCoiReason: 'verified_declaration' };
    }
    return { nonCoiAttested: false, nonCoiStatus: 'UNVERIFIED', nonCoiReason: 'unverified_declaration' };
  }
  if (explicitAttested === true) {
    return { nonCoiAttested: true, nonCoiStatus: 'VERIFIED', nonCoiReason: 'explicit_verified' };
  }
  return { nonCoiAttested: false, nonCoiStatus: 'MISSING', nonCoiReason: 'missing_declaration' };
}
export class ReplicationDiffPanelState {
  constructor(input = {}) {
    const cfg = isObject(input) ? input : {};
    this.maxMetricDivergence = nonNegativeNumber(cfg.maxMetricDivergence)
      ? cfg.maxMetricDivergence
      : DEFAULT_MAX_METRIC_DIVERGENCE;
    this.originalRun = normalizeReplicationRun(cfg.originalRun);
    this.independentRun = normalizeReplicationRun(cfg.independentRun);
    this.seedDivergences = computeSeedDivergences(
      this.originalRun,
      this.independentRun,
      this.maxMetricDivergence,
      cfg.seedDivergences,
    );
    this.costDelta = computeCostDelta(this.originalRun, this.independentRun, cfg.costDelta);
    const coi = resolveNonCoiState(this.originalRun, this.independentRun, cfg.nonCoiAttested);
    this.nonCoiAttested = coi.nonCoiAttested;
    this.nonCoiStatus = coi.nonCoiStatus;
    this.nonCoiReason = coi.nonCoiReason;
  }

  static fromRuns(originalRun, independentRun, options = {}) {
    const opts = isObject(options) ? options : {};
    return new ReplicationDiffPanelState({
      ...opts,
      originalRun,
      independentRun,
    });
  }

  get exceedingSeeds() {
    return this.seedDivergences.filter((entry) => entry.exceedsPolicy);
  }

  get hasPolicyViolation() {
    return this.exceedingSeeds.length > 0;
  }

  toJSON() {
    return {
      originalRun: this.originalRun,
      independentRun: this.independentRun,
      seedDivergences: this.seedDivergences,
      costDelta: this.costDelta,
      nonCoiAttested: this.nonCoiAttested,
      nonCoiStatus: this.nonCoiStatus,
      nonCoiReason: this.nonCoiReason,
      maxMetricDivergence: this.maxMetricDivergence,
      hasPolicyViolation: this.hasPolicyViolation,
    };
  }
}
function validReplicationRunPayload(run) {
  if (!isObject(run)) return false;
  if (run.runId !== undefined && !text(run.runId, 128)) return false;
  if (run.source !== undefined && !text(run.source, 128)) return false;
  if (run.evaluator !== undefined && !text(run.evaluator, 128)) return false;
  if (run.totalCostUsd !== undefined && !nonNegativeNumber(run.totalCostUsd)) return false;
  if (run.computeTimeMs !== undefined && !nonNegativeNumber(run.computeTimeMs)) return false;
  if (run.nonCoiDeclaration !== undefined && run.nonCoiDeclaration !== null) {
    if (!isObject(run.nonCoiDeclaration)) return false;
    if (run.nonCoiDeclaration.attested !== undefined && typeof run.nonCoiDeclaration.attested !== 'boolean') return false;
    if (run.nonCoiDeclaration.verified !== undefined && typeof run.nonCoiDeclaration.verified !== 'boolean') return false;
    if (run.nonCoiDeclaration.signer !== undefined && !text(run.nonCoiDeclaration.signer, 128)) return false;
    if (run.nonCoiDeclaration.statement !== undefined && !text(run.nonCoiDeclaration.statement, 512)) return false;
  }
  return true;
}
function validReplicationDiffPayload(value) {
  if (!isObject(value)) return false;
  if (value.originalRun !== undefined && value.originalRun !== null && !validReplicationRunPayload(value.originalRun)) return false;
  if (value.independentRun !== undefined && value.independentRun !== null && !validReplicationRunPayload(value.independentRun)) return false;
  if (value.maxMetricDivergence !== undefined && !nonNegativeNumber(value.maxMetricDivergence)) return false;
  if (value.nonCoiAttested !== undefined && typeof value.nonCoiAttested !== 'boolean') return false;
  if (value.seedDivergences !== undefined && !Array.isArray(value.seedDivergences)) return false;
  return true;
}
export function boundedValue(v,depth=0,budget={nodes:0}) {
  if(++budget.nodes>512||depth>6)return false;
  if(v===null||typeof v==='boolean')return true;
  if(typeof v==='number')return Number.isFinite(v);
  if(typeof v==='string')return v.length<=4096;
  if(Array.isArray(v))return v.length<=100&&v.every(x=>boundedValue(x,depth+1,budget));
  if(!isObject(v))return false;
  const entries=Object.entries(v);return entries.length<=64&&entries.every(([k,x])=>!['__proto__','prototype','constructor'].includes(k)&&k.length<=128&&boundedValue(x,depth+1,budget));
}
export function validMetric(metric,value) {
  if(metric==='r2')return typeof value==='number'&&Number.isFinite(value)&&value<=1;
  if(metric==='ood_recovery'||metric==='oodRecovery')return validOodRecoveryMetric(value);
  if(metric==='multiplicity_attestation')return isObject(value)&&['ambiguity','discrepancy','rashomon_capacity'].every(k=>value[k]===undefined||ratio(value[k]))&&(value.passed===undefined||typeof value.passed==='boolean');
  if(metric==='identity_attestation')return isObject(value)&&(value.confidence===undefined||ratio(value.confidence))&&['passed','tpm_signature_verified'].every(k=>value[k]===undefined||typeof value[k]==='boolean')&&(value.tpm_signature===undefined||text(value.tpm_signature,4096))&&(value.tpm_anchor===undefined||(isObject(value.tpm_anchor)&&typeof value.tpm_anchor.available==='boolean'&&(value.tpm_anchor.fingerprint===undefined||text(value.tpm_anchor.fingerprint))));
  if(TEXTS.has(metric))return text(value,512);
  if(metric==='execution_attestation')return isObject(value)&&(!value.id||text(value.id))&&(value.policy_compliant===undefined||typeof value.policy_compliant==='boolean');
  if(COUNTS.has(metric))return count(value);
  if(RATIOS.has(metric))return ratio(value);
  if(BOOLS.has(metric))return typeof value==='boolean';
  if(HASHES.has(metric))return typeof value==='string'&&/^[a-fA-F0-9]{64}$/.test(value);
  if(metric==='latency_ms')return typeof value==='number'&&Number.isFinite(value)&&value>=0&&value<=3600000;
  if(metric==='gate_status')return ['UNKNOWN','FAIL_CLOSED','REJECTED','ALLOWED','DENIED','OPEN','CLOSED','VERIFIED'].includes(value);
  if(metric==='goal_shift')return validGoalShiftMarker(value);
  if(metric==='cycle_stats')return isObject(value)&&Object.entries(value).every(([k,v])=>v===null||validMetric(k,v));
  if(metric==='replication_diff')return validReplicationDiffPayload(value);
  if(metric==='replication_run')return validReplicationRunPayload(value);
  return boundedValue(value);
}
export function validSignal(s) {
  return isObject(s)&&text(s.topic)&&/^\/[a-zA-Z0-9_/-]+$/.test(s.topic)&&text(s.metric)&&(!s.source||text(s.source))&&boundedValue(s.value)&&validMetric(s.metric,s.value)&&(!s.timestamp||(text(s.timestamp)&&Number.isFinite(Date.parse(s.timestamp))));
}
const FRAME_ERRORS = {
  frame_too_large: { key: 'chladni.runtime.err_frame_too_large', fallback: 'Quadro WebSocket excede o tamanho máximo ou não é texto.' },
  invalid_message_shape: { key: 'chladni.runtime.err_invalid_message_shape', fallback: 'Formato de mensagem WebSocket inválido.' },
  invalid_message_type: { key: 'chladni.runtime.err_invalid_message_type', fallback: 'Tipo de mensagem WebSocket inválido.' },
  invalid_signal: { key: 'chladni.runtime.err_invalid_signal', fallback: 'Sinal de telemetria inválido.' },
  invalid_history: { key: 'chladni.runtime.err_invalid_history', fallback: 'Histórico de sinais inválido.' },
  invalid_status: { key: 'chladni.runtime.err_invalid_status', fallback: 'Payload de status do barramento inválido.' },
  invalid_goal_shift: { key: 'chladni.runtime.err_invalid_goal_shift', fallback: 'Marcador de realinhamento de objetivo inválido.' },
  unsupported_frame: { key: 'chladni.runtime.err_unsupported_frame', fallback: 'Tipo de quadro WebSocket não suportado.' },
  invalid_json: { key: 'chladni.runtime.err_invalid_json', fallback: 'JSON inválido na mensagem WebSocket.' },
};
const BUS_ERROR_MAP = new Map([
  ['Invalid message', { key: 'chladni.runtime.err_invalid_message', fallback: 'Mensagem inválida enviada ao barramento.' }],
  ['Mensagem inválida.', { key: 'chladni.runtime.err_invalid_message', fallback: 'Mensagem inválida enviada ao barramento.' }],
  ['Mensagem inválida enviada ao barramento.', { key: 'chladni.runtime.err_invalid_message', fallback: 'Mensagem inválida enviada ao barramento.' }],
  ['Unknown action', { key: 'chladni.runtime.err_unknown_action', fallback: 'Ação desconhecida no barramento.' }],
  ['Ação desconhecida.', { key: 'chladni.runtime.err_unknown_action', fallback: 'Ação desconhecida no barramento.' }],
  ['Ação desconhecida no barramento.', { key: 'chladni.runtime.err_unknown_action', fallback: 'Ação desconhecida no barramento.' }],
  ['Invalid topic', { key: 'chladni.runtime.err_invalid_topic', fallback: 'Tópico inválido.' }],
  ['Tópico inválido.', { key: 'chladni.runtime.err_invalid_topic', fallback: 'Tópico inválido.' }],
  ['History limit must be 1..100', { key: 'chladni.runtime.err_invalid_history_limit', fallback: 'O limite de histórico deve estar entre 1 e 100.' }],
  ['O limite de histórico deve estar entre 1 e 100.', { key: 'chladni.runtime.err_invalid_history_limit', fallback: 'O limite de histórico deve estar entre 1 e 100.' }],
  ['Invalid signal', { key: 'chladni.runtime.err_invalid_signal', fallback: 'Sinal de telemetria inválido.' }],
  ['Sinal inválido.', { key: 'chladni.runtime.err_invalid_signal', fallback: 'Sinal de telemetria inválido.' }],
  ['Sinal de telemetria inválido.', { key: 'chladni.runtime.err_invalid_signal', fallback: 'Sinal de telemetria inválido.' }],
  ['Invalid timestamp', { key: 'chladni.runtime.err_invalid_timestamp', fallback: 'Timestamp do sinal inválido.' }],
  ['Timestamp inválido.', { key: 'chladni.runtime.err_invalid_timestamp', fallback: 'Timestamp do sinal inválido.' }],
  ['Timestamp do sinal inválido.', { key: 'chladni.runtime.err_invalid_timestamp', fallback: 'Timestamp do sinal inválido.' }],
  ['Unknown operational command', { key: 'chladni.runtime.err_unknown_command', fallback: 'Comando operacional desconhecido.' }],
  ['Comando operacional desconhecido.', { key: 'chladni.runtime.err_unknown_command', fallback: 'Comando operacional desconhecido.' }],
  ['Cycle count must be 1..10', { key: 'chladni.runtime.err_invalid_cycle_count', fallback: 'A contagem de ciclos deve estar entre 1 e 10.' }],
  ['A contagem de ciclos deve estar entre 1 e 10.', { key: 'chladni.runtime.err_invalid_cycle_count', fallback: 'A contagem de ciclos deve estar entre 1 e 10.' }],
  ['Topic limit reached', { key: 'chladni.runtime.err_topic_limit', fallback: 'Limite máximo de tópicos atingido.' }],
  ['Limite máximo de tópicos atingido.', { key: 'chladni.runtime.err_topic_limit', fallback: 'Limite máximo de tópicos atingido.' }],
  ['Subscription limit reached', { key: 'chladni.runtime.err_subscription_limit', fallback: 'Limite máximo de inscrições atingido.' }],
  ['Limite máximo de inscrições atingido.', { key: 'chladni.runtime.err_subscription_limit', fallback: 'Limite máximo de inscrições atingido.' }],
  ['JSON inválido na mensagem WebSocket.', { key: 'chladni.runtime.err_invalid_json', fallback: 'JSON inválido na mensagem WebSocket.' }],
]);
function frameError(code) {
  const entry = FRAME_ERRORS[code] || FRAME_ERRORS.invalid_message_shape;
  const err = new Error(entry.fallback);
  err.code = code;
  return err;
}
export function localizeFrameError(error, lookup) {
  const resolve = (key, fallback, params) => (typeof lookup === 'function' ? lookup(key, params) : null) || fallback;
  if (error instanceof SyntaxError) return resolve(FRAME_ERRORS.invalid_json.key, FRAME_ERRORS.invalid_json.fallback);
  const code = error && typeof error === 'object' ? error.code : null;
  if (code && Object.prototype.hasOwnProperty.call(FRAME_ERRORS, code)) {
    const entry = FRAME_ERRORS[code];
    return resolve(entry.key, entry.fallback);
  }
  return resolve(FRAME_ERRORS.invalid_message_shape.key, FRAME_ERRORS.invalid_message_shape.fallback);
}
export function localizeBusError(rawMessage, lookup) {
  const resolve = (key, fallback, params) => (typeof lookup === 'function' ? lookup(key, params) : null) || fallback;
  if (typeof rawMessage !== 'string' || !rawMessage.trim()) {
    return resolve('chladni.runtime.err_ws_generic', 'Erro retornado pelo barramento Telegraph.');
  }
  const trimmed = rawMessage.trim();
  const known = BUS_ERROR_MAP.get(trimmed);
  if (known) return resolve(known.key, known.fallback);
  const unknownAction = /^(?:Unknown action|Ação desconhecida):\s*(.+)$/.exec(trimmed);
  if (unknownAction) {
    const action = unknownAction[1].trim();
    return resolve('chladni.runtime.err_unknown_action_detail', `Ação desconhecida no barramento: ${action}.`, { action });
  }
  return resolve('chladni.runtime.err_ws_generic', 'Erro retornado pelo barramento Telegraph.');
}
export function parseFrame(raw) {
  if(typeof raw!=='string'||raw.length>MAX_FRAME||new TextEncoder().encode(raw).byteLength>MAX_FRAME)throw frameError('frame_too_large');
  const m=JSON.parse(raw);
  if(!isObject(m)||!boundedValue(m))throw frameError('invalid_message_shape');
  if(text(m.error,512))return {type:'error',message:m.error};
  if(!text(m.type,32))throw frameError('invalid_message_type');
  if(m.type==='signal'){if(!validSignal(m.data))throw frameError('invalid_signal');normalizeSignal(m.data);}
  if(m.type==='history'){if(!Array.isArray(m.signals)||m.signals.length>100||!m.signals.every(validSignal))throw frameError('invalid_history');m.signals.forEach(normalizeSignal);}
  if(m.type==='status'){if(!Array.isArray(m.topics)||m.topics.length>100||m.topics.some(t=>!isObject(t)||!text(t.topic)||!count(t.subscribers)||!count(t.signalCount)||(t.lastSignal!==null&&t.lastSignal!==undefined&&!validSignal(t.lastSignal)))||typeof m.chainValid!=='boolean')throw frameError('invalid_status');m.topics.forEach(t=>{if(t.lastSignal)normalizeSignal(t.lastSignal);});}
  if(m.type==='goal_shift'&&!validGoalShiftMarker(m.data))throw frameError('invalid_goal_shift');
  if(!['signal','history','status','subscribed','unsubscribed','goal_shift'].includes(m.type))throw frameError('unsupported_frame');
  return m;
}
export function reconnectDelay(attempt,random=Math.random()) {return Math.min(30000,1000*2**Math.min(10,Math.max(0,attempt-1)))*(0.8+0.2*Math.max(0,Math.min(1,random)));}
export const STREAM_STATES = Object.freeze({
  CONNECTED: 'connected',
  STALE: 'stale',
  RECONNECTING: 'reconnecting',
  DISCONNECTED_DEGRADED: 'disconnected_degraded',
});
export const DEFAULT_STALE_THRESHOLD_MS = 20000;
export const DEFAULT_STABLE_WINDOW_MS = 10000;

function freezeFrameMeta(frame) {
  if (!frame || typeof frame !== 'object') return null;
  const receivedAt = Number.isFinite(frame.receivedAt) ? frame.receivedAt : 0;
  if (receivedAt <= 0) return null;
  return Object.freeze({
    receivedAt,
    frameType: typeof frame.frameType === 'string' && frame.frameType ? frame.frameType : 'unknown',
    topic: typeof frame.topic === 'string' && frame.topic ? frame.topic : null,
    metric: typeof frame.metric === 'string' && frame.metric ? frame.metric : null,
    timestamp: typeof frame.timestamp === 'string' && frame.timestamp ? frame.timestamp : null,
  });
}

function normalizeSnapshot(snapshot) {
  return Object.freeze({
    state: snapshot.state,
    socketOpen: Boolean(snapshot.socketOpen),
    awaitingVerification: Boolean(snapshot.awaitingVerification),
    intentionalClose: Boolean(snapshot.intentionalClose),
    reconnectAttempts: Number.isSafeInteger(snapshot.reconnectAttempts) && snapshot.reconnectAttempts >= 0 ? snapshot.reconnectAttempts : 0,
    nextRetryDelayMs: Number.isFinite(snapshot.nextRetryDelayMs) && snapshot.nextRetryDelayMs >= 0 ? snapshot.nextRetryDelayMs : null,
    connectedAt: Number.isFinite(snapshot.connectedAt) && snapshot.connectedAt >= 0 ? snapshot.connectedAt : 0,
    degradedSince: Number.isFinite(snapshot.degradedSince) && snapshot.degradedSince > 0 ? snapshot.degradedSince : null,
    closeCode: Number.isSafeInteger(snapshot.closeCode) ? snapshot.closeCode : null,
    reason: typeof snapshot.reason === 'string' && snapshot.reason ? snapshot.reason : null,
    staleThresholdMs: Number.isFinite(snapshot.staleThresholdMs) && snapshot.staleThresholdMs > 0 ? snapshot.staleThresholdMs : DEFAULT_STALE_THRESHOLD_MS,
    stableWindowMs: Number.isFinite(snapshot.stableWindowMs) && snapshot.stableWindowMs >= 0 ? snapshot.stableWindowMs : DEFAULT_STABLE_WINDOW_MS,
    lastValidFrame: freezeFrameMeta(snapshot.lastValidFrame),
  });
}

export class StreamConnectionStateMachine {
  static STATES = STREAM_STATES;

  static createInitialState(options = {}) {
    const staleThresholdMs = Number.isFinite(options.staleThresholdMs) && options.staleThresholdMs > 0
      ? options.staleThresholdMs
      : DEFAULT_STALE_THRESHOLD_MS;
    const stableWindowMs = Number.isFinite(options.stableWindowMs) && options.stableWindowMs >= 0
      ? options.stableWindowMs
      : DEFAULT_STABLE_WINDOW_MS;
    const initialNow = Number.isFinite(options.now) && options.now > 0 ? options.now : null;
    return normalizeSnapshot({
      state: STREAM_STATES.DISCONNECTED_DEGRADED,
      socketOpen: false,
      awaitingVerification: false,
      intentionalClose: false,
      reconnectAttempts: 0,
      nextRetryDelayMs: null,
      connectedAt: 0,
      degradedSince: initialNow,
      closeCode: null,
      reason: 'initial_disconnected',
      staleThresholdMs,
      stableWindowMs,
      lastValidFrame: null,
    });
  }

  static isDegraded(snapshot) {
    return !snapshot || snapshot.state !== STREAM_STATES.CONNECTED;
  }

  static isStale(snapshot) {
    return !snapshot || snapshot.state !== STREAM_STATES.CONNECTED;
  }

  static canMutate(snapshot) {
    return Boolean(
      snapshot
      && snapshot.state === STREAM_STATES.CONNECTED
      && snapshot.socketOpen === true
      && snapshot.awaitingVerification === false
    );
  }

  static transition(snapshot, event) {
    const current = snapshot && typeof snapshot === 'object'
      ? normalizeSnapshot(snapshot)
      : StreamConnectionStateMachine.createInitialState();
    if (!event || typeof event !== 'object' || typeof event.type !== 'string') {
      return current;
    }
    const now = Number.isFinite(event.now) && event.now > 0 ? event.now : Date.now();

    switch (event.type) {
      case 'CONNECT_START': {
        if (current.intentionalClose) {
          return current;
        }
        return normalizeSnapshot({
          ...current,
          state: STREAM_STATES.RECONNECTING,
          socketOpen: false,
          awaitingVerification: false,
          nextRetryDelayMs: null,
          degradedSince: current.degradedSince ?? now,
          reason: typeof event.reason === 'string' && event.reason ? event.reason : current.reason,
        });
      }

      case 'SOCKET_OPEN': {
        const verified = event.verified === true;
        return normalizeSnapshot({
          ...current,
          state: verified ? STREAM_STATES.CONNECTED : STREAM_STATES.RECONNECTING,
          socketOpen: true,
          awaitingVerification: !verified,
          intentionalClose: false,
          connectedAt: now,
          nextRetryDelayMs: null,
          degradedSince: verified ? null : (current.degradedSince ?? now),
          closeCode: verified ? null : current.closeCode,
          reason: verified ? null : 'awaiting_verified_frame',
        });
      }

      case 'FRAME_RECEIVED': {
        const nextFrame = freezeFrameMeta({
          receivedAt: now,
          frameType: event.frameType,
          topic: event.topic,
          metric: event.metric,
          timestamp: event.timestamp,
        });
        if (!current.socketOpen) {
          return normalizeSnapshot({
            ...current,
            lastValidFrame: nextFrame ?? current.lastValidFrame,
          });
        }
        const stableReset = current.connectedAt > 0 && (now - current.connectedAt) > current.stableWindowMs;
        return normalizeSnapshot({
          ...current,
          state: STREAM_STATES.CONNECTED,
          awaitingVerification: false,
          reconnectAttempts: stableReset ? 0 : current.reconnectAttempts,
          nextRetryDelayMs: null,
          degradedSince: null,
          closeCode: null,
          reason: null,
          lastValidFrame: nextFrame ?? current.lastValidFrame,
        });
      }

      case 'CHECK_FRESHNESS': {
        if (current.state !== STREAM_STATES.CONNECTED) {
          return current;
        }
        const refTime = current.lastValidFrame?.receivedAt || current.connectedAt;
        if (refTime > 0 && (now - refTime) > current.staleThresholdMs) {
          return normalizeSnapshot({
            ...current,
            state: STREAM_STATES.STALE,
            degradedSince: current.degradedSince ?? now,
            reason: 'freshness_expired',
          });
        }
        return current;
      }

      case 'SOCKET_CLOSE': {
        return normalizeSnapshot({
          ...current,
          state: STREAM_STATES.DISCONNECTED_DEGRADED,
          socketOpen: false,
          awaitingVerification: false,
          nextRetryDelayMs: null,
          degradedSince: current.degradedSince ?? now,
          closeCode: Number.isSafeInteger(event.code) ? event.code : current.closeCode,
          reason: typeof event.reason === 'string' && event.reason ? event.reason : (current.intentionalClose ? 'intentional_close' : 'socket_closed'),
        });
      }

      case 'SCHEDULE_RECONNECT': {
        if (current.intentionalClose) {
          return normalizeSnapshot({
            ...current,
            state: STREAM_STATES.DISCONNECTED_DEGRADED,
            socketOpen: false,
            awaitingVerification: false,
            nextRetryDelayMs: null,
          });
        }
        const attempts = current.reconnectAttempts + 1;
        const delay = reconnectDelay(attempts, event.random);
        return normalizeSnapshot({
          ...current,
          state: STREAM_STATES.RECONNECTING,
          socketOpen: false,
          awaitingVerification: false,
          reconnectAttempts: attempts,
          nextRetryDelayMs: delay,
          degradedSince: current.degradedSince ?? now,
          reason: typeof event.reason === 'string' && event.reason ? event.reason : current.reason,
        });
      }

      case 'INTENTIONAL_CLOSE': {
        return normalizeSnapshot({
          ...current,
          state: STREAM_STATES.DISCONNECTED_DEGRADED,
          socketOpen: false,
          awaitingVerification: false,
          intentionalClose: true,
          nextRetryDelayMs: null,
          degradedSince: current.degradedSince ?? now,
          reason: 'intentional_close',
        });
      }

      default:
        return current;
    }
  }

  constructor(options = {}) {
    this._snapshot = StreamConnectionStateMachine.createInitialState(options);
  }

  get state() {
    return this._snapshot.state;
  }

  get snapshot() {
    return this._snapshot;
  }

  getSnapshot() {
    return this._snapshot;
  }

  get lastValidFrame() {
    return this._snapshot.lastValidFrame;
  }

  get reconnectAttempts() {
    return this._snapshot.reconnectAttempts;
  }

  get intentionalClose() {
    return this._snapshot.intentionalClose;
  }

  isDegraded() {
    return StreamConnectionStateMachine.isDegraded(this._snapshot);
  }

  isStale() {
    return StreamConnectionStateMachine.isStale(this._snapshot);
  }

  canMutate() {
    return StreamConnectionStateMachine.canMutate(this._snapshot);
  }

  transition(event) {
    this._snapshot = StreamConnectionStateMachine.transition(this._snapshot, event);
    return this._snapshot;
  }
}
export function mmrPeaks(leaves) {
  if(!count(leaves))return [];
  const peaks=[];let left=leaves,pos=0;
  while(left>0){let height=Math.floor(Math.log2(left));if(2**height>left)height--;const size=2**height;peaks.push({pos,size,height});pos+=size;left-=size;}
  return peaks;
}
