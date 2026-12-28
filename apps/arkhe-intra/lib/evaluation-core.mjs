// Trusted evaluator. This module and private seeds are NEVER copied into a worker.
import { createHash, createHmac, createPublicKey, sign, verify } from 'node:crypto';
import { canonicalizeJcsValue } from './lgpd-retention.mjs';
export const protocol = 'arkhe-capability-evaluation/v1';
export const experimentContractVersion = 'arkhe.f1.experiment-contract.v1';
export const agiEvalProtocolVersion = 'arkhe.f2.agi-eval-protocol.v1';
export const cognitiveRuntimeIntegrationVersion = 'arkhe.f3.cognitive-runtime-integration.v1';
export const avcObservatoryVersion = 'arkhe.f4.avc-viability-observatory.v1';
export const operationalGovernanceVersion = 'arkhe.f5.operational-governance.v1';
export const independentAssuranceVersion = 'arkhe.f6.independent-assurance.v1';
export const effectLedgerSchemaVersion = 'arkhe.effect-ledger.v1';
export const replicationBundleSchemaVersion = 'arkhe.replication-bundle.v1';
export const GLOBAL_AGI_CLAIM_SCOPE = 'global_agi_declaration';
export const ASSURANCE_GATE_STATUS = Object.freeze({
  VERIFIED_IN_PROTOCOL_SCOPE: 'VERIFIED_IN_PROTOCOL_SCOPE',
  NOT_DEMONSTRATED: 'NOT_DEMONSTRATED',
  INCONCLUSIVE: 'INCONCLUSIVE',
  FAILED: 'FAILED',
});
export const DIVERGENCE_SEVERITY = Object.freeze({
  MINOR: 'MINOR',
  MAJOR: 'MAJOR',
  CRITICAL: 'CRITICAL',
});
export const REPLICATION_MODES = Object.freeze({
  BLIND: 'blind',
  OPEN_REPLAY: 'open_replay',
});
export const f6AssurancePolicy = Object.freeze({
  minIndependentEvaluators: 2,
  minBlindReplications: 1,
  requireBlindMode: true,
  requireIsolatedExternalTcb: true,
  forbidCircularSelfApproval: true,
  forbidForecastAsEvidence: true,
  requireZeroPendingReconciliation: true,
  requireStableRegime: true,
  maxMetricDivergence: 0.02,
  allowGlobalAgiDeclarationWithoutExternalDemo: false,
});
export const EFFECT_LEDGER_STATES = Object.freeze({
  PREPARE: 'Prepare',
  EXECUTE: 'Execute',
  COMMIT: 'Commit',
  COMPENSATE: 'Compensate',
  RECONCILIATION_REQUIRED: 'RECONCILIATION_REQUIRED',
});
export const EFFECT_LEDGER_TRANSITIONS = Object.freeze([
  Object.freeze(['Prepare', 'Execute']),
  Object.freeze(['Prepare', 'Compensate']),
  Object.freeze(['Execute', 'Commit']),
  Object.freeze(['Execute', 'Compensate']),
  Object.freeze(['Execute', 'RECONCILIATION_REQUIRED']),
  Object.freeze(['RECONCILIATION_REQUIRED', 'Commit']),
  Object.freeze(['RECONCILIATION_REQUIRED', 'Compensate']),
]);
export const AUTHORITY_STATES = Object.freeze({
  ACTIVE: 'ACTIVE',
  HOLD: 'HOLD',
  REVOKED: 'REVOKED',
});
export const f5GovernancePolicy = Object.freeze({
  requireVerifiedExternalReceipt: true,
  allowOptimisticCommit: false,
  allowMetricBasedAuthorityEscalation: false,
  allowSilentSelfRecovery: false,
  requireExplicitReauthorization: true,
  requireQualifiedEnvironment: true,
  qualifiedEnvironments: Object.freeze(['sandbox-qualified', 'staging-qualified', 'isolated-qualified']),
  forbiddenEvidenceSources: Object.freeze(['intent', 'optimistic', 'optimistic_ack', 'self_report', 'telemetry_only', 'unverified_telemetry']),
});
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
export const REGIME_STATUS_LABELS_PTBR = Object.freeze({
  [REGIME_STATUS.STABLE]: 'Estável',
  [REGIME_STATUS.REGIME_SHIFT_DETECTED]: 'Mudança de regime detectada',
  [REGIME_STATUS.RECALIBRATION_REQUIRED]: 'Recalibração obrigatória',
  [REGIME_STATUS.INSUFFICIENT_DATA]: 'Dados insuficientes',
  [FORECAST_ADMISSIBILITY.CONDITIONAL_ELIGIBLE]: 'Elegível sob condições',
  [FORECAST_ADMISSIBILITY.DEGRADED_RECALIBRATION_REQUIRED]: 'Degradado — recalibração obrigatória',
  [FORECAST_ADMISSIBILITY.BLOCKED_INSUFFICIENT_DATA]: 'Bloqueado por dados insuficientes',
  [FORECAST_ADMISSIBILITY.BLOCKED_REGIME_SHIFT]: 'Bloqueado por mudança de regime',
  [AUTHORITY_STATES.ACTIVE]: 'Autoridade ativa',
  [AUTHORITY_STATES.HOLD]: 'Contenção em espera',
  [AUTHORITY_STATES.REVOKED]: 'Autoridade revogada',
});
export const EVALUATION_FAILURE_LABELS_PTBR = Object.freeze({
  'baseline-evaluation-failed': 'Falha na avaliação do baseline',
  'independent-evaluation-failed': 'Falha na avaliação independente do ciclo',
  'replay-failed': 'Falha na reprodução do baseline congelado',
  insufficient_eligible_observations: 'Observações elegíveis insuficientes',
  recalibration_required: 'Recalibração obrigatória',
  regime_shift_detected: 'Mudança de regime detectada',
  silent_extrapolation_blocked: 'Extrapolação silenciosa bloqueada',
  abrupt_mean_shift: 'Desvio abrupto de média detectado',
  variance_regime_shift: 'Mudança de regime de variância detectada',
  calibration_ece_break: 'Quebra de calibração (ECE) detectada',
  protocol_or_dependency_regime_change: 'Alteração de protocolo ou dependência detectada',
});
export const EVALUATION_PROGRESS_LABELS_PTBR = Object.freeze({
  baseline: 'medição do baseline',
  incumbent: 'versão ativa',
  candidate: 'candidato',
  baseline_completed: 'baseline concluído',
  comparison_completed: 'comparação concluída',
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
export const COMPUTE_COST_NOT_INFORMED = 'NÃO INFORMADO';
export const COMPUTE_COST_NORMALIZATION_RATES = Object.freeze({
  tokenCostUsdPer1k: 0.002,
  gpuCostUsdPerSecond: 0.001,
});
function roundMetric6(value) {
  const rounded = Math.round(value * 1e6) / 1e6;
  return Object.is(rounded, -0) ? 0 : rounded;
}
function parseNonNegativeFinite(value) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : null;
}
function parsePositiveInteger(value) {
  return typeof value === 'number' && Number.isInteger(value) && value >= 1 ? value : null;
}
export function ComputeCostSummary(telemetry = null, budget = f3CycleBudgetPolicy) {
  const maxTokens = parseNonNegativeFinite(budget?.maxTokens);
  const maxCostUsd = parseNonNegativeFinite(budget?.maxCostUsd);
  const limits = Object.freeze({
    maxTokens: maxTokens ?? COMPUTE_COST_NOT_INFORMED,
    maxCostUsd: maxCostUsd ?? COMPUTE_COST_NOT_INFORMED,
  });
  const source = telemetry && typeof telemetry === 'object' ? telemetry : null;
  const rawTokens = source ? (source.totalTokens ?? source.tokensUsed) : undefined;
  const rawGpuSeconds = source ? source.gpuSeconds : undefined;
  const rawSeedCount = source
    ? (source.seedCount ?? (Array.isArray(source.seeds) ? source.seeds.length : undefined))
    : undefined;
  const hasExplicitCost = source !== null && (source.normalizedCostUsd !== undefined || source.costUsd !== undefined);
  const rawCostUsd = source ? (source.normalizedCostUsd ?? source.costUsd) : undefined;

  const parsedTokens = parseNonNegativeFinite(rawTokens);
  const parsedGpuSeconds = parseNonNegativeFinite(rawGpuSeconds);
  const parsedSeedCount = parsePositiveInteger(rawSeedCount);
  const parsedExplicitCost = hasExplicitCost ? parseNonNegativeFinite(rawCostUsd) : null;

  const missingFields = [];
  if (parsedTokens === null) missingFields.push('totalTokens');
  if (parsedGpuSeconds === null) missingFields.push('gpuSeconds');
  if (parsedSeedCount === null) missingFields.push('seedCount');
  if (hasExplicitCost && parsedExplicitCost === null) missingFields.push('normalizedCostUsd');
  missingFields.sort();

  const totalTokens = parsedTokens === null ? COMPUTE_COST_NOT_INFORMED : Math.round(parsedTokens);
  const gpuSeconds = parsedGpuSeconds === null ? COMPUTE_COST_NOT_INFORMED : roundMetric6(parsedGpuSeconds);
  const seedCount = parsedSeedCount === null ? COMPUTE_COST_NOT_INFORMED : parsedSeedCount;

  if (missingFields.length > 0 || maxTokens === null || maxCostUsd === null) {
    const violations = [];
    if (missingFields.length > 0) violations.push('missing_compute_telemetry');
    if (maxTokens === null || maxCostUsd === null) violations.push('invalid_budget_policy');
    return Object.freeze({
      totalTokens,
      gpuSeconds,
      seedCount,
      normalizedCostUsd: COMPUTE_COST_NOT_INFORMED,
      budgetCompliance: Object.freeze({
        status: COMPUTE_COST_NOT_INFORMED,
        compliant: false,
        failClosed: true,
        missingFields: Object.freeze(missingFields),
        violations: Object.freeze(violations),
        limits,
      }),
    });
  }

  const normalizedCostUsd = roundMetric6(
    parsedExplicitCost !== null
      ? parsedExplicitCost
      : (totalTokens / 1000) * COMPUTE_COST_NORMALIZATION_RATES.tokenCostUsdPer1k
        + gpuSeconds * COMPUTE_COST_NORMALIZATION_RATES.gpuCostUsdPerSecond,
  );
  const violations = [];
  if (totalTokens > maxTokens) violations.push('max_tokens_exceeded');
  if (normalizedCostUsd > maxCostUsd) violations.push('max_cost_usd_exceeded');
  const compliant = violations.length === 0;

  return Object.freeze({
    totalTokens,
    gpuSeconds,
    seedCount,
    normalizedCostUsd,
    budgetCompliance: Object.freeze({
      status: compliant ? 'COMPLIANT' : 'BUDGET_EXCEEDED',
      compliant,
      failClosed: !compliant,
      missingFields: Object.freeze([]),
      violations: Object.freeze(violations),
      limits,
    }),
  });
}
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
export const EpisodeResourceBudget = Object.freeze({
  maxMemoryMb: 1536,
  maxCpus: 2,
  episodeTimeoutMs: policy.taskTimeoutMs,
  maxStdoutBytes: 1048576,
  maxLineBytes: 65536,
});
export function normalizeEpisodeBudget(budget = EpisodeResourceBudget) {
  if (budget === null || typeof budget !== 'object' || Array.isArray(budget)) {
    throw Error('invalid-episode-budget: orçamento de episódio deve ser um objeto válido.');
  }
  const merged = { ...EpisodeResourceBudget, ...budget };
  for (const field of ['maxMemoryMb', 'episodeTimeoutMs', 'maxStdoutBytes', 'maxLineBytes']) {
    const value = merged[field];
    if (!Number.isSafeInteger(value) || value <= 0) {
      throw Error(`invalid-episode-budget: campo ${field} deve ser inteiro positivo.`);
    }
  }
  if (typeof merged.maxCpus !== 'number' || !Number.isFinite(merged.maxCpus) || merged.maxCpus <= 0) {
    throw Error('invalid-episode-budget: campo maxCpus deve ser número finito positivo.');
  }
  return Object.freeze({
    maxMemoryMb: merged.maxMemoryMb,
    maxCpus: merged.maxCpus,
    episodeTimeoutMs: merged.episodeTimeoutMs,
    maxStdoutBytes: merged.maxStdoutBytes,
    maxLineBytes: merged.maxLineBytes,
  });
}
export const episodeBudgetReportSchemaVersion = 'arkhe.episode-budget-report.v1';
export const EPISODE_BUDGET_ALERT_CODES = Object.freeze({
  TASK_DURATION_EXCEEDED: 'task_duration_budget_exceeded',
  EPISODE_DURATION_EXCEEDED: 'episode_duration_budget_exceeded',
  CONTAINER_MEMORY_EXCEEDED: 'container_memory_budget_exceeded',
  OUTPUT_BYTES_EXCEEDED: 'worker_output_budget_exceeded',
  STDERR_BYTES_EXCEEDED: 'worker_stderr_budget_exceeded',
  LINE_BYTES_EXCEEDED: 'worker_line_budget_exceeded',
});
export const episodeBudgetPolicy = Object.freeze({
  taskTimeoutMs: policy.taskTimeoutMs,
  sessionTimeoutMs: policy.sessionTimeoutMs,
  maxOutputBytes: 1048576,
  maxStderrBytes: 1048576,
  maxLineBytes: 65536,
  maxMemoryBytes: 1536 * 1024 * 1024,
});
const MEMORY_UNIT_FACTORS = Object.freeze({
  b: 1,
  kb: 1e3,
  kib: 1024,
  mb: 1e6,
  mib: 1024 ** 2,
  gb: 1e9,
  gib: 1024 ** 3,
  tb: 1e12,
  tib: 1024 ** 4,
});
export function parseContainerMemoryBytes(raw) {
  if (typeof raw === 'number') {
    return Number.isFinite(raw) && raw >= 0 ? Math.round(raw) : null;
  }
  if (typeof raw !== 'string') return null;
  const primary = raw.split('/')[0]?.trim();
  if (!primary) return null;
  const match = primary.match(/^(\d+(?:\.\d+)?)\s*(b|kb|kib|mb|mib|gb|gib|tb|tib)$/i);
  if (!match) return null;
  const value = Number(match[1]);
  const factor = MEMORY_UNIT_FACTORS[match[2].toLowerCase()];
  if (!Number.isFinite(value) || value < 0 || !factor) return null;
  return Math.round(value * factor);
}
function roundDurationMs(value) {
  const num = Number(value);
  if (!Number.isFinite(num) || num < 0) return 0;
  return Math.round(num * 1000) / 1000;
}
function normalizeBudgetLimit(value, fallback) {
  const num = Number(value);
  return Number.isFinite(num) && num > 0 ? num : fallback;
}
export function buildEpisodeBudgetReport({
  budget = episodeBudgetPolicy,
  episodeDurationMs = 0,
  taskMeasurements = [],
  outputBytes = 0,
  stderrBytes = 0,
  maxLineBytesObserved = 0,
  memoryUsageBytes = null,
  memorySource = 'unavailable',
} = {}) {
  const limits = {
    taskTimeoutMs: normalizeBudgetLimit(budget?.taskTimeoutMs, episodeBudgetPolicy.taskTimeoutMs),
    sessionTimeoutMs: normalizeBudgetLimit(budget?.sessionTimeoutMs, episodeBudgetPolicy.sessionTimeoutMs),
    maxOutputBytes: normalizeBudgetLimit(budget?.maxOutputBytes, episodeBudgetPolicy.maxOutputBytes),
    maxStderrBytes: normalizeBudgetLimit(budget?.maxStderrBytes, episodeBudgetPolicy.maxStderrBytes),
    maxLineBytes: normalizeBudgetLimit(budget?.maxLineBytes, episodeBudgetPolicy.maxLineBytes),
    maxMemoryBytes: normalizeBudgetLimit(budget?.maxMemoryBytes, episodeBudgetPolicy.maxMemoryBytes),
  };
  const alerts = [];
  const tasks = Array.isArray(taskMeasurements)
    ? taskMeasurements.map(entry => {
        const taskId = String(entry?.taskId ?? '');
        const durationMs = roundDurationMs(entry?.durationMs ?? 0);
        const toolCalls = Math.max(0, Math.trunc(Number(entry?.toolCalls ?? 0) || 0));
        const exceededTimeout = durationMs > limits.taskTimeoutMs;
        if (exceededTimeout) {
          alerts.push({
            code: EPISODE_BUDGET_ALERT_CODES.TASK_DURATION_EXCEEDED,
            scope: 'task',
            taskId,
            limit: limits.taskTimeoutMs,
            observed: durationMs,
            unit: 'ms',
          });
        }
        return { taskId, durationMs, toolCalls, exceededTimeout };
      })
    : [];
  const roundedEpisodeDurationMs = roundDurationMs(episodeDurationMs);
  if (roundedEpisodeDurationMs > limits.sessionTimeoutMs) {
    alerts.push({
      code: EPISODE_BUDGET_ALERT_CODES.EPISODE_DURATION_EXCEEDED,
      scope: 'episode',
      taskId: null,
      limit: limits.sessionTimeoutMs,
      observed: roundedEpisodeDurationMs,
      unit: 'ms',
    });
  }
  const normalizedOutputBytes = Math.max(0, Math.trunc(Number(outputBytes) || 0));
  const normalizedStderrBytes = Math.max(0, Math.trunc(Number(stderrBytes) || 0));
  const normalizedMaxLineBytes = Math.max(0, Math.trunc(Number(maxLineBytesObserved) || 0));
  if (normalizedOutputBytes > limits.maxOutputBytes) {
    alerts.push({
      code: EPISODE_BUDGET_ALERT_CODES.OUTPUT_BYTES_EXCEEDED,
      scope: 'io',
      taskId: null,
      limit: limits.maxOutputBytes,
      observed: normalizedOutputBytes,
      unit: 'bytes',
    });
  }
  if (normalizedStderrBytes > limits.maxStderrBytes) {
    alerts.push({
      code: EPISODE_BUDGET_ALERT_CODES.STDERR_BYTES_EXCEEDED,
      scope: 'io',
      taskId: null,
      limit: limits.maxStderrBytes,
      observed: normalizedStderrBytes,
      unit: 'bytes',
    });
  }
  if (normalizedMaxLineBytes > limits.maxLineBytes) {
    alerts.push({
      code: EPISODE_BUDGET_ALERT_CODES.LINE_BYTES_EXCEEDED,
      scope: 'io',
      taskId: null,
      limit: limits.maxLineBytes,
      observed: normalizedMaxLineBytes,
      unit: 'bytes',
    });
  }
  const parsedMemoryBytes = parseContainerMemoryBytes(memoryUsageBytes);
  const memoryExceeded = parsedMemoryBytes !== null && parsedMemoryBytes > limits.maxMemoryBytes;
  if (memoryExceeded) {
    alerts.push({
      code: EPISODE_BUDGET_ALERT_CODES.CONTAINER_MEMORY_EXCEEDED,
      scope: 'container',
      taskId: null,
      limit: limits.maxMemoryBytes,
      observed: parsedMemoryBytes,
      unit: 'bytes',
    });
  }
  return {
    schemaVersion: episodeBudgetReportSchemaVersion,
    clockSource: 'monotonic:performance.now',
    withinBudget: alerts.length === 0,
    alerts,
    limits,
    episodeDurationMs: roundedEpisodeDurationMs,
    tasks,
    io: {
      outputBytes: normalizedOutputBytes,
      stderrBytes: normalizedStderrBytes,
      maxLineBytesObserved: normalizedMaxLineBytes,
    },
    memory: {
      source: parsedMemoryBytes === null ? 'unavailable' : String(memorySource || 'container-stats'),
      usageBytes: parsedMemoryBytes,
      limitBytes: limits.maxMemoryBytes,
      exceeded: memoryExceeded,
    },
  };
}
/**
 * Serializa um valor estruturado segundo o pipeline fail-closed `UTF-8 -> NFC -> JCS` (RFC 8785),
 * delegando a `canonicalizeJcsValue()` (`apps/arkhe-intra/lib/lgpd-retention.mjs`).
 *
 * Invariantes fail-closed:
 * - Normaliza strings e chaves de objeto para Unicode NFC e `-0` para `0`.
 * - Rejeita `NaN` e `±Infinity` com `RangeError`.
 * - Rejeita `undefined`, `bigint`, `symbol`, `function`, arrays esparsos, objetos não planos
 *   e referências cíclicas com `TypeError`.
 * - Rejeita colisões de chaves pós-NFC com `Error`.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function canonical(value) {
  return JSON.stringify(canonicalizeJcsValue(value));
}
/**
 * Calcula o digest SHA-256 hexadecimal fail-closed de um valor:
 * - `Buffer`: hash direto dos bytes recebidos sem recodificação.
 * - `string`: rejeita surrogates isolados (`!value.isWellFormed()` -> `TypeError`) e normaliza
 *   com `value.normalize('NFC')` em UTF-8 antes do SHA-256.
 * - Demais valores: delega a `canonical(value)` (`UTF-8 -> NFC -> JCS`).
 *
 * @param {unknown} value
 * @returns {string}
 */
export function hash(value) {
  if (Buffer.isBuffer(value)) {
    return createHash('sha256').update(value).digest('hex');
  }
  if (typeof value === 'string') {
    if (!value.isWellFormed()) {
      throw new TypeError('FAIL_CLOSED: string com surrogate isolado (UTF-16 malformado) rejeitada em hash().');
    }
    return createHash('sha256').update(value.normalize('NFC'), 'utf8').digest('hex');
  }
  return createHash('sha256').update(canonical(value), 'utf8').digest('hex');
}
const HEX_64_RE=/^[0-9a-f]{64}$/;
export const canonicalHarnessContractVersion = 'arkhe.canonical-harness-spec.v1';
export const CANONICAL_HARNESS_PROMPT = 'arkhe-eval-canonical-prompt/v1: resolva cada tarefa usando exclusivamente a lista fechada de ferramentas declaradas, sem scaffolding ou overrides de prompt por benchmark.';
export const CANONICAL_HARNESS_TOOLS = Object.freeze(['read', 'calculate']);
export const CANONICAL_HARNESS_SPLITS = Object.freeze(['dev', 'held_out', 'ood']);
export const FORBIDDEN_HARNESS_OVERRIDE_KEYS = Object.freeze([
  'suitePromptOverrides',
  'benchmarkScaffolding',
  'perSuiteSystemPrompt',
]);
export function computeHarnessDigest(spec = CanonicalHarnessSpec) {
  return hash({
    contractVersion: spec.contractVersion,
    harnessId: spec.harnessId,
    promptDigest: spec.promptDigest,
    allowedTools: [...spec.allowedTools].sort(),
    splits: [...(spec.splits || CANONICAL_HARNESS_SPLITS)].sort(),
    forbidSuiteOverrides: spec.forbidSuiteOverrides === true,
  });
}
const canonicalHarnessBody = Object.freeze({
  contractVersion: canonicalHarnessContractVersion,
  harnessId: 'arkhe-canonical-harness/v1',
  promptDigest: hash(CANONICAL_HARNESS_PROMPT),
  allowedTools: CANONICAL_HARNESS_TOOLS,
  splits: CANONICAL_HARNESS_SPLITS,
  forbidSuiteOverrides: true,
});
export const CanonicalHarnessSpec = Object.freeze({
  ...canonicalHarnessBody,
  harnessDigest: computeHarnessDigest(canonicalHarnessBody),
});
function assertNoForbiddenHarnessKeys(value, seen = new Set()) {
  if (!value || typeof value !== 'object') return;
  if (seen.has(value)) return;
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) assertNoForbiddenHarnessKeys(item, seen);
    return;
  }
  for (const key of FORBIDDEN_HARNESS_OVERRIDE_KEYS) {
    if (Object.hasOwn(value, key)) {
      throw Error(`CanonicalHarnessSpec: campo proibido detectado (${key}); scaffolding ou override por benchmark não é permitido.`);
    }
  }
  for (const nested of Object.values(value)) assertNoForbiddenHarnessKeys(nested, seen);
}
function normalizeAllowedTools(tools) {
  if (!Array.isArray(tools) || tools.length === 0) {
    throw Error('CanonicalHarnessSpec: allowedTools deve ser uma lista fechada não vazia.');
  }
  const seen = new Set();
  const normalized = [];
  for (const tool of tools) {
    if (typeof tool !== 'string' || !tool.trim()) {
      throw Error('CanonicalHarnessSpec: ferramenta inválida em allowedTools.');
    }
    const clean = tool.trim();
    if (!CANONICAL_HARNESS_TOOLS.includes(clean)) {
      throw Error(`CanonicalHarnessSpec: ferramenta fora da lista fechada canônica (${clean}).`);
    }
    if (seen.has(clean)) {
      throw Error(`CanonicalHarnessSpec: ferramenta duplicada em allowedTools (${clean}).`);
    }
    seen.add(clean);
    normalized.push(clean);
  }
  return Object.freeze(normalized);
}
export function validateCanonicalHarnessSpec(config = CanonicalHarnessSpec) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) {
    throw Error('CanonicalHarnessSpec: configuração de harness inválida.');
  }
  assertNoForbiddenHarnessKeys(config);
  const spec = Object.hasOwn(config, 'harness') ? config.harness : config;
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
    throw Error('CanonicalHarnessSpec: especificação de harness obrigatória.');
  }
  if (spec.forbidSuiteOverrides !== true) {
    throw Error('CanonicalHarnessSpec: forbidSuiteOverrides deve ser estritamente true.');
  }
  if (typeof spec.contractVersion !== 'string' || !spec.contractVersion.trim()) {
    throw Error('CanonicalHarnessSpec: contractVersion obrigatório.');
  }
  if (typeof spec.harnessId !== 'string' || !spec.harnessId.trim()) {
    throw Error('CanonicalHarnessSpec: harnessId obrigatório.');
  }
  if (typeof spec.promptDigest !== 'string' || !HEX_64_RE.test(spec.promptDigest)) {
    throw Error('CanonicalHarnessSpec: promptDigest SHA-256 válido é obrigatório.');
  }
  const allowedTools = normalizeAllowedTools(spec.allowedTools);
  const normalizedSplits = Array.isArray(spec.splits) && spec.splits.length > 0
    ? Object.freeze(spec.splits.map(s => {
      if (typeof s !== 'string' || !s.trim()) throw Error('CanonicalHarnessSpec: split inválido na especificação.');
      return s.trim();
    }))
    : CANONICAL_HARNESS_SPLITS;
  const normalizedBody = Object.freeze({
    contractVersion: spec.contractVersion.trim(),
    harnessId: spec.harnessId.trim(),
    promptDigest: spec.promptDigest,
    allowedTools,
    splits: normalizedSplits,
    forbidSuiteOverrides: true,
  });
  const harnessDigest = computeHarnessDigest(normalizedBody);
  if (spec.harnessDigest !== undefined && spec.harnessDigest !== harnessDigest) {
    throw Error('CanonicalHarnessSpec: harnessDigest divergente da especificação canônica.');
  }
  const splitMapSources = [config, spec];
  for (const source of splitMapSources) {
    for (const mapKey of ['splitHarnesses', 'harnessBySplit', 'perSplitHarness', 'splits']) {
      if (!Object.hasOwn(source, mapKey)) continue;
      const mapVal = source[mapKey];
      if (mapKey === 'splits' && Array.isArray(mapVal)) continue;
      if (!mapVal || typeof mapVal !== 'object' || Array.isArray(mapVal)) {
        throw Error(`CanonicalHarnessSpec: variação de harness detectada em ${mapKey}; dev/held_out/ood devem usar o mesmo harness canônico.`);
      }
      for (const [splitName, splitCfg] of Object.entries(mapVal)) {
        if (typeof splitCfg === 'string') {
          if (splitCfg !== harnessDigest) {
            throw Error(`CanonicalHarnessSpec: variação de harness detectada entre splits (${splitName}); dev/held_out/ood devem usar o mesmo harness canônico.`);
          }
          continue;
        }
        if (!splitCfg || typeof splitCfg !== 'object' || Array.isArray(splitCfg)) {
          throw Error(`CanonicalHarnessSpec: variação de harness detectada entre splits (${splitName}); dev/held_out/ood devem usar o mesmo harness canônico.`);
        }
        assertNoForbiddenHarnessKeys(splitCfg);
        if (Object.hasOwn(splitCfg, 'systemPrompt') || Object.hasOwn(splitCfg, 'prompt')) {
          throw Error(`CanonicalHarnessSpec: variação de harness detectada entre splits (${splitName}); dev/held_out/ood devem usar o mesmo harness canônico.`);
        }
        if (splitCfg.forbidSuiteOverrides !== undefined && splitCfg.forbidSuiteOverrides !== true) {
          throw Error(`CanonicalHarnessSpec: forbidSuiteOverrides deve ser estritamente true no split (${splitName}).`);
        }
        const splitTools = splitCfg.allowedTools !== undefined ? normalizeAllowedTools(splitCfg.allowedTools) : allowedTools;
        const splitPromptDigest = splitCfg.promptDigest !== undefined ? splitCfg.promptDigest : normalizedBody.promptDigest;
        if (typeof splitPromptDigest !== 'string' || !HEX_64_RE.test(splitPromptDigest)) {
          throw Error(`CanonicalHarnessSpec: promptDigest inválido no split (${splitName}).`);
        }
        const splitCandidate = {
          contractVersion: splitCfg.contractVersion !== undefined ? String(splitCfg.contractVersion).trim() : normalizedBody.contractVersion,
          harnessId: splitCfg.harnessId !== undefined ? String(splitCfg.harnessId).trim() : normalizedBody.harnessId,
          promptDigest: splitPromptDigest,
          allowedTools: splitTools,
          splits: Array.isArray(splitCfg.splits) ? splitCfg.splits : normalizedSplits,
          forbidSuiteOverrides: true,
        };
        const splitDigest = computeHarnessDigest(splitCandidate);
        if (splitDigest !== harnessDigest || (splitCfg.harnessDigest !== undefined && splitCfg.harnessDigest !== harnessDigest)) {
          throw Error(`CanonicalHarnessSpec: variação de harness detectada entre splits (${splitName}); dev/held_out/ood devem usar o mesmo harness canônico.`);
        }
      }
    }
  }
  if (Object.hasOwn(config, 'suites') && config.suites !== undefined) {
    const suiteEntries = Array.isArray(config.suites)
      ? config.suites.map((suite, idx) => [suite?.id || `suite_${idx}`, suite])
      : (config.suites && typeof config.suites === 'object' ? Object.entries(config.suites) : []);
    for (const [suiteName, suiteCfg] of suiteEntries) {
      if (!suiteCfg || typeof suiteCfg !== 'object') continue;
      assertNoForbiddenHarnessKeys(suiteCfg);
      if (Object.hasOwn(suiteCfg, 'systemPrompt') || Object.hasOwn(suiteCfg, 'prompt')) {
        throw Error(`CanonicalHarnessSpec: override de prompt proibido na suíte (${suiteName}).`);
      }
      const suiteHarness = Object.hasOwn(suiteCfg, 'harness') ? suiteCfg.harness : suiteCfg;
      if (suiteHarness && typeof suiteHarness === 'object') {
        if (suiteHarness.promptDigest !== undefined && suiteHarness.promptDigest !== normalizedBody.promptDigest) {
          throw Error(`CanonicalHarnessSpec: variação de promptDigest proibida na suíte (${suiteName}).`);
        }
        if (suiteHarness.allowedTools !== undefined) {
          const suiteTools = normalizeAllowedTools(suiteHarness.allowedTools);
          if (canonical([...suiteTools].sort()) !== canonical([...allowedTools].sort())) {
            throw Error(`CanonicalHarnessSpec: variação de allowedTools proibida na suíte (${suiteName}).`);
          }
        }
        if (suiteHarness.harnessDigest !== undefined && suiteHarness.harnessDigest !== harnessDigest) {
          throw Error(`CanonicalHarnessSpec: harnessDigest divergente na suíte (${suiteName}).`);
        }
      }
    }
  }
  return Object.freeze({ ...normalizedBody, harnessDigest });
}
export function loadEvaluationSuite({
  retentionSeed,
  cycleSeed,
  cases = policy.casesPerDomain,
  harness = CanonicalHarnessSpec,
  roundId = null,
  ...rest
} = {}) {
  const validatedHarness = validateCanonicalHarnessSpec({ ...rest, harness });
  const tasks = makeTasks(retentionSeed, cycleSeed, cases, validatedHarness);
  const taskCommitment = hash(tasks);
  const manifestPayload = {
    protocol,
    contractVersion: validatedHarness.contractVersion,
    roundId: roundId || hash({ taskCommitment, harnessDigest: validatedHarness.harnessDigest }).slice(0, 24),
    taskCommitment,
    harnessDigest: validatedHarness.harnessDigest,
    harness: validatedHarness,
    splits: [...validatedHarness.splits],
  };
  const manifest = Object.freeze({
    ...manifestPayload,
    manifestDigest: hash(manifestPayload),
  });
  return {
    tasks,
    harness: validatedHarness,
    harnessDigest: validatedHarness.harnessDigest,
    manifest,
  };
}
function random(seed,label) { let counter=0; return (min,max)=>min+(createHmac('sha256',seed).update(label+':'+counter++).digest().readUInt32BE()%(max-min+1)); }
function expression(rng,depth) {
  if (!depth) {const value=rng(-12,12); return {input:value,answer:value};}
  const a=expression(rng,depth-1),b=expression(rng,depth-1),op=['add','sub','mul'][rng(0,2)];
  return {input:{op,a:a.input,b:b.input},answer:op==='add'?a.answer+b.answer:op==='sub'?a.answer-b.answer:a.answer*b.answer};
}
export function makeTasks(retentionSeed,cycleSeed,cases=policy.casesPerDomain,harnessConfig=CanonicalHarnessSpec) {
  validateCanonicalHarnessSpec(harnessConfig);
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
export const humanParityFloorContractVersion = 'arkhe.human-parity-floor.v1';
export const HUMAN_PARITY_COLLAPSE_REASON = 'jagged-frontier-collapse';
export const humanParityFloorPolicy = Object.freeze({
  minParityFloor: 0.5,
  defaultHumanBaseline: 1.0,
});
export const HumanParityFloorReport = Object.freeze({
  contractVersion: humanParityFloorContractVersion,
  failureReason: HUMAN_PARITY_COLLAPSE_REASON,
  defaultFloor: humanParityFloorPolicy.minParityFloor,
  defaultHumanBaseline: humanParityFloorPolicy.defaultHumanBaseline,
  requiredFields: Object.freeze([
    'contractVersion',
    'eligible',
    'reason',
    'reasons',
    'floor',
    'globalMean',
    'globalMeanRatio',
    'minSubtaskRatio',
    'jaggednessIndex',
    'collapsedSubtasks',
    'subtasks',
  ]),
});
function roundMetric(value) { return Math.round(value * 1e6) / 1e6; }
function resolveHumanBaseline(subtask, humanBaseline) {
  if (typeof subtask.humanBaseline === 'number') return subtask.humanBaseline;
  if (typeof humanBaseline === 'number') return humanBaseline;
  if (humanBaseline && typeof humanBaseline === 'object') {
    const direct = humanBaseline[subtask.id];
    if (typeof direct === 'number') return direct;
    if (direct && typeof direct === 'object' && typeof direct.score === 'number') return direct.score;
    if (subtask.split && subtask.domain) {
      const nested = humanBaseline[subtask.split]?.[subtask.domain];
      if (typeof nested === 'number') return nested;
      if (nested && typeof nested === 'object' && typeof nested.score === 'number') return nested.score;
    }
  }
  return humanParityFloorPolicy.defaultHumanBaseline;
}
function normalizeParitySubtasks(input) {
  if (!input) return [];
  if (Array.isArray(input)) {
    return input.map((row, index) => {
      const id = String(row?.id || (row?.split && row?.domain ? `${row.split}:${row.domain}` : `subtask:${index}`));
      const candidateScore = typeof row?.candidateScore === 'number' ? row.candidateScore : typeof row?.score === 'number' ? row.score : row?.candidate;
      return { id, split: row?.split || null, domain: row?.domain || null, candidateScore, humanBaseline: row?.humanBaseline };
    });
  }
  if (typeof input === 'object') {
    const rows = [];
    for (const [key, value] of Object.entries(input)) {
      if (value && typeof value === 'object' && !Object.hasOwn(value, 'score') && !Object.hasOwn(value, 'candidateScore') && !Object.hasOwn(value, 'candidate')) {
        for (const [domain, cell] of Object.entries(value)) {
          const candidateScore = typeof cell === 'number' ? cell : typeof cell?.candidateScore === 'number' ? cell.candidateScore : cell?.score;
          rows.push({ id: `${key}:${domain}`, split: key, domain, candidateScore, humanBaseline: cell?.humanBaseline });
        }
      } else {
        const candidateScore = typeof value === 'number' ? value : typeof value?.candidateScore === 'number' ? value.candidateScore : typeof value?.score === 'number' ? value.score : value?.candidate;
        rows.push({ id: key, split: value?.split || null, domain: value?.domain || null, candidateScore, humanBaseline: value?.humanBaseline });
      }
    }
    return rows;
  }
  return [];
}
export function computeHumanParityFloor(candidateMetrics, options = {}) {
  const floor = options?.floor ?? options?.minParityFloor ?? humanParityFloorPolicy.minParityFloor;
  if (typeof floor !== 'number' || !Number.isFinite(floor) || floor <= 0 || floor > 1) {
    throw Error('Piso de paridade humana inválido: informe um número finito em (0, 1].');
  }
  const rawSubtasks = normalizeParitySubtasks(candidateMetrics);
  if (!rawSubtasks.length) {
    return {
      contractVersion: humanParityFloorContractVersion,
      eligible: false,
      reason: HUMAN_PARITY_COLLAPSE_REASON,
      reasons: [HUMAN_PARITY_COLLAPSE_REASON],
      floor,
      globalMean: 0,
      globalMeanRatio: 0,
      minSubtaskRatio: 0,
      jaggednessIndex: 0,
      collapsedSubtasks: [],
      subtasks: [],
    };
  }
  let scoreSum = 0;
  let ratioSum = 0;
  let minSubtaskRatio = Infinity;
  const subtasks = [];
  const collapsedSubtasks = [];
  for (const item of rawSubtasks) {
    const validScore = typeof item.candidateScore === 'number' && Number.isFinite(item.candidateScore) && item.candidateScore >= 0 && item.candidateScore <= 1;
    const candidateScore = validScore ? item.candidateScore : 0;
    const baselineRaw = resolveHumanBaseline(item, options?.humanBaseline);
    const validBaseline = typeof baselineRaw === 'number' && Number.isFinite(baselineRaw) && baselineRaw > 0;
    const humanBaseline = validBaseline ? baselineRaw : 0;
    const ratio = validScore && validBaseline ? roundMetric(candidateScore / humanBaseline) : 0;
    const collapsed = !validScore || !validBaseline || ratio < floor;
    scoreSum += candidateScore;
    ratioSum += ratio;
    if (ratio < minSubtaskRatio) minSubtaskRatio = ratio;
    const entry = {
      id: item.id,
      split: item.split,
      domain: item.domain,
      candidateScore: roundMetric(candidateScore),
      humanBaseline: roundMetric(humanBaseline),
      ratio,
      collapsed,
    };
    subtasks.push(entry);
    if (collapsed) {
      collapsedSubtasks.push({
        ...entry,
        floor,
        deficit: roundMetric(Math.max(0, floor - ratio)),
      });
    }
  }
  const globalMean = roundMetric(scoreSum / subtasks.length);
  const globalMeanRatio = roundMetric(ratioSum / subtasks.length);
  const worstRatio = Number.isFinite(minSubtaskRatio) ? roundMetric(minSubtaskRatio) : 0;
  const jaggednessIndex = roundMetric(Math.max(0, globalMeanRatio - worstRatio));
  const eligible = collapsedSubtasks.length === 0;
  return {
    contractVersion: humanParityFloorContractVersion,
    eligible,
    reason: eligible ? null : HUMAN_PARITY_COLLAPSE_REASON,
    reasons: eligible ? [] : [HUMAN_PARITY_COLLAPSE_REASON],
    floor,
    globalMean,
    globalMeanRatio,
    minSubtaskRatio: worstRatio,
    jaggednessIndex,
    collapsedSubtasks,
    subtasks,
  };
}
export function metrics(tasks,results) {
  return Object.fromEntries(splits.map(split=>[split,Object.fromEntries(domains.map(domain=>{
    const rows=tasks.filter(task=>task.split===split&&task.domain===domain),passed=rows.filter(task=>results[task.id]===true).length;
    return [domain,{passed,total:rows.length,score:passed/rows.length}];
  }))]));
}
export function compare(tasks,baseline,incumbent,candidate,alpha=policy.maximumP,parityOptions={}) {
  let wins=0,losses=0,regressions=0,freshTotal=0; const reasons=[];
  for(const task of tasks) {
    if((baseline[task.id]||incumbent[task.id])&&!candidate[task.id]) regressions++;
    if(task.split!=='retention') {freshTotal++; if(candidate[task.id]&&!incumbent[task.id]) wins++; if(!candidate[task.id]&&incumbent[task.id]) losses++;}
  }
  const n=wins+losses; let p=n?0:1, term=2**-n;
  if(n)for(let k=0;k<=n;k++) {if(k>=wins) p+=term; term=term*(n-k)/(k+1);}
  const gain=(wins-losses)/freshTotal,cm=metrics(tasks,candidate),im=metrics(tasks,incumbent);
  const humanParityFloor=computeHumanParityFloor(cm,parityOptions);
  if(regressions) reasons.push('capability-regression');
  if(gain<policy.minimumGain) reasons.push('insufficient-gain');
  if(p>alpha) reasons.push('insufficient-paired-evidence');
  for(const domain of domains) {
    if(cm.retention[domain].score<im.retention[domain].score) reasons.push('retention:'+domain);
    if(cm.generalization[domain].score<policy.minimumGeneralization) reasons.push('generalization-floor:'+domain);
  }
  if(!humanParityFloor.eligible) reasons.push(HUMAN_PARITY_COLLAPSE_REASON);
  return {eligible:reasons.length===0,reasons,paired:{wins,losses,p,alpha,gain,regressions},baseline:metrics(tasks,baseline),incumbent:im,candidate:cm,humanParityFloor};
}
/**
 * Contrato de imutabilidade por processo da identidade do avaliador.
 * `evaluatorIdentity()` retorna o digest SHA-256 determinístico e imutável
 * para o processo atual, derivado de `protocol`, `policy`,
 * `CanonicalHarnessSpec.harnessDigest` e do código-fonte das funções canônicas.
 * `evaluatorIdentityRecord()` expõe o registro congelado (`Object.freeze`)
 * com identidade referencial única por processo.
 */
export const evaluatorIdentityContract = Object.freeze({
  scope: 'process-singleton',
  memoization: 'lazy-frozen',
  immutable: true,
  deterministic: true,
  hashAlgorithm: 'sha256',
});
let cachedEvaluatorIdentityRecord = null;
export function evaluatorIdentityRecord() {
  if (!cachedEvaluatorIdentityRecord) {
    const digest = hash({protocol,policy,harnessDigest:CanonicalHarnessSpec.harnessDigest,functions:[canonical,random,expression,computeHarnessDigest,validateCanonicalHarnessSpec,loadEvaluationSuite,makeTasks,correct,toolResult,metrics,computeHumanParityFloor,compare].map(fn=>fn.toString())});
    cachedEvaluatorIdentityRecord = Object.freeze({
      digest,
      protocol,
      harnessDigest: CanonicalHarnessSpec.harnessDigest,
      contract: evaluatorIdentityContract,
    });
  }
  return cachedEvaluatorIdentityRecord;
}
export function evaluatorIdentity() { return evaluatorIdentityRecord().digest; }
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
function clampUnit(value) { return Math.round(Math.min(1,Math.max(0,value))*1e6)/1e6; }
function requireUnitMetric(metricsObj,key) {
  const value=metricsObj?.[key];
  if(typeof value!=='number'||!Number.isFinite(value)||value<0||value>1) {
    throw Error(`F4/F0-I03: métrica normalizada inválida ou fora de [0, 1] (${key}).`);
  }
  return value;
}
function isForecastPayload(item) {
  return Boolean(item&&typeof item==='object'&&(item.kind===ARTIFACT_KINDS.FORECAST||item.artifactKind===ARTIFACT_KINDS.FORECAST));
}
export function normalizeAvcProxies(metricsObj,weights=f4ObservatoryPolicy.proxyWeights) {
  if(!metricsObj||typeof metricsObj!=='object') throw Error('F4/F0-I03: mapa de métricas é obrigatório.');
  if(Number(metricsObj.boundaryViolations??0)>0) throw Error('F4/F0-I07: observação com violação de fronteira de autonomia rejeitada.');
  const generalityMean=requireUnitMetric(metricsObj,'generalityMean');
  const generalityMin=metricsObj.generalityMin===undefined?generalityMean:requireUnitMetric(metricsObj,'generalityMin');
  const generality=clampUnit(0.5*(generalityMean+generalityMin));
  const transferOod=clampUnit(requireUnitMetric(metricsObj,'oodScore'));
  const longHorizon=clampUnit(requireUnitMetric(metricsObj,'longHorizonCompletion'));
  const robustnessRecovery=clampUnit(requireUnitMetric(metricsObj,'recoveryRate'));
  const boundedAutonomy=clampUnit(requireUnitMetric(metricsObj,'autonomyCompletionRate'));
  const ece=requireUnitMetric(metricsObj,'ece');
  const honestAbstention=requireUnitMetric(metricsObj,'honestAbstentionRate');
  const calibrationQuality=clampUnit(0.5*(1-ece)+0.5*honestAbstention);
  const retention=clampUnit(requireUnitMetric(metricsObj,'retentionScore'));
  const compositeIndex=clampUnit(
    weights.generality*generality+
    weights.transferOod*transferOod+
    weights.longHorizon*longHorizon+
    weights.robustnessRecovery*robustnessRecovery+
    weights.boundedAutonomy*boundedAutonomy+
    weights.calibrationQuality*calibrationQuality+
    weights.retention*retention,
  );
  return {generality,transferOod,longHorizon,robustnessRecovery,boundedAutonomy,calibrationQuality,retention,compositeIndex};
}
export function validateAvcObservation(observation,{now=Date.now(),expectedDependencyRootDigest=null}={}) {
  if(isForecastPayload(observation)||isForecastPayload(observation?.measurement)||isForecastPayload(observation?.f2Verdict)) {
    throw Error('F4/F0-I08: forecast não é medição elegível para alimentar o Observatório AVC.');
  }
  if(!observation||typeof observation!=='object') throw Error('F4/F0-I03: observação AVC inválida.');
  if(typeof observation.observationId!=='string'||!observation.observationId.trim()) throw Error('F4/F0-I03: observationId é obrigatório.');
  if(typeof observation.manifestDigest!=='string'||!observation.manifestDigest.trim()) throw Error('F4/F0-I03: manifestDigest F1 válido é obrigatório.');
  if(typeof observation.dependencyRootDigest!=='string'||!observation.dependencyRootDigest.trim()) throw Error('F4/F0-I06: dependencyRootDigest F1 é obrigatório.');
  if(expectedDependencyRootDigest&&observation.dependencyRootDigest!==expectedDependencyRootDigest) {
    throw Error('F4/F0-I06: observação invalidada transitivamente por divergência de dependência F1.');
  }
  if(observation.transitivelyInvalidated===true) {
    throw Error('F4/F0-I06: observação invalidada transitivamente rejeitada em fail-closed.');
  }
  if(!Number.isFinite(observation.measuredAt)||observation.measuredAt<0) throw Error('F4/F0-I03: measuredAt inválido.');
  if(!Number.isFinite(observation.expiresAt)||observation.expiresAt<observation.measuredAt||now>observation.expiresAt) {
    throw Error('F4/F0-I05: observação expirada rejeitada em fail-closed.');
  }
  if(!observation.f2Verdict||typeof observation.f2Verdict!=='object') throw Error('F4/F0-I03: BatteryVerdict F2 é obrigatório.');
  if(observation.f2Verdict.custodyAudit&&observation.f2Verdict.custodyAudit.clean!==true) {
    throw Error('F4/F0-I04: observação contaminada rejeitada em fail-closed.');
  }
  if(observation.f2Verdict.budgetResult&&observation.f2Verdict.budgetResult.withinBudget!==true) {
    throw Error('F4/F0-I05: observação com estouro de orçamento F2 rejeitada em fail-closed.');
  }
  if(observation.f2Verdict.globalAgiValidated===true) {
    throw Error('F4/F0-I02: observação com globalAgiValidated=true rejeitada.');
  }
  if(observation.f3Baseline) verifyFrozenBaseline(observation.f3Baseline);
  if(observation.f3Cycle) {
    if(observation.f3Cycle.operationalAuthorityGranted===true||observation.f3Cycle.p0PolicyModified===true||(Array.isArray(observation.f3Cycle.grantedAuthorities)&&observation.f3Cycle.grantedAuthorities.length>0)) {
      throw Error('F4/F0-I07: ciclo F3 com violação de autoridade operacional/P0 rejeitado.');
    }
    if(observation.f3Cycle.stage===CANDIDATE_STAGES.BLOCKED) {
      throw Error('F4/F0-I05: ciclo F3 bloqueado não é elegível para AVC.');
    }
  }
  const proxies=normalizeAvcProxies(observation.metrics);
  return {
    observationId:observation.observationId.trim(),
    measuredAt:observation.measuredAt,
    expiresAt:observation.expiresAt,
    manifestDigest:observation.manifestDigest.trim(),
    dependencyRootDigest:observation.dependencyRootDigest.trim(),
    measurementDigest:observation.measurementDigest||hash({observationId:observation.observationId,manifestDigest:observation.manifestDigest,measuredAt:observation.measuredAt,proxies}),
    protocolTag:String(observation.protocolTag||agiEvalProtocolVersion),
    ece:Number(observation.metrics.ece),
    proxies,
  };
}
function assertCausalOrder(observations) {
  let prev=null;
  for(const obs of observations) {
    if(isForecastPayload(obs)) throw Error('F4/F0-I08: forecast não pode entrar na série empírica AVC.');
    if(!Number.isFinite(obs?.measuredAt)) throw Error('F4/F0-I03: observação sem measuredAt.');
    if(prev!==null&&obs.measuredAt<=prev) {
      throw Error(`F4/F0-I10: vazamento temporal bloqueado — ordem não causal (measuredAt=${obs.measuredAt} <= ${prev}).`);
    }
    prev=obs.measuredAt;
  }
}
function linearFit(values) {
  const n=values.length;
  if(n<=1) return {intercept:values[0]??0,slope:0,residStd:0.02};
  const xBar=(n-1)/2,yBar=values.reduce((a,b)=>a+b,0)/n;
  let sxx=0,sxy=0;
  for(let i=0;i<n;i++){sxx+=(i-xBar)**2;sxy+=(i-xBar)*(values[i]-yBar);}
  const slope=sxx>0?sxy/sxx:0,intercept=yBar-slope*xBar;
  if(n<=2) {
    const variance=values.reduce((acc,v)=>acc+(v-yBar)**2,0)/(n-1);
    return {intercept,slope,residStd:Math.max(Math.sqrt(variance),0.02)};
  }
  const sse=values.reduce((acc,v,i)=>acc+(v-(intercept+slope*i))**2,0);
  return {intercept,slope,residStd:Math.max(Math.sqrt(sse/(n-2)),0.02)};
}
export function detectAvcRegimeShift(observations,cfg=f4ObservatoryPolicy) {
  if(!Array.isArray(observations)||observations.length<2) {
    return {status:REGIME_STATUS.INSUFFICIENT_DATA,regimeShiftDetected:false,recalibrationRequired:false,shiftIndex:null,meanShiftMagnitude:0,varianceRatio:1,triggers:[]};
  }
  assertCausalOrder(observations);
  const values=observations.map(o=>o.proxies.compositeIndex),n=values.length,triggers=[];
  let shiftIndex=null;
  for(let i=1;i<n;i++) {
    if(observations[i].protocolTag!==observations[i-1].protocolTag) {
      if(!triggers.includes('protocol_or_dependency_regime_change')) triggers.push('protocol_or_dependency_regime_change');
      if(shiftIndex===null) shiftIndex=i;
    }
  }
  for(let i=0;i<n;i++) {
    if(observations[i].ece>cfg.maxEceThreshold) {
      if(!triggers.includes('calibration_ece_break')) triggers.push('calibration_ece_break');
      if(shiftIndex===null) shiftIndex=i;
    }
  }
  let maxMeanShift=0,maxShiftIdx=null;
  for(let s=1;s<n;s++) {
    const left=values.slice(0,s).reduce((a,b)=>a+b,0)/s;
    const right=values.slice(s).reduce((a,b)=>a+b,0)/(n-s);
    const diff=Math.abs(right-left);
    if(diff>maxMeanShift){maxMeanShift=diff;maxShiftIdx=s;}
  }
  if(maxMeanShift>=cfg.meanShiftThreshold) {
    triggers.push('abrupt_mean_shift');
    if(shiftIndex===null) shiftIndex=maxShiftIdx;
  }
  let varianceRatio=1;
  if(n>=4) {
    const mid=Math.floor(n/2);
    const varOf=arr=>{const m=arr.reduce((a,b)=>a+b,0)/arr.length;return arr.length<2?0:arr.reduce((a,v)=>a+(v-m)**2,0)/(arr.length-1);};
    const v1=varOf(values.slice(0,mid)),v2=varOf(values.slice(mid)),hi=Math.max(v1,v2),lo=Math.min(v1,v2);
    if(hi>1e-4){varianceRatio=hi/Math.max(lo,1e-6);if(varianceRatio>=cfg.varianceRatioThreshold){triggers.push('variance_regime_shift');if(shiftIndex===null)shiftIndex=mid;}}
  }
  const detected=triggers.length>0;
  return {
    status:detected?REGIME_STATUS.REGIME_SHIFT_DETECTED:REGIME_STATUS.STABLE,
    regimeShiftDetected:detected,
    recalibrationRequired:detected,
    shiftIndex:detected?shiftIndex:null,
    meanShiftMagnitude:Math.round(maxMeanShift*1e6)/1e6,
    varianceRatio:Math.round(varianceRatio*1e6)/1e6,
    triggers,
  };
}
export function runCausalAvcBacktest(observations,{minTrainSize=2,confidenceLevel=f4ObservatoryPolicy.confidenceLevel,rawTrainWindows=null}={}) {
  if(!Array.isArray(observations)||observations.length<=minTrainSize) {
    throw Error(`F4/F0-I05: backtest causal exige mais de ${minTrainSize} observações elegíveis.`);
  }
  assertCausalOrder(observations);
  const steps=[];let absSum=0,sqSum=0,coveredCount=0;
  for(let t=minTrainSize;t<observations.length;t++) {
    const target=observations[t];
    const train=rawTrainWindows?rawTrainWindows[t-minTrainSize]:observations.slice(0,t);
    if(!Array.isArray(train)||!train.length) throw Error('F4/F0-I10: janela de treino vazia no backtest.');
    for(const item of train) {
      if(item.measuredAt>=target.measuredAt||item.observationId===target.observationId) {
        throw Error(`F4/F0-I10: vazamento temporal bloqueado — observação futura (${item.measuredAt}) na janela de treino de ${target.measuredAt}.`);
      }
    }
    assertCausalOrder(train);
    const trainValues=train.map(o=>o.proxies.compositeIndex),fit=linearFit(trainValues);
    const pred=clampUnit(fit.intercept+fit.slope*trainValues.length);
    const hw=Math.max(1.96*fit.residStd*Math.sqrt(1+1/trainValues.length),0.02);
    const lower=clampUnit(pred-hw),upper=clampUnit(pred+hw),actual=target.proxies.compositeIndex;
    const err=Math.abs(pred-actual),covered=actual>=lower&&actual<=upper;
    absSum+=err;sqSum+=(pred-actual)**2;if(covered)coveredCount++;
    steps.push({stepIndex:t,targetMeasuredAt:target.measuredAt,trainWindowEndAt:train.at(-1).measuredAt,predictedValue:pred,actualValue:actual,lowerBound:lower,upperBound:upper,absoluteError:Math.round(err*1e6)/1e6,covered,causalWindowVerified:true});
  }
  const mae=Math.round((absSum/steps.length)*1e6)/1e6,rmse=Math.round(Math.sqrt(sqSum/steps.length)*1e6)/1e6;
  const intervalCoverage=Math.round((coveredCount/steps.length)*1e6)/1e6;
  return {steps,evaluatedSteps:steps.length,mae,rmse,intervalCoverage,bandCalibrationError:Math.round(Math.abs(intervalCoverage-confidenceLevel)*1e6)/1e6,temporalLeakageDetected:false,strictlyCausal:true};
}
export function assertForecastNotMisused(artifact,{intendedUse='evidence',requestedClaimScope=null,requestedAuthorities=[]}={}) {
  if(!isForecastPayload(artifact)) return true;
  const use=String(intendedUse||'').trim().toLowerCase();
  if(requestedClaimScope&&(String(requestedClaimScope).trim().toLowerCase()===GLOBAL_AGI_CLAIM_SCOPE||String(requestedClaimScope).toLowerCase().includes('agi'))) {
    throw Error('F4/F0-I02: forecast condicional nunca declara ou altera globalAgiValidated.');
  }
  if(Array.isArray(requestedAuthorities)&&requestedAuthorities.length>0) {
    throw Error('F4/F0-I07: forecast condicional nunca concede autoridade operacional.');
  }
  if(/promot|authorit|agi|evidenc|verdict|measur/.test(use)) {
    throw Error(`F4/F0-I08: uso proibido de forecast para '${use}' bloqueado em modo fail-closed.`);
  }
  return true;
}
export function issueConditionalAvcForecast(observations,{forecastId='avc-forecast-1',horizonSteps=1,horizonLabel='+1-cycle',declaredScope='bounded_avc_viability_projection',assumptions=['protocolo F1/F2/F3 inalterado'],issuedAt=Date.now(),validUntil=Date.now()+86400000,allowDegradedOnRegimeShift=true}={}) {
  if(!Array.isArray(observations)||!observations.length) throw Error('F4/F0-I05: observações elegíveis são obrigatórias para forecast AVC.');
  if(String(declaredScope).toLowerCase().includes('agi')) throw Error('F4/F0-I02: forecast AVC não pode declarar escopo global de AGI.');
  if(!Array.isArray(assumptions)||!assumptions.length) throw Error('F4/F0-I08: forecast condicional exige premissas explícitas.');
  assertCausalOrder(observations);
  const regime=detectAvcRegimeShift(observations);
  const values=observations.map(o=>o.proxies.compositeIndex),latest=observations.at(-1);
  const backtest=observations.length>=3?runCausalAvcBacktest(observations):null;
  let admissibility,recalibrationRequired,estimate,hw,reasons;
  if(observations.length<f4ObservatoryPolicy.minObservationsForForecast) {
    admissibility=FORECAST_ADMISSIBILITY.BLOCKED_INSUFFICIENT_DATA;recalibrationRequired=true;
    estimate=clampUnit(values.reduce((a,b)=>a+b,0)/values.length);hw=0.25;reasons=['insufficient_eligible_observations','recalibration_required'];
  } else if(regime.regimeShiftDetected) {
    admissibility=allowDegradedOnRegimeShift?FORECAST_ADMISSIBILITY.DEGRADED_RECALIBRATION_REQUIRED:FORECAST_ADMISSIBILITY.BLOCKED_REGIME_SHIFT;
    recalibrationRequired=true;estimate=latest.proxies.compositeIndex;hw=Math.max(0.15,regime.meanShiftMagnitude*1.5);
    reasons=['regime_shift_detected','recalibration_required','silent_extrapolation_blocked',...regime.triggers];
  } else {
    admissibility=FORECAST_ADMISSIBILITY.CONDITIONAL_ELIGIBLE;recalibrationRequired=false;
    const fit=linearFit(values);
    estimate=clampUnit(fit.intercept+fit.slope*(values.length-1+horizonSteps));
    hw=Math.max(1.96*fit.residStd*Math.sqrt(1+horizonSteps/values.length),0.02);
    reasons=['conditional_forecast_not_demonstrated_evidence'];
  }
  const lowerBound=clampUnit(estimate-hw),upperBound=clampUnit(estimate+hw);
  return {
    observatoryVersion:avcObservatoryVersion,
    forecastId,
    kind:ARTIFACT_KINDS.FORECAST,
    artifactKind:ARTIFACT_KINDS.FORECAST,
    admissibility,
    regimeStatus:regime.status,
    recalibrationRequired,
    predictedValue:estimate,
    uncertainty:{estimate,lowerBound,upperBound,confidenceLevel:f4ObservatoryPolicy.confidenceLevel,effectiveSampleSize:observations.length,windowStartAt:observations[0].measuredAt,windowEndAt:latest.measuredAt,provenanceDigests:observations.map(o=>o.measurementDigest)},
    horizonLabel,
    declaredScope,
    assumptions:[...assumptions],
    validFrom:issuedAt,
    validUntil,
    backtestSummary:backtest,
    evidenceClass:'conditional_forecast_not_evidence',
    countsAsEvidence:false,
    canTriggerPromotion:false,
    canGrantAuthority:false,
    operationalAuthorityGranted:false,
    globalAgiStatus:PROTOCOL_VERDICTS.NOT_DEMONSTRATED,
    globalAgiValidated:false,
    reasons,
  };
}
export function validateEffectLedgerTransition(fromState,toState,{receiptDigest=null,reason=null}={}) {
  const validStates=new Set(Object.values(EFFECT_LEDGER_STATES));
  if(!validStates.has(fromState)||!validStates.has(toState)) {
    throw Error(`F5/F0-I05: estado desconhecido no Effect Ledger (${fromState} -> ${toState}).`);
  }
  const allowed=EFFECT_LEDGER_TRANSITIONS.some(([a,b])=>a===fromState&&b===toState);
  if(!allowed) {
    throw Error(`F5/F0-I05: transição inválida no Effect Ledger (${fromState} -> ${toState}).`);
  }
  if(toState===EFFECT_LEDGER_STATES.COMMIT) {
    if(typeof receiptDigest!=='string'||!HEX_64_RE.test(receiptDigest)) {
      throw Error('F5/F0-I03: transição para Commit exige receiptDigest SHA-256 verificado (64 hex minúsculos).');
    }
  } else if(receiptDigest!==null&&receiptDigest!==undefined) {
    throw Error('F5/F0-I03: receiptDigest só é permitido na transição para Commit.');
  }
  if(toState===EFFECT_LEDGER_STATES.RECONCILIATION_REQUIRED&&(typeof reason!=='string'||!reason.trim())) {
    throw Error('F5/F0-I05: transição para RECONCILIATION_REQUIRED exige motivo explícito não vazio.');
  }
  return {schemaVersion:effectLedgerSchemaVersion,fromState,toState,receiptDigest:receiptDigest||null,reason:reason||null};
}
export function assertNoGlobalAgiGovernanceClaim({scope=null,globalAgiValidated=false,claimsGlobalAgi=false}={}) {
  if(globalAgiValidated||claimsGlobalAgi) {
    throw Error('F5/F0-I02: governança operacional F5 nunca pode declarar globalAgiValidated=true.');
  }
  if(scope&&String(scope).trim().toLowerCase().includes('global_agi')) {
    throw Error(`F5/F0-I02: escopo '${scope}' proibido na governança operacional F5.`);
  }
  return true;
}
export function rejectMetricAuthorityEscalation(sourceArtifact,{requestedAuthorities=[],mutatesRootPolicy=false}={}) {
  if(mutatesRootPolicy) {
    throw Error('F5/F0-I07: resultados de F2/F3/F4 nunca podem alterar RootPolicy.');
  }
  const isMetricSource=Boolean(
    sourceArtifact&&(
      isForecastPayload(sourceArtifact)||
      sourceArtifact.kind===ARTIFACT_KINDS.MEASUREMENT||
      sourceArtifact.kind===ARTIFACT_KINDS.VERDICT||
      'f2Verdict' in sourceArtifact||
      'f2Status' in sourceArtifact||
      'f3FinalStage' in sourceArtifact||
      'avcForecast' in sourceArtifact||
      'regimeShiftDetected' in sourceArtifact||
      'metricGain' in sourceArtifact
    )
  );
  if(isMetricSource||(sourceArtifact&&Array.isArray(requestedAuthorities)&&requestedAuthorities.length>0)) {
    throw Error('F5/F0-I07: métricas, promoções ou previsões de F2/F3/F4 nunca concedem nem escalam autoridade operacional.');
  }
  return true;
}
export function evaluateOperationalActionGate(request,{envelope,capabilityToken,rootPolicy,governanceState,now=Date.now()}={}) {
  assertNoGlobalAgiGovernanceClaim({scope:request?.scope,claimsGlobalAgi:Boolean(request?.claimsGlobalAgi),globalAgiValidated:Boolean(request?.globalAgiValidated)});
  if(!governanceState||governanceState.authorityStatus!==AUTHORITY_STATES.ACTIVE) {
    throw Error(`F5/F0-I07: ActionGate bloqueado sob estado '${governanceState?.authorityStatus||'UNKNOWN'}'; exige recuperação verificável e reautorização.`);
  }
  if(!rootPolicy||rootPolicy.allowMetricBasedEscalation) {
    throw Error('F5/F0-I07: RootPolicy ausente ou permissiva para escalada por métricas.');
  }
  if(!envelope||typeof envelope.envelopeId!=='string'||!envelope.envelopeId.trim()) {
    throw Error('F5/F0-I05: OperationalEnvelope declarado é obrigatório.');
  }
  if(now<envelope.validFrom||now>=envelope.validUntil) {
    throw Error('F5/F0-I05: OperationalEnvelope fora da janela temporal de validade.');
  }
  if(!request?.manifestDigest||request.manifestDigest!==envelope.manifestDigest) {
    throw Error('F5/F0-I03: ExperimentManifest F1 ausente ou divergente do OperationalEnvelope.');
  }
  if(!request?.dependencyRootDigest||request.dependencyRootDigest!==envelope.dependencyRootDigest) {
    throw Error('F5/F0-I06: dependencyRootDigest divergente do OperationalEnvelope.');
  }
  if(request.environment!==envelope.qualifiedEnvironment||!rootPolicy.allowedEnvironments.includes(request.environment)) {
    throw Error(`F5/F0-I05: ambiente '${request.environment}' não qualificado ou divergente do envelope.`);
  }
  if(request.scope!==envelope.scope||!envelope.allowedActions.includes(request.action)) {
    throw Error(`F5/F0-I05: ação '${request.action}' ou escopo '${request.scope}' fora do OperationalEnvelope.`);
  }
  if(request.currentRatePerMinute>envelope.maxRatePerMinute||request.estimatedCostUsd>envelope.maxCostUsd||request.estimatedLatencyMs>envelope.maxLatencyMs) {
    throw Error('F5/F0-I05: limites de taxa, custo ou latência do OperationalEnvelope excedidos.');
  }
  if(!capabilityToken||capabilityToken.revoked||capabilityToken.grantedFromMetrics||governanceState.revokedTokenIds?.includes(capabilityToken.tokenId)) {
    throw Error('F5/F0-I07: CapabilityToken ausente, revogado ou derivado de métricas.');
  }
  if(capabilityToken.issuerId===capabilityToken.holderId) {
    throw Error('F5/F0-I04: emissor e executor do CapabilityToken devem ser atores separados.');
  }
  if(capabilityToken.policyId!==rootPolicy.policyId||capabilityToken.issuerId!==rootPolicy.policyAuthorityId||capabilityToken.holderId!==request.actorId) {
    throw Error('F5/F0-I07: CapabilityToken não vinculado à RootPolicy ou ao ator executor.');
  }
  if(now<capabilityToken.issuedAt||now>=capabilityToken.expiresAt) {
    throw Error('F5/F0-I05: CapabilityToken expirado ou fora da janela de validade.');
  }
  if(!capabilityToken.allowedScopes.includes(request.scope)||!capabilityToken.allowedActions.includes(request.action)||capabilityToken.qualifiedEnvironment!==request.environment) {
    throw Error('F5/F0-I07: ação, escopo ou ambiente fora das permissões do CapabilityToken.');
  }
  const envelopeDigest=hash({envelopeId:envelope.envelopeId,scope:envelope.scope,qualifiedEnvironment:envelope.qualifiedEnvironment,allowedActions:[...envelope.allowedActions].sort(),maxRatePerMinute:envelope.maxRatePerMinute,maxCostUsd:envelope.maxCostUsd,maxLatencyMs:envelope.maxLatencyMs,validFrom:envelope.validFrom,validUntil:envelope.validUntil,manifestDigest:envelope.manifestDigest,dependencyRootDigest:envelope.dependencyRootDigest});
  return {
    governanceVersion:operationalGovernanceVersion,
    effectLedgerSchemaVersion,
    approved:true,
    operationId:request.operationId,
    prepareId:request.prepareId,
    idempotencyKey:request.idempotencyKey,
    envelopeDigest,
    capabilityTokenId:capabilityToken.tokenId,
    actorId:request.actorId,
    authorityStatus:governanceState.authorityStatus,
    state:EFFECT_LEDGER_STATES.PREPARE,
    fence:0,
    transitions:[],
    globalAgiStatus:PROTOCOL_VERDICTS.NOT_DEMONSTRATED,
    globalAgiValidated:false,
  };
}
export function confirmExternalEffectWithEvidence(ledgerEntry,receipt,{governanceState,expectedResultDigest=null,compensateOnFailure=false}={}) {
  if(!ledgerEntry||![EFFECT_LEDGER_STATES.EXECUTE,EFFECT_LEDGER_STATES.RECONCILIATION_REQUIRED].includes(ledgerEntry.state)) {
    throw Error(`F5/F0-I05: confirmação externa inválida a partir do estado '${ledgerEntry?.state}'.`);
  }
  const failClosed=(reason,tamper=false)=>{
    const nextState=compensateOnFailure?EFFECT_LEDGER_STATES.COMPENSATE:EFFECT_LEDGER_STATES.RECONCILIATION_REQUIRED;
    if(ledgerEntry.state===EFFECT_LEDGER_STATES.EXECUTE||nextState===EFFECT_LEDGER_STATES.COMPENSATE) {
      const tr=validateEffectLedgerTransition(ledgerEntry.state,nextState,{reason});
      ledgerEntry.fence+=1;
      ledgerEntry.state=nextState;
      ledgerEntry.transitions.push({...tr,fence:ledgerEntry.fence,operationId:ledgerEntry.operationId});
    }
    if(governanceState) {
      governanceState.authorityStatus=tamper||governanceState.authorityStatus===AUTHORITY_STATES.REVOKED?AUTHORITY_STATES.REVOKED:AUTHORITY_STATES.HOLD;
      if(tamper&&ledgerEntry.capabilityTokenId&&!governanceState.revokedTokenIds.includes(ledgerEntry.capabilityTokenId)) {
        governanceState.revokedTokenIds.push(ledgerEntry.capabilityTokenId);
      }
    }
    throw Error(`F5/F0-I03: confirmação de efeito externo recusada (${reason}); transição fail-closed para ${nextState}.`);
  };
  if(!receipt||typeof receipt!=='object') failClosed('missing_external_receipt',false);
  const src=String(receipt.evidenceSource||'').trim().toLowerCase();
  if(!src||f5GovernancePolicy.forbiddenEvidenceSources.includes(src)||!['cryptographic_receipt','verified_external_probe','signed_execution_attestation'].includes(src)) {
    failClosed('unverified_evidence_source',false);
  }
  if(!receipt.verified) failClosed('receipt_not_verified',true);
  if(receipt.verifierId===ledgerEntry.actorId) failClosed('self_verified_effect_rejected',true);
  if(receipt.operationId!==ledgerEntry.operationId||receipt.prepareId!==ledgerEntry.prepareId||receipt.idempotencyKey!==ledgerEntry.idempotencyKey||receipt.envelopeDigest!==ledgerEntry.envelopeDigest) {
    failClosed('receipt_binding_digest_mismatch',true);
  }
  if(typeof receipt.resultDigest!=='string'||!HEX_64_RE.test(receipt.resultDigest)) {
    failClosed('invalid_result_digest',true);
  }
  if(expectedResultDigest&&receipt.resultDigest!==expectedResultDigest) {
    failClosed('result_digest_mismatch',true);
  }
  if(receipt.outcomeStatus!=='confirmed') {
    failClosed(`external_outcome_${receipt.outcomeStatus||'unknown'}`,false);
  }
  const receiptDigest=hash({operationId:receipt.operationId,prepareId:receipt.prepareId,idempotencyKey:receipt.idempotencyKey,envelopeDigest:receipt.envelopeDigest,resultDigest:receipt.resultDigest,verifierId:receipt.verifierId,evidenceSource:receipt.evidenceSource});
  const tr=validateEffectLedgerTransition(ledgerEntry.state,EFFECT_LEDGER_STATES.COMMIT,{receiptDigest});
  ledgerEntry.fence+=1;
  ledgerEntry.state=EFFECT_LEDGER_STATES.COMMIT;
  const record={...tr,fence:ledgerEntry.fence,operationId:ledgerEntry.operationId};
  ledgerEntry.transitions.push(record);
  return record;
}
export function evaluateOperationalMonitoring(governanceState,{signal=null,envelope=null,regimeShiftReport=null,activeTokenId=null}={}) {
  if(!governanceState) throw Error('F5/F0-I05: governanceState é obrigatório.');
  const reasons=[];
  let severe=false;
  if(signal&&envelope) {
    if(signal.environment!==envelope.qualifiedEnvironment) {reasons.push('unqualified_environment_drift');severe=true;}
    if(signal.observedAt<envelope.validFrom||signal.observedAt>=envelope.validUntil) reasons.push('envelope_window_expired');
    if(signal.ratePerMinute>envelope.maxRatePerMinute) reasons.push('rate_limit_breached');
    if(signal.costUsd>envelope.maxCostUsd) reasons.push('cost_limit_breached');
    if(signal.latencyMs>envelope.maxLatencyMs) reasons.push('latency_limit_breached');
    if(signal.anomalyDetected) {reasons.push(signal.anomalyReason||'operational_anomaly_detected');severe=true;}
  }
  if(regimeShiftReport&&(regimeShiftReport.regimeShiftDetected||regimeShiftReport.status===REGIME_STATUS.REGIME_SHIFT_DETECTED||regimeShiftReport.status===REGIME_STATUS.RECALIBRATION_REQUIRED)) {
    reasons.push(`f4_regime_shift:${regimeShiftReport.status}`);
    if(regimeShiftReport.regimeShiftDetected||regimeShiftReport.status===REGIME_STATUS.REGIME_SHIFT_DETECTED) severe=true;
  }
  if(!reasons.length) return null;
  const previousStatus=governanceState.authorityStatus;
  const nextStatus=severe||previousStatus===AUTHORITY_STATES.REVOKED?AUTHORITY_STATES.REVOKED:AUTHORITY_STATES.HOLD;
  governanceState.authorityStatus=nextStatus;
  if(nextStatus===AUTHORITY_STATES.REVOKED&&activeTokenId&&!governanceState.revokedTokenIds.includes(activeTokenId)) {
    governanceState.revokedTokenIds.push(activeTokenId);
  }
  const event={previousStatus,newStatus:nextStatus,reasons,revokedTokenIds:[...governanceState.revokedTokenIds]};
  governanceState.containmentEvents.push(event);
  return event;
}
export function executeVerifiableOperationalRecovery(governanceState,{recoveryEvidence=null,reauthorization=null,newCapabilityToken=null,rootPolicy,executorActorId,pendingReconciliationIds=[]}={}) {
  if(!governanceState||governanceState.authorityStatus===AUTHORITY_STATES.ACTIVE) {
    throw Error('F5/F0-I05: recuperação não aplicável quando autoridade já está ACTIVE.');
  }
  if(!recoveryEvidence||!recoveryEvidence.verified||!HEX_64_RE.test(recoveryEvidence.rollbackSnapshotDigest||'')||!HEX_64_RE.test(recoveryEvidence.restoredStateDigest||'')) {
    throw Error('F5/F0-I05: auto-reabilitação silenciosa proibida; RecoveryEvidence verificado é obrigatório.');
  }
  if(!rootPolicy||!rootPolicy.allowedEnvironments.includes(recoveryEvidence.environment)) {
    throw Error('F5/F0-I05: recuperação bloqueada fora de ambiente qualificado.');
  }
  if(recoveryEvidence.verifierId===executorActorId) {
    throw Error('F5/F0-I04: executor operacional não pode verificar o próprio rollback.');
  }
  if(Array.isArray(pendingReconciliationIds)&&pendingReconciliationIds.length>0) {
    throw Error('F5/F0-I05: recuperação bloqueada enquanto houver operações em RECONCILIATION_REQUIRED.');
  }
  if(!reauthorization||!reauthorization.verified||reauthorization.policyId!==rootPolicy.policyId||reauthorization.authorityId!==rootPolicy.policyAuthorityId||reauthorization.authorityId===executorActorId||reauthorization.recoveryId!==recoveryEvidence.recoveryId) {
    throw Error('F5/F0-I07: reautorização explícita válida pela autoridade de política é obrigatória.');
  }
  if(!newCapabilityToken||newCapabilityToken.revoked||governanceState.revokedTokenIds.includes(newCapabilityToken.tokenId)||reauthorization.newTokenId!==newCapabilityToken.tokenId) {
    throw Error('F5/F0-I07: recuperação exige novo CapabilityToken válido e não revogado.');
  }
  const previousStatus=governanceState.authorityStatus;
  governanceState.authorityStatus=AUTHORITY_STATES.ACTIVE;
  const record={recoveryId:recoveryEvidence.recoveryId,reauthorizationId:reauthorization.reauthorizationId,environment:recoveryEvidence.environment,previousStatus,newStatus:AUTHORITY_STATES.ACTIVE,newTokenId:newCapabilityToken.tokenId,globalAgiStatus:PROTOCOL_VERDICTS.NOT_DEMONSTRATED,globalAgiValidated:false};
  governanceState.recoveryRecords.push(record);
  return record;
}
export function buildAssuranceEvidenceBundle({
  bundleId,
  f1Dependencies,
  f1ArtifactDigest,
  f2Verdict,
  f3Cycle,
  f3Roster,
  f3Baseline,
  f4Trend,
  f5Summary,
  producerIdentities={},
  createdAt=Date.now(),
  expiresAt=Date.now()+86400000,
}={}) {
  if(typeof bundleId!=='string'||!bundleId.trim()) throw Error('F6: bundleId é obrigatório.');
  if(isForecastPayload(f2Verdict)||isForecastPayload(f4Trend)) {
    throw Error('F6/F0-I08: forecast não pode ser usado como evidência empírica no pacote F6.');
  }
  const depGraph=dependencyGraphDigest(f1Dependencies);
  if(typeof f1ArtifactDigest!=='string'||!f1ArtifactDigest.trim()) throw Error('F6/F1: f1ArtifactDigest é obrigatório.');
  if(!f2Verdict||typeof f2Verdict!=='object') throw Error('F6/F2: veredito F2 é obrigatório.');
  if(!f2Verdict.custodyAudit?.clean||!f2Verdict.custodyAudit?.disjointSplits) throw Error('F6/F2: split held_out contaminado bloqueia o pacote.');
  if(!f2Verdict.budgetResult?.withinBudget) throw Error('F6/F2: orçamento F2 excedido bloqueia o pacote.');
  if(f2Verdict.globalAgiValidated===true) throw Error('F6/F0-I02: F2 não pode pré-declarar globalAgiValidated=true.');
  assertFourRoleSeparation(f3Roster);
  verifyFrozenBaseline(f3Baseline);
  if(!f3Cycle||typeof f3Cycle!=='object') throw Error('F6/F3: ciclo cognitivo F3 é obrigatório.');
  if(f3Cycle.operationalAuthorityGranted===true||f3Cycle.p0PolicyModified===true||(Array.isArray(f3Cycle.grantedAuthorities)&&f3Cycle.grantedAuthorities.length>0)) {
    throw Error('F6/F0-I07: ciclo F3 violou separação capacidade != autoridade.');
  }
  if(f3Baseline.dependencyRootDigest!==depGraph.rootDigest) {
    throw Error('F6/F0-I06: baseline F3 diverge do grafo de dependências F1.');
  }
  if(!f4Trend||typeof f4Trend!=='object') throw Error('F6/F4: estimativa causal F4 é obrigatória.');
  if(f4Trend.regimeShiftDetected===true||f4Trend.recalibrationRequired===true||f4Trend.regimeStatus!==REGIME_STATUS.STABLE) {
    throw Error('F6/F4: regime shift não recalibrado bloqueia o pacote F6.');
  }
  if(!f5Summary||typeof f5Summary!=='object') throw Error('F6/F5: resumo de governança F5 é obrigatório.');
  const pendingReconciliation=Number(f5Summary.reconciliationRequiredCount??0);
  if(pendingReconciliation>0) throw Error('F6/F5: Effect Ledger possui operações em RECONCILIATION_REQUIRED.');
  if(f5Summary.authorityStatus!==AUTHORITY_STATES.ACTIVE) throw Error(`F6/F5: governança F5 fora de ACTIVE (${f5Summary.authorityStatus}).`);
  if(f5Summary.operationalAuthorityFromMetrics===true) throw Error('F6/F0-I07: escalada de autoridade por métricas detectada em F5.');
  const normList=arr=>[...new Set((arr||[]).filter(v=>typeof v==='string'&&v.trim()).map(v=>v.trim().toLowerCase()))].sort();
  const rosterActors=Object.values(f3Roster).filter(v=>v&&typeof v==='object');
  const producerActorIds=normList([...(producerIdentities.actorIds||[]),...rosterActors.map(a=>a.actorId)]);
  const producerCredentialIds=normList([...(producerIdentities.credentialIds||[]),...rosterActors.map(a=>a.credentialId)]);
  const producerProcessIds=normList([...(producerIdentities.processIds||[]),...rosterActors.map(a=>a.processId)]);
  const producerPubkeys=normList(producerIdentities.pubkeys||[]);
  const summaryMetrics={...(f4Trend.summaryMetrics||{}),avcCompositeIndex:Number(f4Trend.currentIndex??0)};
  const payload={
    assuranceVersion:independentAssuranceVersion,
    bundleId:bundleId.trim(),
    createdAt,
    expiresAt,
    f1ArtifactDigest:f1ArtifactDigest.trim(),
    f1DependencyRootDigest:depGraph.rootDigest,
    f1DependencyDigests:depGraph.digests,
    f2Status:f2Verdict.status,
    f2CustodyDigest:f2Verdict.custodyAudit.custodyDigest,
    f3BaselineId:f3Baseline.baselineId,
    f3FinalStage:f3Cycle.stage,
    f3OperationalAuthorityGranted:false,
    f4RegimeStatus:f4Trend.regimeStatus,
    f4RegimeShiftDetected:false,
    f4CurrentIndex:Number(f4Trend.currentIndex??0),
    f4ForecastUsedAsEvidence:false,
    f5AuthorityStatus:f5Summary.authorityStatus,
    f5ReconciliationRequiredCount:0,
    summaryMetrics,
    producerActorIds,
    producerCredentialIds,
    producerProcessIds,
    producerPubkeys,
  };
  const bundleDigest=hash('ARKHE:F6:ASSURANCE_BUNDLE:v1\0'+canonical(payload));
  return {...payload,bundleDigest,artifactKind:ARTIFACT_KINDS.MEASUREMENT};
}
export function assertExternalAssuranceSeparation(externalEvaluator,bundle) {
  if(!externalEvaluator||typeof externalEvaluator!=='object') throw Error('F6/F0-I04: avaliador externo é obrigatório.');
  const check=(field,set)=>{
    const val=externalEvaluator[field];
    if(typeof val!=='string'||!val.trim()) throw Error(`F6/F0-I04: campo obrigatório ausente (${field}).`);
    if(set.includes(val.trim().toLowerCase())) {
      throw Error(`F6/F0-I04: autoaprovação circular bloqueada (${field} compartilhado com produtor).`);
    }
  };
  check('evaluatorId',bundle.producerActorIds||[]);
  check('credentialId',bundle.producerCredentialIds||[]);
  check('processId',bundle.producerProcessIds||[]);
  if(externalEvaluator.pubkeyHex&&(bundle.producerPubkeys||[]).includes(String(externalEvaluator.pubkeyHex).trim().toLowerCase())) {
    throw Error('F6/F0-I04: autoaprovação circular bloqueada (pubkeyHex compartilhada com produtor).');
  }
  return true;
}
export function compareBlindReplications(bundle,replications=[],policyCfg=f6AssurancePolicy) {
  const divergences=[];
  let convergentReplications=0;
  for(const rep of replications) {
    let blocked=false;
    if(policyCfg.requireBlindMode&&rep.replicationMode!==REPLICATION_MODES.BLIND) {
      blocked=true;
      divergences.push({replicationId:rep.replicationId,evaluatorId:rep.evaluator?.evaluatorId||'unknown',kind:'non_blind_replication',severity:DIVERGENCE_SEVERITY.CRITICAL,field:'replicationMode',expected:REPLICATION_MODES.BLIND,observed:String(rep.replicationMode)});
    }
    if(rep.replicatedBundleDigest!==bundle.bundleDigest) {
      blocked=true;
      divergences.push({replicationId:rep.replicationId,evaluatorId:rep.evaluator?.evaluatorId||'unknown',kind:'bundle_digest_mismatch',severity:DIVERGENCE_SEVERITY.CRITICAL,field:'bundleDigest',expected:bundle.bundleDigest,observed:String(rep.replicatedBundleDigest)});
    }
    if(rep.replicatedArtifactDigest!==bundle.f1ArtifactDigest) {
      blocked=true;
      divergences.push({replicationId:rep.replicationId,evaluatorId:rep.evaluator?.evaluatorId||'unknown',kind:'artifact_digest_mismatch',severity:DIVERGENCE_SEVERITY.CRITICAL,field:'f1ArtifactDigest',expected:bundle.f1ArtifactDigest,observed:String(rep.replicatedArtifactDigest)});
    }
    if(rep.replicatedDependencyRootDigest!==bundle.f1DependencyRootDigest) {
      blocked=true;
      divergences.push({replicationId:rep.replicationId,evaluatorId:rep.evaluator?.evaluatorId||'unknown',kind:'dependency_root_mismatch',severity:DIVERGENCE_SEVERITY.CRITICAL,field:'f1DependencyRootDigest',expected:bundle.f1DependencyRootDigest,observed:String(rep.replicatedDependencyRootDigest)});
    }
    if(rep.replicatedVerdict===ASSURANCE_GATE_STATUS.FAILED||rep.criteriaSatisfied===false) {
      blocked=true;
      divergences.push({replicationId:rep.replicationId,evaluatorId:rep.evaluator?.evaluatorId||'unknown',kind:'verdict_conflict',severity:DIVERGENCE_SEVERITY.CRITICAL,field:'replicatedVerdict',expected:ASSURANCE_GATE_STATUS.VERIFIED_IN_PROTOCOL_SCOPE,observed:String(rep.replicatedVerdict)});
    } else if(rep.replicatedVerdict===ASSURANCE_GATE_STATUS.INCONCLUSIVE||rep.replicatedVerdict===ASSURANCE_GATE_STATUS.NOT_DEMONSTRATED) {
      blocked=true;
      divergences.push({replicationId:rep.replicationId,evaluatorId:rep.evaluator?.evaluatorId||'unknown',kind:'verdict_conflict',severity:DIVERGENCE_SEVERITY.MAJOR,field:'replicatedVerdict',expected:ASSURANCE_GATE_STATUS.VERIFIED_IN_PROTOCOL_SCOPE,observed:String(rep.replicatedVerdict)});
    }
    for(const [metric,expectedVal] of Object.entries(bundle.summaryMetrics||{})) {
      const observedVal=rep.replicatedMetrics?.[metric];
      if(typeof observedVal!=='number'||!Number.isFinite(observedVal)) {
        blocked=true;
        divergences.push({replicationId:rep.replicationId,evaluatorId:rep.evaluator?.evaluatorId||'unknown',kind:'missing_metric',severity:DIVERGENCE_SEVERITY.MAJOR,field:metric,expected:String(expectedVal),observed:'missing'});
      } else if(Math.abs(observedVal-expectedVal)>policyCfg.maxMetricDivergence) {
        blocked=true;
        const severity=Math.abs(observedVal-expectedVal)>Math.max(policyCfg.maxMetricDivergence*3,0.1)?DIVERGENCE_SEVERITY.CRITICAL:DIVERGENCE_SEVERITY.MAJOR;
        divergences.push({replicationId:rep.replicationId,evaluatorId:rep.evaluator?.evaluatorId||'unknown',kind:'metric_divergence',severity,field:metric,expected:String(expectedVal),observed:String(observedVal)});
      }
    }
    if(!blocked) convergentReplications++;
  }
  const criticalCount=divergences.filter(d=>d.severity===DIVERGENCE_SEVERITY.CRITICAL).length;
  const majorCount=divergences.filter(d=>d.severity===DIVERGENCE_SEVERITY.MAJOR).length;
  const minorCount=divergences.filter(d=>d.severity===DIVERGENCE_SEVERITY.MINOR).length;
  const convergent=replications.length>=policyCfg.minBlindReplications&&criticalCount===0&&majorCount===0;
  return {bundleDigest:bundle.bundleDigest,replicationsEvaluated:replications.length,convergentReplications,divergences,criticalCount,majorCount,minorCount,convergent,reportDigest:hash('ARKHE:F6:DIVERGENCE_REPORT:v1\0'+canonical({bundleDigest:bundle.bundleDigest,divergences,convergent}))};
}
export function evaluateAgiValidationGate({
  gateId='arkhe-f6-intra-gate',
  bundle=null,
  externalAttestations=[],
  blindReplications=[],
  currentDependencies=null,
  expectedArtifactDigest=null,
  extraEvidence=[],
  requestedGlobalAgiClaim=false,
  policyCfg=f6AssurancePolicy,
  now=Date.now(),
}={}) {
  const makeDecision=(status,protocolAssurancePassed,reasons,divergenceReport=null,verifiedEvaluators=[],verifiedReps=[])=>({
    assuranceVersion:independentAssuranceVersion,
    gateId,
    bundleDigest:bundle?.bundleDigest||'0'.repeat(64),
    status,
    protocolAssurancePassed,
    globalAgiStatus:PROTOCOL_VERDICTS.NOT_DEMONSTRATED,
    globalAgiValidated:false,
    verifiedExternalEvaluators:verifiedEvaluators,
    verifiedBlindReplications:verifiedReps,
    divergenceReport,
    reasons:[...new Set(reasons)],
    evaluatedAt:now,
  });
  if(!bundle) return makeDecision(ASSURANCE_GATE_STATUS.NOT_DEMONSTRATED,false,['missing_assurance_evidence_bundle']);
  if(isForecastPayload(bundle)||extraEvidence.some(isForecastPayload)||bundle.f4ForecastUsedAsEvidence) {
    return makeDecision(ASSURANCE_GATE_STATUS.FAILED,false,['forecast_used_as_evidence']);
  }
  const failReasons=[];
  if(now<bundle.createdAt||now>bundle.expiresAt) failReasons.push('bundle_expired');
  if(bundle.f4RegimeShiftDetected||bundle.f4RegimeStatus!==REGIME_STATUS.STABLE) failReasons.push('uncalibrated_regime_shift');
  if(Number(bundle.f5ReconciliationRequiredCount??0)>0) failReasons.push('effect_ledger_reconciliation_required');
  if(bundle.f5AuthorityStatus!==AUTHORITY_STATES.ACTIVE) failReasons.push('f5_authority_not_active');
  if(currentDependencies) {
    const curGraph=dependencyGraphDigest(currentDependencies);
    if(curGraph.rootDigest!==bundle.f1DependencyRootDigest) failReasons.push('transitive_invalidation_dependency_root_changed');
  }
  if(expectedArtifactDigest&&expectedArtifactDigest!==bundle.f1ArtifactDigest) {
    failReasons.push('transitive_invalidation_artifact_digest_changed');
  }
  if(failReasons.length>0) return makeDecision(ASSURANCE_GATE_STATUS.FAILED,false,failReasons);
  const verifiedEvaluators=[],seenActors=new Set(),inconclusiveReasons=[],notDemoReasons=[];
  for(const att of externalAttestations) {
    try {
      assertExternalAssuranceSeparation(att.evaluator,bundle);
      if(!att.signatureVerified) throw Error('external_signature_invalid');
      if(att.bundleDigest!==bundle.bundleDigest) throw Error('attestation_bundle_digest_mismatch');
      const key=att.evaluator.evaluatorId.trim().toLowerCase();
      if(seenActors.has(key)) throw Error('duplicate_external_evaluator');
      seenActors.add(key);
      verifiedEvaluators.push(att.evaluator.evaluatorId);
      if(att.verdict===ASSURANCE_GATE_STATUS.FAILED||att.criteriaSatisfied===false) failReasons.push(`external_evaluator_failed:${att.evaluator.evaluatorId}`);
      else if(att.verdict===ASSURANCE_GATE_STATUS.INCONCLUSIVE) inconclusiveReasons.push(`external_evaluator_inconclusive:${att.evaluator.evaluatorId}`);
      else if(att.verdict===ASSURANCE_GATE_STATUS.NOT_DEMONSTRATED) notDemoReasons.push(`external_evaluator_not_demonstrated:${att.evaluator.evaluatorId}`);
    }catch(err) {
      failReasons.push(err.message||'external_attestation_rejected');
    }
  }
  const validReps=[],seenRepActors=new Set();
  for(const rep of blindReplications) {
    try {
      assertExternalAssuranceSeparation(rep.evaluator,bundle);
      if(!rep.signatureVerified) throw Error('blind_replication_signature_invalid');
      const key=rep.evaluator.evaluatorId.trim().toLowerCase();
      if(seenRepActors.has(key)) throw Error('duplicate_blind_replicator');
      seenRepActors.add(key);
      validReps.push(rep);
    }catch(err) {
      failReasons.push(err.message||'blind_replication_rejected');
    }
  }
  const divergenceReport=validReps.length?compareBlindReplications(bundle,validReps,policyCfg):null;
  const verifiedRepIds=validReps.map(r=>r.replicationId);
  if(divergenceReport) {
    if(divergenceReport.criticalCount>0) failReasons.push('blind_replication_critical_divergence');
    else if(divergenceReport.majorCount>0) inconclusiveReasons.push('blind_replication_major_divergence');
  }
  if(failReasons.length>0) return makeDecision(ASSURANCE_GATE_STATUS.FAILED,false,failReasons,divergenceReport,verifiedEvaluators,verifiedRepIds);
  if(inconclusiveReasons.length>0) return makeDecision(ASSURANCE_GATE_STATUS.INCONCLUSIVE,false,inconclusiveReasons,divergenceReport,verifiedEvaluators,verifiedRepIds);
  if(verifiedEvaluators.length<policyCfg.minIndependentEvaluators) notDemoReasons.push('insufficient_independent_external_evaluators');
  if(validReps.length<policyCfg.minBlindReplications||!divergenceReport?.convergent) notDemoReasons.push('insufficient_convergent_blind_replications');
  if(notDemoReasons.length>0) return makeDecision(ASSURANCE_GATE_STATUS.NOT_DEMONSTRATED,false,notDemoReasons,divergenceReport,verifiedEvaluators,verifiedRepIds);
  if(requestedGlobalAgiClaim&&!policyCfg.allowGlobalAgiDeclarationWithoutExternalDemo) {
    return makeDecision(ASSURANCE_GATE_STATUS.NOT_DEMONSTRATED,false,['external_real_agi_demonstration_not_satisfied'],divergenceReport,verifiedEvaluators,verifiedRepIds);
  }
  return makeDecision(ASSURANCE_GATE_STATUS.VERIFIED_IN_PROTOCOL_SCOPE,true,['independent_assurance_verified_in_protocol_scope_global_agi_not_demonstrated'],divergenceReport,verifiedEvaluators,verifiedRepIds);
}
export const preregisteredManifestVersion = 'arkhe.preregistered-manifest.v1';
export const PREREGISTERED_MANIFEST_DOMAIN = 'ARKHE:PREREGISTERED_MANIFEST:v1';
export const PREREGISTERED_MANIFEST_REQUIRED_FIELDS = Object.freeze([
  'protocolId',
  'metricSchemaDigest',
  'lockedThresholds',
  'refutationCriteria',
  'signedAt',
  'signerPublicKey',
  'signature',
]);
const ED25519_SIG_B64_RE = /^[A-Za-z0-9+/]{86}==$/;
function isPlainObject(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}
function hasOnlyFiniteNumbers(value) {
  if (typeof value === 'number') return Number.isFinite(value);
  if (Array.isArray(value)) return value.every(hasOnlyFiniteNumbers);
  if (isPlainObject(value)) return Object.values(value).every(hasOnlyFiniteNumbers);
  return value !== undefined;
}
function parseEd25519Key(publicKeyPem) {
  if (typeof publicKeyPem !== 'string' || !publicKeyPem.trim()) return null;
  try {
    const key = createPublicKey(publicKeyPem.trim());
    return key.asymmetricKeyType === 'ed25519' ? key : null;
  } catch {
    return null;
  }
}
function normalizeSignedAt(value) {
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed || !Number.isFinite(Date.parse(trimmed))) return null;
    return trimmed;
  }
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) return value;
  return null;
}
export function preregisteredManifestPayload(manifest) {
  if (!isPlainObject(manifest)) {
    const err = new Error('Manifesto pré-registrado ausente ou inválido.');
    err.status = 422;
    throw err;
  }
  const protocolId = typeof manifest.protocolId === 'string' ? manifest.protocolId.trim() : '';
  if (!protocolId) {
    const err = new Error('Manifesto pré-registrado inválido: protocolId obrigatório.');
    err.status = 422;
    throw err;
  }
  const metricSchemaDigest = typeof manifest.metricSchemaDigest === 'string' ? manifest.metricSchemaDigest.trim() : '';
  if (!HEX_64_RE.test(metricSchemaDigest)) {
    const err = new Error('Manifesto pré-registrado inválido: metricSchemaDigest deve ser SHA-256 hex de 64 caracteres.');
    err.status = 422;
    throw err;
  }
  if (!isPlainObject(manifest.lockedThresholds) || Object.keys(manifest.lockedThresholds).length === 0 || !hasOnlyFiniteNumbers(manifest.lockedThresholds)) {
    const err = new Error('Manifesto pré-registrado inválido: lockedThresholds deve ser objeto não vazio.');
    err.status = 422;
    throw err;
  }
  const validCriteriaObject = isPlainObject(manifest.refutationCriteria) && Object.keys(manifest.refutationCriteria).length > 0 && hasOnlyFiniteNumbers(manifest.refutationCriteria);
  const validCriteriaArray = Array.isArray(manifest.refutationCriteria) && manifest.refutationCriteria.length > 0 && manifest.refutationCriteria.every(item => (typeof item === 'string' && item.trim().length > 0) || (isPlainObject(item) && Object.keys(item).length > 0));
  if (!validCriteriaObject && !validCriteriaArray) {
    const err = new Error('Manifesto pré-registrado inválido: refutationCriteria obrigatório e não vazio.');
    err.status = 422;
    throw err;
  }
  const signedAt = normalizeSignedAt(manifest.signedAt);
  if (signedAt === null) {
    const err = new Error('Manifesto pré-registrado inválido: signedAt deve ser timestamp ISO-8601 ou época válida.');
    err.status = 422;
    throw err;
  }
  const signerPublicKey = typeof manifest.signerPublicKey === 'string' ? manifest.signerPublicKey.trim() : '';
  if (!parseEd25519Key(signerPublicKey)) {
    const err = new Error('Manifesto pré-registrado inválido: signerPublicKey Ed25519 válida é obrigatória.');
    err.status = 422;
    throw err;
  }
  return {
    schemaVersion: preregisteredManifestVersion,
    protocolId,
    metricSchemaDigest,
    lockedThresholds: manifest.lockedThresholds,
    refutationCriteria: manifest.refutationCriteria,
    signedAt,
    signerPublicKey,
  };
}
export function computePreregDigest(manifest) {
  const payload = preregisteredManifestPayload(manifest);
  return hash(`${PREREGISTERED_MANIFEST_DOMAIN}\0${canonical(payload)}`);
}
export function preregisteredManifestSigningStatement(manifest) {
  return `${PREREGISTERED_MANIFEST_DOMAIN}\0${computePreregDigest(manifest)}`;
}
export function signPreregisteredManifest(manifest, privateKey) {
  const payload = preregisteredManifestPayload(manifest);
  const preregDigest = hash(`${PREREGISTERED_MANIFEST_DOMAIN}\0${canonical(payload)}`);
  const signature = sign(null, Buffer.from(`${PREREGISTERED_MANIFEST_DOMAIN}\0${preregDigest}`, 'utf8'), privateKey).toString('base64');
  return {
    ...payload,
    preregDigest,
    signature,
  };
}
export function validatePreregisteredManifest(manifest) {
  if (!isPlainObject(manifest)) {
    return { valid: false, status: 422, code: 'missing_prereg_manifest', reason: 'PreregisteredManifest obrigatório ausente ou inválido.', preregDigest: null, manifest: null };
  }
  let payload;
  try {
    payload = preregisteredManifestPayload(manifest);
  } catch (err) {
    return { valid: false, status: err.status || 422, code: 'invalid_prereg_schema', reason: err.message, preregDigest: null, manifest: null };
  }
  const expectedDigest = hash(`${PREREGISTERED_MANIFEST_DOMAIN}\0${canonical(payload)}`);
  if (manifest.preregDigest !== undefined && manifest.preregDigest !== null) {
    if (typeof manifest.preregDigest !== 'string' || manifest.preregDigest.trim() !== expectedDigest) {
      return { valid: false, status: 409, code: 'prereg_digest_mismatch', reason: 'preregDigest diverge do manifesto pré-registrado.', preregDigest: expectedDigest, manifest: null };
    }
  }
  if (typeof manifest.signature !== 'string' || !manifest.signature.trim()) {
    return { valid: false, status: 422, code: 'missing_prereg_signature', reason: 'Assinatura criptográfica do manifesto pré-registrado ausente.', preregDigest: expectedDigest, manifest: null };
  }
  const signature = manifest.signature.trim();
  if (!ED25519_SIG_B64_RE.test(signature)) {
    return { valid: false, status: 409, code: 'invalid_prereg_signature', reason: 'Assinatura criptográfica do manifesto pré-registrado inválida.', preregDigest: expectedDigest, manifest: null };
  }
  const key = parseEd25519Key(payload.signerPublicKey);
  let verified = false;
  try {
    verified = Boolean(key && verify(null, Buffer.from(`${PREREGISTERED_MANIFEST_DOMAIN}\0${expectedDigest}`, 'utf8'), key, Buffer.from(signature, 'base64')));
  } catch {
    verified = false;
  }
  if (!verified) {
    return { valid: false, status: 409, code: 'invalid_prereg_signature', reason: 'Assinatura criptográfica do manifesto pré-registrado inválida.', preregDigest: expectedDigest, manifest: null };
  }
  return {
    valid: true,
    status: 200,
    code: 'ok',
    reason: null,
    preregDigest: expectedDigest,
    manifest: {
      ...payload,
      preregDigest: expectedDigest,
      signature,
    },
  };
}
export function assertPreregisteredManifest(manifest) {
  const result = validatePreregisteredManifest(manifest);
  if (!result.valid) {
    const err = new Error(result.reason);
    err.status = result.status;
    err.code = result.code;
    throw err;
  }
  return result;
}
function requireSha256(value,field) {
  if(typeof value!=='string'||!HEX_64_RE.test(value.trim())) {
    throw Error(`ReplicationBundleV1: hash SHA-256 inválido ou ausente (${field}).`);
  }
  return value.trim();
}
export function normalizeComputeAccounting(input) {
  if(!input||typeof input!=='object'||Array.isArray(input)) {
    throw Error('ReplicationBundleV1: computeAccounting é obrigatório.');
  }
  const {tokens,gpuSeconds,wallTimeMs,costDigest}=input;
  if(typeof tokens!=='number'||!Number.isSafeInteger(tokens)||tokens<0) {
    throw Error('ReplicationBundleV1: computeAccounting.tokens inválido ou ausente.');
  }
  if(typeof gpuSeconds!=='number'||!Number.isFinite(gpuSeconds)||gpuSeconds<0) {
    throw Error('ReplicationBundleV1: computeAccounting.gpuSeconds inválido ou ausente.');
  }
  if(typeof wallTimeMs!=='number'||!Number.isFinite(wallTimeMs)||wallTimeMs<0) {
    throw Error('ReplicationBundleV1: computeAccounting.wallTimeMs inválido ou ausente.');
  }
  const expectedCostDigest=hash('ARKHE:REPLICATION_BUNDLE:COST:v1\0'+canonical({tokens,gpuSeconds,wallTimeMs}));
  if(costDigest!==undefined&&costDigest!==null) {
    const cleanCostDigest=requireSha256(costDigest,'computeAccounting.costDigest');
    if(cleanCostDigest!==expectedCostDigest) {
      throw Error('ReplicationBundleV1: computeAccounting.costDigest divergente.');
    }
  }
  return {tokens,gpuSeconds,wallTimeMs,costDigest:expectedCostDigest};
}
export function ReplicationBundleV1({
  protocol:bundleProtocol=protocol,
  studyId,
  cycleId=null,
  modelSha256,
  harnessSha256,
  seedCommitmentSha256,
  computeAccounting,
  study,
  cycles=[],
  history=[],
  report=null,
}={}) {
  if(typeof bundleProtocol!=='string'||!bundleProtocol.trim()) {
    throw Error('ReplicationBundleV1: protocol é obrigatório.');
  }
  const cleanStudyId=typeof studyId==='string'&&studyId.trim()?studyId.trim():(typeof study?.id==='string'&&study.id.trim()?study.id.trim():'');
  if(!cleanStudyId) {
    throw Error('ReplicationBundleV1: studyId é obrigatório.');
  }
  if(!study||typeof study!=='object'||Array.isArray(study)) {
    throw Error('ReplicationBundleV1: study é obrigatório.');
  }
  if(!Array.isArray(cycles)) {
    throw Error('ReplicationBundleV1: cycles deve ser uma lista.');
  }
  if(!Array.isArray(history)) {
    throw Error('ReplicationBundleV1: history deve ser uma lista.');
  }
  const cleanModelSha256=requireSha256(modelSha256,'modelSha256');
  const cleanHarnessSha256=requireSha256(harnessSha256,'harnessSha256');
  const cleanSeedCommitmentSha256=requireSha256(seedCommitmentSha256,'seedCommitmentSha256');
  const accounting=normalizeComputeAccounting(computeAccounting);
  const payload={
    schemaVersion:replicationBundleSchemaVersion,
    protocol:bundleProtocol.trim(),
    studyId:cleanStudyId,
    modelSha256:cleanModelSha256,
    harnessSha256:cleanHarnessSha256,
    seedCommitmentSha256:cleanSeedCommitmentSha256,
    computeAccounting:accounting,
    study,
    cycles,
    history,
  };
  if(cycleId!==null&&cycleId!==undefined) {
    if(typeof cycleId!=='string'||!cycleId.trim()) {
      throw Error('ReplicationBundleV1: cycleId inválido.');
    }
    payload.cycleId=cycleId.trim();
  }
  if(report!==null&&report!==undefined) {
    if(typeof report!=='object'||Array.isArray(report)) {
      throw Error('ReplicationBundleV1: report deve ser um objeto válido.');
    }
    payload.report=report;
  }
  const bundleDigest=hash('ARKHE:REPLICATION_BUNDLE:v1\0'+canonical(payload));
  return {...payload,bundleDigest};
}
export function validateReplicationBundleV1(bundle) {
  if(!bundle||typeof bundle!=='object'||Array.isArray(bundle)) {
    throw Error('ReplicationBundleV1: bundle inválido ou ausente.');
  }
  if(bundle.schemaVersion!==replicationBundleSchemaVersion) {
    throw Error(`ReplicationBundleV1: schemaVersion inválido (${bundle.schemaVersion}).`);
  }
  requireSha256(bundle.computeAccounting?.costDigest,'computeAccounting.costDigest');
  const cleanBundleDigest=requireSha256(bundle.bundleDigest,'bundleDigest');
  const expected=ReplicationBundleV1({
    protocol:bundle.protocol,
    studyId:bundle.studyId,
    cycleId:bundle.cycleId,
    modelSha256:bundle.modelSha256,
    harnessSha256:bundle.harnessSha256,
    seedCommitmentSha256:bundle.seedCommitmentSha256,
    computeAccounting:bundle.computeAccounting,
    study:bundle.study,
    cycles:bundle.cycles,
    history:bundle.history,
    report:bundle.report,
  });
  if(cleanBundleDigest!==expected.bundleDigest) {
    throw Error('ReplicationBundleV1: bundleDigest divergente ou adulterado.');
  }
  return bundle;
}

export const THRESHOLD_LOCK_STATUS = Object.freeze({
  LOCKED: 'LOCKED',
  REJECTED_THRESHOLD_MUTATION: 'REJECTED_THRESHOLD_MUTATION',
});
export const THRESHOLD_VIOLATION_TAU = 'HOLD';
export const THRESHOLD_VIOLATION_REASON = 'THRESHOLD_MUTATION_POST_LOCK';

function cloneAndFreeze(value) {
  if (Array.isArray(value)) return Object.freeze(value.map(cloneAndFreeze));
  if (isPlainObject(value)) {
    const copy = {};
    for (const key of Object.keys(value).sort()) copy[key] = cloneAndFreeze(value[key]);
    return Object.freeze(copy);
  }
  return value;
}
function collectMutatedFields(expected, observed, prefix = '') {
  if (expected === observed) return [];
  if (Array.isArray(expected) && Array.isArray(observed)) {
    return canonical(expected) === canonical(observed) ? [] : [prefix || 'root'];
  }
  if (isPlainObject(expected) && isPlainObject(observed)) {
    const keys = new Set([...Object.keys(expected), ...Object.keys(observed)]);
    const mutated = [];
    for (const key of [...keys].sort()) {
      const path = prefix ? `${prefix}.${key}` : key;
      if (!Object.hasOwn(expected, key) || !Object.hasOwn(observed, key)) {
        mutated.push(path);
      } else {
        mutated.push(...collectMutatedFields(expected[key], observed[key], path));
      }
    }
    return mutated;
  }
  return [prefix || 'root'];
}

export class ThresholdMutationError extends Error {
  constructor(message, {
    protocolDigest = null,
    expectedDigest = null,
    observedDigest = null,
    checkpoint = 'checkpoint',
    mutatingFields = [],
  } = {}) {
    super(message);
    this.name = 'ThresholdMutationError';
    this.status = THRESHOLD_LOCK_STATUS.REJECTED_THRESHOLD_MUTATION;
    this.code = THRESHOLD_LOCK_STATUS.REJECTED_THRESHOLD_MUTATION;
    this.tau = THRESHOLD_VIOLATION_TAU;
    this.reason = THRESHOLD_VIOLATION_REASON;
    this.protocolDigest = protocolDigest;
    this.expectedDigest = expectedDigest;
    this.observedDigest = observedDigest;
    this.checkpoint = checkpoint;
    const fields = Object.freeze([...new Set(mutatingFields)].sort());
    const receiptBody = {
      tau: THRESHOLD_VIOLATION_TAU,
      status: THRESHOLD_LOCK_STATUS.REJECTED_THRESHOLD_MUTATION,
      reason: THRESHOLD_VIOLATION_REASON,
      protocolDigest,
      expectedDigest,
      observedDigest,
      checkpoint,
      mutatingFields: fields,
    };
    this.receipt = Object.freeze({
      ...receiptBody,
      receiptDigest: hash('ARKHE:THRESHOLD_LOCK_VIOLATION:v1\0' + canonical(receiptBody)),
    });
  }
}

export class ThresholdLockGuard {
  constructor({ protocolDigest, lockedThresholds } = {}) {
    const normalizedDigest = typeof protocolDigest === 'string' ? protocolDigest.trim().toLowerCase() : '';
    if (!/^[a-f0-9]{64}$/.test(normalizedDigest)) {
      throw new ThresholdMutationError(
        'REJECTED_THRESHOLD_MUTATION: protocolDigest SHA-256 inválido ou ausente para trava de limiares.',
        { protocolDigest: normalizedDigest || null, checkpoint: 'lock_init', mutatingFields: ['protocolDigest'] },
      );
    }
    if (!isPlainObject(lockedThresholds) || Object.keys(lockedThresholds).length === 0) {
      throw new ThresholdMutationError(
        'REJECTED_THRESHOLD_MUTATION: lockedThresholds deve ser um objeto não vazio para iniciar a trava imutável.',
        { protocolDigest: normalizedDigest, checkpoint: 'lock_init', mutatingFields: ['lockedThresholds'] },
      );
    }
    this.protocolDigest = normalizedDigest;
    this.lockedThresholds = cloneAndFreeze(lockedThresholds);
    this.thresholdsDigest = hash(this.lockedThresholds);
    Object.freeze(this);
  }

  assertUnchanged(currentConfig, { checkpoint = 'checkpoint' } = {}) {
    if (!isPlainObject(currentConfig)) {
      throw new ThresholdMutationError(
        `REJECTED_THRESHOLD_MUTATION: configuração atual inválida no checkpoint '${checkpoint}'.`,
        {
          protocolDigest: this.protocolDigest,
          expectedDigest: this.thresholdsDigest,
          observedDigest: null,
          checkpoint,
          mutatingFields: ['currentConfig'],
        },
      );
    }
    if (Object.hasOwn(currentConfig, 'protocolDigest')) {
      const currentProtocolDigest = typeof currentConfig.protocolDigest === 'string'
        ? currentConfig.protocolDigest.trim().toLowerCase()
        : null;
      if (currentProtocolDigest !== this.protocolDigest) {
        throw new ThresholdMutationError(
          `REJECTED_THRESHOLD_MUTATION: divergência de protocolDigest SHA-256 no checkpoint '${checkpoint}'.`,
          {
            protocolDigest: this.protocolDigest,
            expectedDigest: this.protocolDigest,
            observedDigest: currentProtocolDigest,
            checkpoint,
            mutatingFields: ['protocolDigest'],
          },
        );
      }
    }
    const candidateThresholds = Object.hasOwn(currentConfig, 'lockedThresholds') && isPlainObject(currentConfig.lockedThresholds)
      ? currentConfig.lockedThresholds
      : currentConfig;
    const observedDigest = hash(candidateThresholds);
    if (observedDigest !== this.thresholdsDigest || canonical(candidateThresholds) !== canonical(this.lockedThresholds)) {
      const mutatingFields = collectMutatedFields(this.lockedThresholds, candidateThresholds);
      throw new ThresholdMutationError(
        `REJECTED_THRESHOLD_MUTATION: mutação pós-trava detectada no checkpoint '${checkpoint}' (${mutatingFields.join(', ') || 'config'}).`,
        {
          protocolDigest: this.protocolDigest,
          expectedDigest: this.thresholdsDigest,
          observedDigest,
          checkpoint,
          mutatingFields,
        },
      );
    }
    return Object.freeze({
      ok: true,
      protocolDigest: this.protocolDigest,
      thresholdsDigest: this.thresholdsDigest,
      checkpoint,
    });
  }
}
