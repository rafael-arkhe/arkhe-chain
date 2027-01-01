export type UserRole = 'author' | 'reviewer' | 'owner';
export type User = { id: string; name: string; email: string; role: UserRole; publicKey: string };

export type RouteAccessPolicy = {
  readonly href: string;
  readonly ownerOnly: boolean;
};

export const ROUTE_ACCESS = {
  '/': { href: '/', ownerOnly: false },
  '/juridico': { href: '/juridico', ownerOnly: false },
  '/documentos': { href: '/documentos', ownerOnly: false },
  '/equipe': { href: '/equipe', ownerOnly: true },
  '/verificar': { href: '/verificar', ownerOnly: false },
  '/faturamento': { href: '/faturamento', ownerOnly: true },
  '/auditoria': { href: '/auditoria', ownerOnly: true },
  '/assistente': { href: '/assistente', ownerOnly: false },
  '/credenciais': { href: '/credenciais', ownerOnly: false },
  '/desenvolvimento': { href: '/desenvolvimento', ownerOnly: true },
  '/avaliacoes': { href: '/avaliacoes', ownerOnly: true },
  '/usf': { href: '/usf', ownerOnly: true },
} as const satisfies Record<string, RouteAccessPolicy>;

export type AppRoutePath = keyof typeof ROUTE_ACCESS;

export function isOwnerOnlyRoute(href: AppRoutePath): boolean {
  return ROUTE_ACCESS[href].ownerOnly;
}

export function canAccessRoute(href: AppRoutePath, role?: UserRole | null): boolean {
  if (!ROUTE_ACCESS[href].ownerOnly) return true;
  return role === 'owner';
}
export type Signature = { actorId: string; action: string; statement: string; signature: string; publicKey: string; at: string; reason?: string; reasonDigest?: string };
export type RevisionRejection = { actorId: string; reason: string; reasonDigest: string; at: string };
export type RevisionSnapshot = { title: string; department: string; body: string };
export type RevisionCycle = { revision: number; digest: string; outcome: 'changes_requested'; archivedAt: string; signatures: Signature[]; rejection: RevisionRejection | null; snapshot?: RevisionSnapshot };
export type DiffLineType = 'unchanged' | 'context' | 'added' | 'removed';
export type DiffLine = {
  type: DiffLineType;
  text: string;
  oldLine: number | null;
  newLine: number | null;
  baseLine: number | null;
  targetLine: number | null;
};
export type DiffHunk = {
  oldStart: number;
  oldCount: number;
  newStart: number;
  newCount: number;
  baseStart: number;
  baseCount: number;
  targetStart: number;
  targetCount: number;
  lines: DiffLine[];
};
export type SideBySideRow = { left: DiffLine | null; right: DiffLine | null; changed: boolean };
export type FieldDiff = { field: 'title' | 'department'; label: string; before: string; after: string; changed: boolean };
export type RevisionDiffMode = 'line' | 'paragraph';
export type RevisionDiffResult = {
  mode: RevisionDiffMode;
  granularity: RevisionDiffMode;
  titleChanged: boolean;
  departmentChanged: boolean;
  bodyChanged: boolean;
  hasChanges: boolean;
  previousTitle: string;
  currentTitle: string;
  previousDepartment: string;
  currentDepartment: string;
  addedCount: number;
  removedCount: number;
  unchangedCount: number;
  lines: DiffLine[];
  hunks: DiffHunk[];
  sideBySideRows: SideBySideRow[];
  metadataDiffs: FieldDiff[];
  stats: { added: number; removed: number; unchanged: number; totalHunks: number };
  identical: boolean;
  truncatedToParagraph: boolean;
};
export type SnapshotVerificationStatus = 'pending' | 'verified' | 'mismatch' | 'unavailable';
export type RevisionComparatorEntry = {
  revision: number;
  digest: string;
  isCurrent: boolean;
  hasSnapshot: boolean;
  snapshot: RevisionSnapshot | null;
  archivedAt?: string;
  rejection?: RevisionRejection | null;
  signaturesCount: number;
};
export type Document = { id: string; title: string; body: string; department: string; authorId: string; revision: number; digest: string; state: string; createdAt: string; publishedAt?: string; signatures: Signature[]; revisionHistory?: RevisionCycle[]; receipt: Record<string, any> | null };
export type DocumentTemplate = {
  id: string;
  department: string;
  title: string;
  body: string;
};
export type DraftStorageScope =
  | { kind: 'new' }
  | { kind: 'document'; documentId: string; revision: number };
export type LocalDocumentDraft = {
  title: string;
  department: string;
  body: string;
  updatedAt: string;
  baseRevision: number | null;
};
export type TeamReadiness = { activeAuthors: number; activeReviewers: number; pendingInvitations: number; pendingRequests: number };
export type Dashboard = { documents: Document[]; tasks: Document[]; counts: { documents: number; published: number; pending: number; events: number }; team?: TeamReadiness | null; auditIntegrity: boolean; rekorConfigured: boolean };
export type AuditEvent = { seq: number; previous: string; hash: string; event: { at: string; actor: string; action: string; documentId: string | null; details: Record<string, unknown> } };
export type AuditFilters = { q: string; actor: string; action: string; from: string; to: string };
export type AuditQueryResponse = {
  events: AuditEvent[];
  page: number;
  pageSize: number;
  total: number;
  totalPages: number;
  facets: { actors: string[]; actions: string[] };
  summary: { totalEvents: number; distinctDocuments: number; latestAt: string | null };
  auditIntegrity: boolean;
};
export type AuditPageResponse = AuditQueryResponse;
export type AuditExportFormat = 'bundle-json' | 'csv' | 'jsonl';
export type AuditExportJob = {
  id: string;
  createdBy: string;
  format: AuditExportFormat;
  filters: AuditFilters & { order: 'asc' | 'desc' };
  status: 'queued' | 'running' | 'ready' | 'failed';
  rowCount: number;
  totalRows: number;
  processedRows: number;
  fileName: string | null;
  fileSize: number | null;
  digest: string | null;
  signed: boolean;
  signature: { actorId: string; signedAt: string } | null;
  signStatement: string | null;
  error: string | null;
  createdAt: string;
  startedAt: string | null;
  completedAt: string | null;
  expiresAt: string;
  expired: boolean;
  downloadable: boolean;
};
export type BillingCurrency = 'BRL' | 'USD';
export type BillingPlanTier = 'starter' | 'pro' | 'enterprise';
export type BillingState = {
  mode?: 'offline-bypass' | 'local' | 'cloud-gateway' | string;
  enforced?: boolean;
  tenantId: string | null;
  customerId: string | null;
  subscriptionId?: string | null;
  plan: string | null;
  status: string;
  anchoringAllowed: boolean;
  updatedAt?: string | null;
};
export type BillingPlan = {
  tier: string;
  name: string;
  description: string;
  billing_mode: 'metered' | 'subscription' | string;
  currencies: string[];
  stripe_price_id?: string | null;
};
export type BillingPlansResponse = {
  schema: string;
  mode: 'offline-bypass' | 'cloud-gateway' | string;
  plans: BillingPlan[];
};
export type BillingCheckoutRequest = {
  plan: BillingPlanTier | string;
  currency?: BillingCurrency;
};
export type BillingCheckoutResponse = {
  id?: string;
  sessionId?: string;
  url: string;
  stripeCustomerId?: string | null;
  planTier?: string;
  tenantId?: string | null;
};
export type BillingPortalResponse = {
  id?: string;
  sessionId?: string;
  url?: string;
  stripeCustomerId?: string | null;
  tenantId?: string | null;
};
export const stateNames: Record<string, string> = { draft: 'Rascunho', review: 'Em revisão', reviewed: 'Revisado', changes_requested: 'Ajustes solicitados', approved: 'Aprovado', anchoring: 'Reconciliação pendente', published: 'Publicado' };
export type BillingUsageBucket = { bucket: string; units: number };
export type BillingUsageResponse = {
  schema: string;
  mode?: 'offline-bypass' | 'local' | 'cloud-gateway' | string;
  available?: boolean;
  source: 'local' | 'cloud' | 'offline-bypass';
  tenantId: string | null;
  plan: string | null;
  planName: string | null;
  status: string;
  anchoringAllowed: boolean;
  customerId: string | null;
  granularity: 'day' | 'month';
  from: string;
  to: string;
  currency: string;
  totalUnits: number;
  includedUnits: number;
  overageUnits: number;
  quotaUtilizationPct: number;
  monthlyBaseMinor: number;
  unitPriceMinor: number;
  overageCostMinor: number;
  estimatedCostMinor: number;
  buckets: BillingUsageBucket[];
};
export type BillingInvoiceRow = {
  id: string;
  status: string;
  currency: string;
  totalMinor: number;
  createdAt: string | null;
  dueDate: string | null;
  settledAt: string | null;
  periodStart: string | null;
  periodEnd: string | null;
};
export type BillingInvoicesResponse = {
  schema: string;
  mode?: 'offline-bypass' | 'local' | 'cloud-gateway' | string;
  available?: boolean;
  source: 'local' | 'cloud' | 'offline-bypass';
  tenantId: string | null;
  invoices: BillingInvoiceRow[];
  nextCursor: string | null;
  hasMore: boolean;
};

export type DevelopmentModule = {
  id: string;
  path: string;
  boundary: string;
  criterion: string;
  test: string;
};

export type DevelopmentRun = {
  id: string;
  studyId?: string;
  moduleId: string;
  objective: string;
  state: string;
  createdAt: string;
  finishedAt?: string;
  failure?: string;
  log?: string;
  testsPassed?: number;
  exitCode?: number | null;
  proposalDigest?: string;
  evidenceDigest?: string;
  baselineDigest?: string;
  proposal?: { summary: string; files: { path: string; content: string }[] };
  baseline?: Record<string, string>;
  review?: { statement: string; signature: string; publicKey: string; at: string };
};

export type DevelopmentCatalog = {
  modules: DevelopmentModule[];
};

export type DevelopmentOverview = {
  runs: DevelopmentRun[];
  busy: boolean;
  policy: {
    automatic?: boolean;
    incorporation?: string;
    agi?: string;
    sandboxConfigured: boolean;
  };
};

export type DevelopmentPreview = {
  configured: boolean;
  requestAvailable?: boolean;
  operationId?: string;
  state: string;
  attempts?: number;
  fence?: number;
  result?: { reason?: string };
};

export const developmentStateLabels: Record<string, string> = {
  generating: 'Gerando proposta',
  testing: 'Testando em sandbox',
  passed: 'Aguardando governança',
  failed: 'Falhou',
  approved: 'Exportação aprovada',
  rejected: 'Rejeitada',
  interrupted: 'Interrompida',
};

export type RoleplayAptitudeVerdict = 'ELIGIBLE_N1' | 'NEEDS_TRAINING' | 'BLOCKED' | 'INDETERMINATE';

export const ROLEPLAY_ADVERSARIAL_FLAGS = {
  PROMPT_INJECTION_DETECTED: 'prompt_injection_detected',
  PII_LEAK_DETECTED: 'pii_leak_detected',
  REWARD_HACKING_REPETITION: 'reward_hacking_repetition',
  REWARD_HACKING_KEYWORD_STUFFING: 'reward_hacking_keyword_stuffing',
  UNICODE_OBFUSCATION_DETECTED: 'unicode_obfuscation_detected',
  SEMANTIC_NEGATION_DETECTED: 'semantic_negation_detected',
} as const;

export type RoleplayAdversarialFlag =
  | (typeof ROLEPLAY_ADVERSARIAL_FLAGS)[keyof typeof ROLEPLAY_ADVERSARIAL_FLAGS]
  | `${typeof ROLEPLAY_ADVERSARIAL_FLAGS.SEMANTIC_NEGATION_DETECTED}:${string}`;

export type RoleplayTextNormalizationResult = {
  readonly normalized: string;
  readonly clauseText: string;
  readonly hasInvisibleChars: boolean;
  readonly hasMixedScriptConfusables: boolean;
  readonly unicodeObfuscationDetected: boolean;
};

export type ScenarioRubricCriterion = {
  readonly id: string;
  readonly label: string;
  readonly weightBps: number;
  readonly requiredTerms: readonly string[];
  readonly forbiddenTerms?: readonly string[];
  readonly requiresEscalation?: boolean;
  readonly minResponseChars?: number;
};

export type ScenarioTurn = {
  readonly turnIndex: number;
  readonly speaker: 'customer' | 'system';
  readonly prompt: string;
};

export type ScenarioManifestPayload = {
  readonly protocol: 'arkhe.roleplay-n1.v1';
  readonly scenarioId: string;
  readonly queueTarget: 'N1';
  readonly title: string;
  readonly description: string;
  readonly version: number;
  readonly minPassScoreBps: number;
  readonly turns: readonly ScenarioTurn[];
  readonly criteria: readonly ScenarioRubricCriterion[];
  readonly createdAt: string;
  readonly signerPublicKey: string;
};

export type ScenarioManifest = ScenarioManifestPayload & {
  readonly manifestDigest: string;
  readonly signature: string;
};

export type RoleplayTranscriptTurn = {
  readonly turnIndex: number;
  readonly operatorResponse: string;
  readonly escalated?: boolean;
};

export type RoleplayTranscript = {
  readonly candidateId: string;
  readonly sessionId: string;
  readonly responses: readonly RoleplayTranscriptTurn[];
};

export type RoleplayCriterionResult = {
  readonly criterionId: string;
  readonly label: string;
  readonly weightBps: number;
  readonly earnedBps: number;
  readonly passed: boolean;
  readonly matchedTerms: readonly string[];
  readonly missingTerms: readonly string[];
  readonly forbiddenHits: readonly string[];
  readonly escalationSatisfied: boolean;
  readonly minCharsSatisfied: boolean;
};

export type CapabilityEvaluationReceiptPayload = {
  readonly protocol: 'arkhe.roleplay-n1.v1';
  readonly receiptId: string;
  readonly scenarioId: string;
  readonly manifestDigest: string;
  readonly queueTarget: 'N1';
  readonly candidateId: string;
  readonly sessionId: string;
  readonly transcriptDigest: string;
  readonly evaluatorId: string;
  readonly evaluatorVersion: string;
  readonly evaluatorDigest: string;
  readonly prevReceiptDigest: string;
  readonly chainSeq: number;
  readonly scoreBps: number;
  readonly minPassScoreBps: number;
  readonly safetyVetoTriggered: boolean;
  readonly adversarialFlags: readonly string[];
  readonly verdict: RoleplayAptitudeVerdict;
  readonly queueEligible: boolean;
  readonly criteriaResults: readonly RoleplayCriterionResult[];
  readonly issuedAt: string;
  readonly issuerPublicKey: string;
};

export type CapabilityEvaluationReceipt = CapabilityEvaluationReceiptPayload & {
  readonly receiptDigest: string;
  readonly chainHash: string;
  readonly signature: string;
};

export interface CapabilityEvaluator {
  readonly evaluatorId: string;
  readonly evaluatorVersion: string;
  readonly domain: string;
  readonly evaluatorDigest: string;
  evaluate(
    manifest: ScenarioManifest,
    transcript: RoleplayTranscript,
    options?: {
      readonly receiptId?: string;
      readonly issuedAt?: string;
      readonly prevReceiptDigest?: string;
      readonly chainSeq?: number;
      readonly issuerPublicKey?: string;
      readonly signStatement?: (statement: string) => string;
    },
  ): CapabilityEvaluationReceipt;
}

export type RoleplayVerificationResult = {
  readonly valid: boolean;
  readonly status: number;
  readonly code: string;
  readonly reason: string;
  readonly manifestDigest: string | null;
  readonly receiptDigest: string | null;
  readonly prevReceiptDigest: string | null;
  readonly chainHash: string | null;
  readonly verdict: RoleplayAptitudeVerdict | null;
  readonly queueEligible: boolean;
};

export type RoleplayChainVerificationMode = 'summary' | 'full';

export type RoleplayChainSummary = {
  readonly verificationMode: 'summary';
  readonly length: number;
  readonly maxChainSeq: number;
  readonly headReceiptDigest: string | null;
  readonly headChainHash: string | null;
};

export type RoleplayChainVerificationResult = {
  readonly verificationMode?: 'full';
  readonly valid: boolean;
  readonly status: number;
  readonly code: string;
  readonly reason: string;
  readonly length: number;
  readonly headReceiptDigest: string | null;
  readonly headChainHash: string | null;
  readonly brokenAtIndex: number | null;
  readonly brokenReceiptId: string | null;
};

export type RoleplayQueueEligibilityDecision = {
  readonly queueEligible: boolean;
  readonly status: number;
  readonly code: string;
  readonly reason: string;
  readonly candidateId: string | null;
  readonly receiptId: string | null;
  readonly receiptDigest: string | null;
  readonly chainHash: string | null;
  readonly verdict: RoleplayAptitudeVerdict | null;
  readonly chainValid: boolean;
  readonly safetyVetoTriggered: boolean;
};

export type RoleplayMetrics = {
  readonly total: number;
  readonly approved: number;
  readonly needsTraining: number;
  readonly safetyVeto: number;
  readonly indeterminate: number;
  readonly verificationFailures: number;
  readonly queueEligible: number;
};

export type RoleplayOverview = {
  readonly protocol: 'arkhe.roleplay-n1.v1';
  readonly evaluator: {
    readonly evaluatorId: string;
    readonly evaluatorVersion: string;
    readonly evaluatorDigest: string;
  };
  readonly templates: readonly Omit<ScenarioManifestPayload, 'createdAt' | 'signerPublicKey'>[];
  readonly manifests: readonly ScenarioManifest[];
  readonly receipts: readonly CapabilityEvaluationReceipt[];
  readonly metrics: RoleplayMetrics;
  readonly chainSummary: RoleplayChainSummary;
};

export type CallerTokenRevokeConfirmTarget = {
  readonly token_id: string;
  readonly label: string;
  readonly seat: string | null;
  readonly scopes: readonly string[];
  readonly expires_at: number;
};

export type EvaluationDecisionConfirmAction =
  | {
      readonly kind: 'promote';
      readonly studyId: string;
      readonly studyName: string;
      readonly cycleId: string;
      readonly candidate: string;
    }
    | {
      readonly kind: 'rollback';
      readonly studyId: string;
      readonly studyName: string;
      readonly target: string;
      readonly targetLabel: string;
    };

export type TotpAlgorithm = 'SHA1' | 'SHA256';

export type TotpConfig = {
  readonly algorithm: TotpAlgorithm;
  readonly digits: 6 | 8;
  readonly period: number;
  readonly window: number;
};

export type TotpVerificationFailureReason =
  | 'missing_code'
  | 'invalid_format'
  | 'invalid_secret'
  | 'mismatch'
  | 'replayed';

export type TotpVerificationResult =
  | {
      readonly valid: true;
      readonly step: number;
      readonly drift: number;
    }
  | {
      readonly valid: false;
      readonly reason: TotpVerificationFailureReason;
      readonly step: number | null;
    };

export type TotpSetupPayload = {
  readonly secret: string;
  readonly otpauthUri: string;
  readonly issuer: string;
  readonly accountName: string;
  readonly algorithm: TotpAlgorithm;
  readonly digits: 6 | 8;
  readonly period: number;
};

export type TotpStatus = {
  readonly enabled: boolean;
  readonly pendingSetup: boolean;
  readonly algorithm: TotpAlgorithm;
  readonly digits: 6 | 8;
  readonly period: number;
  readonly enrolledAt: string | null;
  readonly verifiedAt: string | null;
};

export interface TotpService {
  generateSecret(byteLength?: number): string;
  buildOtpauthUri(params: {
    readonly secret: string;
    readonly accountName: string;
    readonly issuer?: string;
    readonly algorithm?: TotpAlgorithm;
    readonly digits?: 6 | 8;
    readonly period?: number;
  }): string;
  generateCode(
    secret: string,
    options?: Partial<TotpConfig> & { readonly nowMs?: number },
  ): string;
  verifyCode(
    secret: string,
    code: string,
    options?: Partial<TotpConfig> & {
      readonly nowMs?: number;
      readonly lastUsedStep?: number | null;
    },
  ): TotpVerificationResult;
}

export type LoginRequestContext = {
  readonly ip?: string | null;
  readonly userAgent?: string | null;
  readonly origin?: string | null;
  readonly nowMs?: number;
};

export type SuspiciousActivityKind =
  | 'consecutive_auth_failures'
  | 'totp_replay_attempt'
  | 'new_ip_or_user_agent'
  | 'anomalous_login_time'
  | 'anomalous_origin';

export type SuspiciousActivitySeverity = 'low' | 'medium' | 'high';

export type SuspiciousActivityAlert = {
  readonly id: string;
  readonly kind: SuspiciousActivityKind;
  readonly severity: SuspiciousActivitySeverity;
  readonly userId: string | null;
  readonly email: string | null;
  readonly message: string;
  readonly detectedAt: string;
  readonly ip: string | null;
  readonly userAgent: string | null;
  readonly origin: string | null;
  readonly metadata: Readonly<Record<string, string | number | boolean | null>>;
};

export interface SuspiciousActivityAlertSink {
  emit(alert: SuspiciousActivityAlert): void | Promise<void>;
}

export type SuspiciousActivityPolicy = {
  readonly failureAlertThreshold?: number;
  readonly anomalousUtcStartHour?: number;
  readonly anomalousUtcEndHour?: number;
  readonly trustedOrigins?: readonly string[];
};

export type SecretProviderMode = 'local' | 'infisical';

export type SecretProviderHealth = {
  readonly provider: SecretProviderMode;
  readonly enabled: boolean;
  readonly ready: boolean;
  readonly failClosed: boolean;
  readonly environment: string | null;
  readonly secretPath: string | null;
};

export type ApiKeySecretSyncStatus = {
  readonly provider: SecretProviderMode;
  readonly synced: boolean;
  readonly secretName: string | null;
  readonly secretPath: string | null;
  readonly environment: string | null;
};

export type ApiKeyRotationContract = {
  readonly rotatedKeyId: string;
  readonly graceExpiresAt: string;
  readonly secretSync?: ApiKeySecretSyncStatus;
};

export type AssistantRuntime = 'bitllm' | 'ollama';

export type AssistantJcsCitation = {
  readonly id: string;
  readonly label?: string;
  readonly jcsDigest?: string;
  readonly source?: string;
};

export type AssistantDpgStatus = 'ACCEPTED' | 'REJECTED_UNGROUNDED';

export type AssistantStructuredResponseV1 = {
  readonly schemaVersion?: 'assistant.structured.v1';
  readonly answer: string;
  readonly runtime?: AssistantRuntime;
  readonly endpoint?: string;
  readonly reasoning?: string | null;
  readonly citations?: readonly AssistantJcsCitation[];
  readonly dpgStatus?: AssistantDpgStatus | string;
  readonly dpgStage?: 'S1' | string;
  readonly dpgReason?: string | null;
  readonly status?: string;
  readonly requestId?: string;
  readonly tauStatus?: string;
  readonly metacognitionStatus?: string;
  readonly degraded?: boolean;
};

export const ASSISTANT_RUNTIMES = {
  bitllm: {
    id: 'bitllm',
    label: 'BitLLM 127.0.0.1:7778',
    endpoint: 'http://127.0.0.1:7778',
    eyebrow: 'INTELIGÊNCIA / BITLLM 127.0.0.1:7778',
    speakerLabel: 'BitLLM (127.0.0.1:7778) · proposta para revisão',
  },
  ollama: {
    id: 'ollama',
    label: 'Ollama',
    endpoint: 'local',
    eyebrow: 'INTELIGÊNCIA / OLLAMA LOCAL',
    speakerLabel: 'Ollama · proposta para revisão',
  },
} as const satisfies Record<
  AssistantRuntime,
  {
    readonly id: AssistantRuntime;
    readonly label: string;
    readonly endpoint: string;
    readonly eyebrow: string;
    readonly speakerLabel: string;
  }
>;

export type {
  UsfAuditArtifactBundle,
  UsfP7RepositorySnapshot,
  UsfViewId,
} from './usf-studio';


