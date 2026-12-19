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

export type DevelopmentOverview = {
  modules: DevelopmentModule[];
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
