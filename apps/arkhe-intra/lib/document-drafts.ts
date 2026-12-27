import type { Document, DocumentTemplate, DraftStorageScope, LocalDocumentDraft } from './types';

export const DRAFT_STORAGE_PREFIX = 'arkhe-intra:draft:';
export const DRAFT_AUTOSAVE_DEBOUNCE_MS = 500;

export const DOCUMENT_DEPARTMENTS = [
  'Jurídico & Compliance',
  'Governança',
  'Tecnologia',
  'Recursos Humanos',
  'Comunicação',
] as const;

export const DEFAULT_DOCUMENT_DEPARTMENT = DOCUMENT_DEPARTMENTS[0];

export const DOCUMENT_LIST_STATES = [
  'draft',
  'review',
  'reviewed',
  'changes_requested',
  'approved',
  'anchoring',
  'published',
] as const;

export const DOCUMENT_LIST_SORTS = ['recent', 'title'] as const;

export type DocumentListStateFilter = 'all' | (typeof DOCUMENT_LIST_STATES)[number];
export type DocumentListDepartmentFilter = 'all' | (typeof DOCUMENT_DEPARTMENTS)[number];
export type DocumentListSort = (typeof DOCUMENT_LIST_SORTS)[number];

export interface DocumentListQueryState {
  readonly q: string;
  readonly state: DocumentListStateFilter;
  readonly dept: DocumentListDepartmentFilter;
  readonly sort: DocumentListSort;
}

export const DEFAULT_DOCUMENT_LIST_QUERY: DocumentListQueryState = {
  q: '',
  state: 'all',
  dept: 'all',
  sort: 'recent',
};

export interface QueryParamsLike {
  get(name: string): string | null;
}

export type DocumentListQueryInput =
  | QueryParamsLike
  | string
  | Record<string, string | readonly string[] | undefined | null>
  | null
  | undefined;

export type FilterableDocument = Pick<Document, 'title' | 'body' | 'department' | 'state' | 'createdAt'>;

const VALID_DOCUMENT_STATES: ReadonlySet<string> = new Set(DOCUMENT_LIST_STATES);
const VALID_DOCUMENT_DEPARTMENTS: ReadonlySet<string> = new Set(DOCUMENT_DEPARTMENTS);
const VALID_DOCUMENT_SORTS: ReadonlySet<string> = new Set(DOCUMENT_LIST_SORTS);
const LEGAL_DEPARTMENT_PATTERN = /juríd|compliance|governan/i;

function readQueryParam(input: DocumentListQueryInput, key: string): string | null {
  if (!input) return null;
  if (typeof input === 'string') {
    const normalized = input.startsWith('?') ? input.slice(1) : input;
    return new URLSearchParams(normalized).get(key);
  }
  if (typeof (input as QueryParamsLike).get === 'function') {
    return (input as QueryParamsLike).get(key);
  }
  const raw = (input as Record<string, string | readonly string[] | undefined | null>)[key];
  if (typeof raw === 'string') return raw;
  if (Array.isArray(raw) && typeof raw[0] === 'string') return raw[0];
  return null;
}

function normalizeStateFilter(raw: string | null | undefined): DocumentListStateFilter {
  const value = typeof raw === 'string' ? raw.trim() : '';
  return VALID_DOCUMENT_STATES.has(value) ? (value as DocumentListStateFilter) : 'all';
}

function normalizeDepartmentFilter(raw: string | null | undefined): DocumentListDepartmentFilter {
  const value = typeof raw === 'string' ? raw.trim() : '';
  return VALID_DOCUMENT_DEPARTMENTS.has(value) ? (value as DocumentListDepartmentFilter) : 'all';
}

function normalizeSort(raw: string | null | undefined): DocumentListSort {
  const value = typeof raw === 'string' ? raw.trim() : '';
  return VALID_DOCUMENT_SORTS.has(value) ? (value as DocumentListSort) : 'recent';
}

export function parseDocumentListQuery(searchParams: DocumentListQueryInput): DocumentListQueryState {
  const rawQuery = readQueryParam(searchParams, 'q');
  return {
    q: typeof rawQuery === 'string' ? rawQuery.trim() : '',
    state: normalizeStateFilter(readQueryParam(searchParams, 'state')),
    dept: normalizeDepartmentFilter(readQueryParam(searchParams, 'dept')),
    sort: normalizeSort(readQueryParam(searchParams, 'sort')),
  };
}

export function buildDocumentListQuery(state: Partial<DocumentListQueryState>): URLSearchParams {
  const params = new URLSearchParams();
  const q = typeof state.q === 'string' ? state.q.trim() : '';
  const normalizedState = normalizeStateFilter(state.state);
  const normalizedDept = normalizeDepartmentFilter(state.dept);
  const normalizedSort = normalizeSort(state.sort);

  if (q) params.set('q', q);
  if (normalizedState !== 'all') params.set('state', normalizedState);
  if (normalizedDept !== 'all') params.set('dept', normalizedDept);
  if (normalizedSort !== 'recent') params.set('sort', normalizedSort);

  return params;
}

export function serializeDocumentListQuery(state: Partial<DocumentListQueryState>): string {
  return buildDocumentListQuery(state).toString();
}

export function buildGlobalSearchHref(query: string): string {
  const serialized = buildDocumentListQuery({ q: query }).toString();
  return serialized ? `/documentos?${serialized}` : '/documentos';
}

const UNSAFE_DOCUMENT_ID_PATTERN = /[/?#\\\s\u0000-\u001F\u007F]/;

export function buildDocumentShareUrl(
  origin: string | null | undefined,
  documentId: string | null | undefined,
  options?: { readonly receipt?: boolean },
): string | null {
  if (typeof origin !== 'string' || typeof documentId !== 'string') {
    return null;
  }

  const trimmedOrigin = origin.trim();
  const trimmedId = documentId.trim();
  if (
    !trimmedOrigin ||
    !trimmedId ||
    trimmedId === '.' ||
    trimmedId === '..' ||
    UNSAFE_DOCUMENT_ID_PATTERN.test(trimmedId)
  ) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmedOrigin);
  } catch {
    return null;
  }

  if (
    (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
    !parsed.origin ||
    parsed.origin === 'null' ||
    parsed.username ||
    parsed.password ||
    parsed.pathname !== '/' ||
    parsed.search ||
    parsed.hash
  ) {
    return null;
  }

  const basePath = options?.receipt ? '/recibos/' : '/documentos/';
  return `${parsed.origin}${basePath}${encodeURIComponent(trimmedId)}`;
}

export function hasActiveDocumentListFilters(state: Partial<DocumentListQueryState>): boolean {
  const q = typeof state.q === 'string' ? state.q.trim() : '';
  const normalizedState = normalizeStateFilter(state.state);
  const normalizedDept = normalizeDepartmentFilter(state.dept);
  return Boolean(q || normalizedState !== 'all' || normalizedDept !== 'all');
}

export function filterDocuments<T extends FilterableDocument>(
  documents: readonly T[],
  query: Partial<DocumentListQueryState>,
  options?: { readonly legal?: boolean },
): T[] {
  const legal = Boolean(options?.legal);
  const normalizedQuery = typeof query.q === 'string' ? query.q.trim().toLocaleLowerCase('pt-BR') : '';
  const normalizedState = normalizeStateFilter(query.state);
  const normalizedDept = normalizeDepartmentFilter(query.dept);
  const normalizedSort = normalizeSort(query.sort);

  return documents
    .filter(doc => {
      if (legal && !LEGAL_DEPARTMENT_PATTERN.test(doc.department)) return false;
      if (normalizedState !== 'all' && doc.state !== normalizedState) return false;
      if (normalizedDept !== 'all' && doc.department !== normalizedDept) return false;
      if (normalizedQuery) {
        const haystack = `${doc.title} ${doc.body} ${doc.department}`.toLocaleLowerCase('pt-BR');
        if (!haystack.includes(normalizedQuery)) return false;
      }
      return true;
    })
    .sort((a, b) => {
      if (normalizedSort === 'title') {
        return a.title.localeCompare(b.title, 'pt-BR');
      }
      const timeA = Date.parse(a.createdAt);
      const timeB = Date.parse(b.createdAt);
      return (Number.isNaN(timeB) ? 0 : timeB) - (Number.isNaN(timeA) ? 0 : timeA);
    });
}

export type DraftFields = Pick<LocalDocumentDraft, 'title' | 'department' | 'body'>;

export interface DraftStorageLike {
  readonly length?: number;
  key?: (index: number) => string | null;
  getItem: (key: string) => string | null;
  setItem: (key: string, value: string) => void;
  removeItem: (key: string) => void;
}

export const DOCUMENT_TEMPLATES: readonly DocumentTemplate[] = [
  {
    id: 'juridico-compliance',
    department: 'Jurídico & Compliance',
    title: 'Política de Uso de Inteligência Artificial',
    body: [
      '1. Objetivo',
      'Esta política estabelece os princípios, responsabilidades e limites aplicáveis à utilização de sistemas de Inteligência Artificial (IA) generativa e preditiva no âmbito da Arkhe-Intra, assegurando conformidade regulatória, proteção de dados pessoais e preservação do sigilo corporativo.',
      '',
      '2. Escopo',
      'Aplica-se a todos os administradores, colaboradores, prestadores de serviços e consultores externos que utilizem ferramentas de IA homologadas ou em avaliação para atividades operacionais, jurídicas, financeiras ou de governança.',
      '',
      '3. Diretrizes de Segurança e Privacidade',
      '3.1 É estritamente proibido inserir dados pessoais sensíveis, informações confidenciais de acionistas, minutas contratuais não publicadas ou segredos comerciais em modelos públicos sem contrato de confidencialidade aprovado pelo Jurídico & Compliance.',
      '3.2 Toda saída gerada por sistemas de IA deve passar por revisão humana qualificada antes de ser incorporada a documentos oficiais, atas de conselho ou comunicações regulatórias.',
      '3.3 O registro de uso e a rastreabilidade das versões geradas devem ser mantidos conforme os padrões de auditoria interna.',
    ].join('\n'),
  },
  {
    id: 'governanca',
    department: 'Governança',
    title: 'Norma de Alçadas e Aprovação de Documentos',
    body: [
      '1. Objetivo',
      'Definir as alçadas de elaboração, revisão independente e aprovação final para normas, políticas e comunicados sujeitos à trilha verificável de governança.',
      '',
      '2. Papéis e Segregação de Funções',
      '2.1 Autoria: elabora a minuta inicial, incorpora ajustes solicitados e assina o envio para revisão.',
      '2.2 Revisão independente: verifica aderência normativa, consistência técnica e completude da versão submetida.',
      '2.3 Governança: valida o cumprimento das etapas anteriores, aprova a publicação e autoriza a ancoragem do recibo.',
      '',
      '3. Periodicidade e Revisão',
      'Os documentos publicados devem ser revisados anualmente ou sempre que houver alteração regulatória relevante.',
    ].join('\n'),
  },
  {
    id: 'tecnologia',
    department: 'Tecnologia',
    title: 'Procedimento Operacional de Mudanças e Segurança',
    body: [
      '1. Objetivo',
      'Estabelecer o rito padronizado de avaliação de risco, validação técnica e janela de implantação para alterações em sistemas críticos.',
      '',
      '2. Requisitos Prévios',
      '2.1 Toda mudança deve conter escopo delimitado, critérios objetivos de validação e plano documentado de reversão.',
      '2.2 Credenciais, chaves privadas e segredos operacionais nunca devem ser incluídos em minutas, chamados ou repositórios.',
      '',
      '3. Validação e Evidências',
      'Os resultados de testes automatizados e verificações pós-implantação devem ser anexados ao histórico da revisão antes do encerramento.',
    ].join('\n'),
  },
  {
    id: 'recursos-humanos',
    department: 'Recursos Humanos',
    title: 'Diretriz Interna de Conduta e Trabalho Híbrido',
    body: [
      '1. Objetivo',
      'Orientar equipes e lideranças sobre convivência profissional, disponibilidade, segurança da informação e boas práticas no regime híbrido.',
      '',
      '2. Diretrizes Gerais',
      '2.1 O acompanhamento de entregas deve priorizar objetivos claros, transparência de prazos e respeito à jornada acordada.',
      '2.2 Equipamentos corporativos utilizados fora do escritório devem manter criptografia de disco ativa e bloqueio automático de tela.',
      '',
      '3. Canais de Apoio',
      'Dúvidas sobre aplicação desta diretriz devem ser encaminhadas à equipe de Recursos Humanos pelos canais institucionais.',
    ].join('\n'),
  },
  {
    id: 'comunicacao',
    department: 'Comunicação',
    title: 'Comunicado Institucional de Atualização Interna',
    body: [
      '1. Resumo',
      'Este comunicado apresenta as principais atualizações operacionais previstas para o próximo ciclo e os prazos relevantes para todas as áreas.',
      '',
      '2. O que muda',
      '- Contexto e motivação da atualização.',
      '- Impactos práticos para cada departamento.',
      '- Data de entrada em vigor e período de transição.',
      '',
      '3. Próximos Passos e Contato',
      'Em caso de dúvidas ou necessidade de materiais complementares, entre em contato com a área de Comunicação.',
    ].join('\n'),
  },
];

function resolveStorage(storage?: DraftStorageLike | null): DraftStorageLike | null {
  if (storage !== undefined) return storage;
  if (typeof window === 'undefined') return null;
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

export function getDraftStorageKey(scope: DraftStorageScope): string {
  if (scope.kind === 'new') {
    return `${DRAFT_STORAGE_PREFIX}new`;
  }
  return `${DRAFT_STORAGE_PREFIX}doc:${scope.documentId}:rev:${scope.revision}`;
}

export function getDocumentDraftKeyPrefix(documentId: string): string {
  return `${DRAFT_STORAGE_PREFIX}doc:${documentId}:rev:`;
}

function expectedBaseRevision(scope: DraftStorageScope): number | null {
  return scope.kind === 'document' ? scope.revision : null;
}

export function readLocalDraft(
  scope: DraftStorageScope,
  storage?: DraftStorageLike | null,
): LocalDocumentDraft | null {
  const target = resolveStorage(storage);
  if (!target) return null;

  const key = getDraftStorageKey(scope);
  let raw: string | null = null;
  try {
    raw = target.getItem(key);
  } catch {
    return null;
  }
  if (!raw) return null;

  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object') {
      clearLocalDraft(scope, target);
      return null;
    }

    const { title, department, body, updatedAt, baseRevision } = parsed;
    if (
      typeof title !== 'string' ||
      typeof department !== 'string' ||
      typeof body !== 'string' ||
      typeof updatedAt !== 'string'
    ) {
      clearLocalDraft(scope, target);
      return null;
    }

    const expectedRevision = expectedBaseRevision(scope);
    if (expectedRevision === null) {
      if (baseRevision !== null && baseRevision !== undefined) {
        clearLocalDraft(scope, target);
        return null;
      }
    } else if (baseRevision !== expectedRevision) {
      clearLocalDraft(scope, target);
      return null;
    }

    return {
      title,
      department,
      body,
      updatedAt,
      baseRevision: expectedRevision,
    };
  } catch {
    clearLocalDraft(scope, target);
    return null;
  }
}

export function writeLocalDraft(
  scope: DraftStorageScope,
  fields: DraftFields,
  storage?: DraftStorageLike | null,
  now: () => Date = () => new Date(),
): LocalDocumentDraft | null {
  const target = resolveStorage(storage);
  if (!target) return null;

  // Never persist credentials, Ed25519 private keys, passwords, or signatures:
  // only the non-secret document draft fields and revision metadata.
  const payload: LocalDocumentDraft = {
    title: String(fields.title ?? ''),
    department: String(fields.department ?? ''),
    body: String(fields.body ?? ''),
    updatedAt: now().toISOString(),
    baseRevision: expectedBaseRevision(scope),
  };

  try {
    target.setItem(getDraftStorageKey(scope), JSON.stringify(payload));
    return payload;
  } catch {
    return null;
  }
}

export function clearLocalDraft(
  scope: DraftStorageScope,
  storage?: DraftStorageLike | null,
): void {
  const target = resolveStorage(storage);
  if (!target) return;
  try {
    target.removeItem(getDraftStorageKey(scope));
  } catch {
    // Ignore storage removal errors in restricted/private browsing contexts.
  }
}

export function clearStaleDocumentDrafts(
  documentId: string,
  currentRevision: number,
  storage?: DraftStorageLike | null,
): void {
  const target = resolveStorage(storage);
  if (!target || typeof target.length !== 'number' || typeof target.key !== 'function') return;

  const prefix = getDocumentDraftKeyPrefix(documentId);
  const currentKey = getDraftStorageKey({ kind: 'document', documentId, revision: currentRevision });
  const staleKeys: string[] = [];

  try {
    for (let i = 0; i < target.length; i += 1) {
      const key = target.key(i);
      if (key && key.startsWith(prefix) && key !== currentKey) {
        staleKeys.push(key);
      }
    }
    for (const key of staleKeys) {
      target.removeItem(key);
    }
  } catch {
    // Ignore storage iteration/removal failures.
  }
}

export function isDraftDirty(current: DraftFields, baseline: DraftFields): boolean {
  return (
    current.title !== baseline.title ||
    current.department !== baseline.department ||
    current.body !== baseline.body
  );
}

export function formatDraftSavedTime(updatedAt: string): string {
  const parsed = new Date(updatedAt);
  if (Number.isNaN(parsed.getTime())) return '';
  return parsed.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
}

export interface SaveDraftShortcutEvent {
  readonly key: string;
  readonly ctrlKey?: boolean;
  readonly metaKey?: boolean;
  readonly shiftKey?: boolean;
  readonly altKey?: boolean;
}

export function isSaveDraftShortcut(event: SaveDraftShortcutEvent): boolean {
  return Boolean(
    (event.ctrlKey || event.metaKey) &&
      !event.altKey &&
      !event.shiftKey &&
      typeof event.key === 'string' &&
      event.key.toLowerCase() === 's',
  );
}

export function getDepartmentOptions(currentDepartment?: string): readonly string[] {
  const trimmed = typeof currentDepartment === 'string' ? currentDepartment.trim() : '';
  if (!trimmed || VALID_DOCUMENT_DEPARTMENTS.has(trimmed)) {
    return [...DOCUMENT_DEPARTMENTS];
  }
  return [...DOCUMENT_DEPARTMENTS, trimmed];
}
