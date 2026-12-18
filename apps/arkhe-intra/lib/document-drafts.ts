import type { DocumentTemplate, DraftStorageScope, LocalDocumentDraft } from './types';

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

  // Never persist credentials, Ed25519 private keys, passwords, or signatures —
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
