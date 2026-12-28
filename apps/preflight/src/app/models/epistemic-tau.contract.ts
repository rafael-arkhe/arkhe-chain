/**
 * Contrato puro de estado epistêmico `τ` para a interface do Arkhe Preflight.
 *
 * Semântica fail-closed (pt-BR, sem linguagem antropomórfica):
 * - VERIFICADO: todos os invariantes obrigatórios e portões de release passaram com evidência verificável.
 * - HOLD: falha impeditiva (hard failure) ou bloqueio de portão de release detectado.
 * - INDETERMINATE: verificação em andamento, erro de execução ou evidência parcial (modo sanity/avisos/checks externos pendentes).
 * - NAO_DEMONSTRADO: nenhuma evidência criptográfica verificada foi produzida para o artefato atual.
 */

export type EpistemicTauState =
  | 'VERIFICADO'
  | 'HOLD'
  | 'INDETERMINATE'
  | 'NAO_DEMONSTRADO';

/**
 * Rótulos canônicos `τ` definidos em `governance/ptbr-glossary.v1.json::epistemicClarity.canonicalTauLabels`.
 */
export const CANONICAL_TAU_LABELS = Object.freeze([
  'CONFIRMADO',
  'REPORTADO',
  'DERIVADO',
  'HIPÓTESE',
  'NÃO ENCONTRADO',
] as const);

export type CanonicalTauLabel = (typeof CANONICAL_TAU_LABELS)[number];

/**
 * Aviso canônico de escopo epistêmico C2PA (`origem ≠ veracidade`) em `pt-BR`.
 * Consumido tanto pela aba C2PA quanto pelos exportadores JSON, CSV e impressão.
 */
export const C2PA_EPISTEMIC_SCOPE_NOTICE =
  'Escopo epistêmico C2PA: um manifesto C2PA comprova origem criptográfica e integridade pós-assinatura, não veracidade factual do conteúdo (origem ≠ veracidade). A ausência de manifesto indica apenas falta de evidência C2PA embutida, não adulteração comprovada.' as const;

export interface EpistemicExportMetadata {
  readonly epistemicState: EpistemicTauState;
  readonly canonicalTauLabel: CanonicalTauLabel;
  readonly shortBadgePtBr: string;
  readonly descriptionPtBr: string;
  readonly c2paScopeNotice: string;
}

/**
 * Ponte semiótica fail-closed entre `EpistemicTauState` e a taxonomia canônica `τ`,
 * espelhando `rafael-arkhe/arkhe/arkhe-ui/src/cockpit/epistemic-tau.ts`.
 */
export const EPISTEMIC_STATE_TO_CANONICAL_TAU: Readonly<
  Record<EpistemicTauState, CanonicalTauLabel>
> = Object.freeze({
  VERIFICADO: 'CONFIRMADO',
  HOLD: 'HIPÓTESE',
  INDETERMINATE: 'HIPÓTESE',
  NAO_DEMONSTRADO: 'NÃO ENCONTRADO',
});

export type EpistemicTauSourceKind =
  | 'preflight_runtime'
  | 'preflight_worker_error'
  | 'preflight_pending';

export type EpistemicTauTone =
  | 'verified'
  | 'hold'
  | 'indeterminate'
  | 'not_demonstrated';

export interface EpistemicTauWcagColors {
  readonly surfaceHex: string;
  readonly textHex: string;
  readonly borderHex: string;
  readonly pageBackgroundHex: string;
}

export interface EpistemicTauDescriptor {
  readonly state: EpistemicTauState;
  readonly canonicalTauLabel: CanonicalTauLabel;
  readonly labelPtBr: string;
  readonly shortBadgePtBr: string;
  readonly descriptionPtBr: string;
  readonly ariaAnnouncementPrefixPtBr: string;
  readonly tone: EpistemicTauTone;
  readonly wcagColors: EpistemicTauWcagColors;
}

export interface EpistemicTauEvidence {
  readonly source: EpistemicTauSourceKind;
  readonly sourceLabelPtBr: string;
  readonly summaryPtBr: string;
  readonly totalChecks: number;
  readonly passCount: number;
  readonly failCount: number;
  readonly warnCount: number;
  readonly notCheckedCount: number;
  readonly hardFailureIds: readonly string[];
  readonly releaseIssues: readonly string[];
  readonly executionTimeMs: number | null;
  readonly mode: 'sanity' | 'release' | null;
}

export interface EpistemicTauSnapshot {
  readonly state: EpistemicTauState;
  readonly descriptor: EpistemicTauDescriptor;
  readonly evidence: EpistemicTauEvidence;
  readonly announcementPtBr: string;
  readonly updatedAt: string;
}

export interface EpistemicTauCheckLike {
  readonly id: string;
  readonly result: 'PASS' | 'FAIL' | 'WARN' | 'NOT_CHECKED';
  readonly severity: 'hard' | 'external' | 'heuristic';
}

export interface EpistemicTauReportLike {
  readonly timestamp: string;
  readonly mode: 'sanity' | 'release';
  readonly isReleaseGrade: boolean;
  readonly overallStatus: 'PASS' | 'FAIL';
  readonly checks: readonly EpistemicTauCheckLike[];
  readonly hardFailures: readonly EpistemicTauCheckLike[];
  readonly releaseIssues: readonly string[];
  readonly executionTimeMs: number;
}

export interface EpistemicTauResolverInput {
  readonly report: EpistemicTauReportLike | null;
  readonly isVerifying?: boolean;
  readonly verificationError?: string | null;
}

export const EPISTEMIC_TAU_STATES: readonly EpistemicTauState[] = [
  'VERIFICADO',
  'HOLD',
  'INDETERMINATE',
  'NAO_DEMONSTRADO',
] as const;

export const PREFLIGHT_PAGE_BACKGROUND_HEX = '#09090b';

/**
 * Paleta WCAG 2.2 AA para os 4 estados epistêmicos `τ` alinhada a `@arkhe/tokens`:
 * - Superfícies e bordas correspondem a `var(--status-*)` e `var(--surface)` (`#09090b`)
 * - Contraste texto/superfície >= 4.5:1 (SC 1.4.3)
 * - Contraste borda/fundo de página >= 3:1 (SC 1.4.11)
 */
export const EPISTEMIC_TAU_WCAG_PALETTE: Readonly<Record<EpistemicTauState, EpistemicTauWcagColors>> = {
  VERIFICADO: {
    surfaceHex: '#0d2b28',
    textHex: '#a7f3d0',
    borderHex: '#2dd4bf',
    pageBackgroundHex: PREFLIGHT_PAGE_BACKGROUND_HEX,
  },
  HOLD: {
    surfaceHex: '#2c1419',
    textHex: '#fda4af',
    borderHex: '#fb7185',
    pageBackgroundHex: PREFLIGHT_PAGE_BACKGROUND_HEX,
  },
  INDETERMINATE: {
    surfaceHex: '#2a2110',
    textHex: '#fbbf24',
    borderHex: '#fbbf24',
    pageBackgroundHex: PREFLIGHT_PAGE_BACKGROUND_HEX,
  },
  NAO_DEMONSTRADO: {
    surfaceHex: '#232327',
    textHex: '#e4e4e7',
    borderHex: '#94a3b8',
    pageBackgroundHex: PREFLIGHT_PAGE_BACKGROUND_HEX,
  },
};

export const EPISTEMIC_TAU_DESCRIPTORS: Readonly<Record<EpistemicTauState, EpistemicTauDescriptor>> = {
  VERIFICADO: {
    state: 'VERIFICADO',
    canonicalTauLabel: EPISTEMIC_STATE_TO_CANONICAL_TAU.VERIFICADO,
    labelPtBr: EPISTEMIC_STATE_TO_CANONICAL_TAU.VERIFICADO,
    shortBadgePtBr: 'τ = CONFIRMADO',
    descriptionPtBr:
      'Todos os invariantes obrigatórios e portões criptográficos foram validados com evidência verificável.',
    ariaAnnouncementPrefixPtBr: 'Estado epistêmico tau: CONFIRMADO.',
    tone: 'verified',
    wcagColors: EPISTEMIC_TAU_WCAG_PALETTE.VERIFICADO,
  },
  HOLD: {
    state: 'HOLD',
    canonicalTauLabel: EPISTEMIC_STATE_TO_CANONICAL_TAU.HOLD,
    labelPtBr: EPISTEMIC_STATE_TO_CANONICAL_TAU.HOLD,
    shortBadgePtBr: 'τ = HIPÓTESE',
    descriptionPtBr:
      'Retido: falha impeditiva ou bloqueio de portão de release detectado. Liberação retida em modo fail-closed.',
    ariaAnnouncementPrefixPtBr: 'Estado epistêmico tau: HIPÓTESE.',
    tone: 'hold',
    wcagColors: EPISTEMIC_TAU_WCAG_PALETTE.HOLD,
  },
  INDETERMINATE: {
    state: 'INDETERMINATE',
    canonicalTauLabel: EPISTEMIC_STATE_TO_CANONICAL_TAU.INDETERMINATE,
    labelPtBr: EPISTEMIC_STATE_TO_CANONICAL_TAU.INDETERMINATE,
    shortBadgePtBr: 'τ = HIPÓTESE',
    descriptionPtBr:
      'Indeterminado: verificação em andamento, erro de execução ou evidência parcial com pendências externas sem conclusão definitiva.',
    ariaAnnouncementPrefixPtBr: 'Estado epistêmico tau: HIPÓTESE.',
    tone: 'indeterminate',
    wcagColors: EPISTEMIC_TAU_WCAG_PALETTE.INDETERMINATE,
  },
  NAO_DEMONSTRADO: {
    state: 'NAO_DEMONSTRADO',
    canonicalTauLabel: EPISTEMIC_STATE_TO_CANONICAL_TAU.NAO_DEMONSTRADO,
    labelPtBr: EPISTEMIC_STATE_TO_CANONICAL_TAU.NAO_DEMONSTRADO,
    shortBadgePtBr: 'τ = NÃO ENCONTRADO',
    descriptionPtBr:
      'Nenhuma evidência criptográfica verificada foi produzida para o artefato atual.',
    ariaAnnouncementPrefixPtBr: 'Estado epistêmico tau: NÃO ENCONTRADO.',
    tone: 'not_demonstrated',
    wcagColors: EPISTEMIC_TAU_WCAG_PALETTE.NAO_DEMONSTRADO,
  },
};
