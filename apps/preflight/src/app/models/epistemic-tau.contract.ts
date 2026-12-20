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

export const PREFLIGHT_PAGE_BACKGROUND_HEX = '#0d1322';

/**
 * Paleta WCAG 2.2 AA para os 4 estados epistêmicos `τ`:
 * - Contraste texto/superfície >= 4.5:1 (SC 1.4.3)
 * - Contraste borda/fundo de página (#0d1322) >= 3:1 (SC 1.4.11)
 */
export const EPISTEMIC_TAU_WCAG_PALETTE: Readonly<Record<EpistemicTauState, EpistemicTauWcagColors>> = {
  VERIFICADO: {
    surfaceHex: '#062c22',
    textHex: '#a7f3d0',
    borderHex: '#10b981',
    pageBackgroundHex: PREFLIGHT_PAGE_BACKGROUND_HEX,
  },
  HOLD: {
    surfaceHex: '#350d16',
    textHex: '#fecdd3',
    borderHex: '#f43f5e',
    pageBackgroundHex: PREFLIGHT_PAGE_BACKGROUND_HEX,
  },
  INDETERMINATE: {
    surfaceHex: '#332105',
    textHex: '#fde68a',
    borderHex: '#f59e0b',
    pageBackgroundHex: PREFLIGHT_PAGE_BACKGROUND_HEX,
  },
  NAO_DEMONSTRADO: {
    surfaceHex: '#1e293b',
    textHex: '#e2e8f0',
    borderHex: '#94a3b8',
    pageBackgroundHex: PREFLIGHT_PAGE_BACKGROUND_HEX,
  },
};

export const EPISTEMIC_TAU_DESCRIPTORS: Readonly<Record<EpistemicTauState, EpistemicTauDescriptor>> = {
  VERIFICADO: {
    state: 'VERIFICADO',
    labelPtBr: 'VERIFICADO',
    shortBadgePtBr: 'τ = VERIFICADO',
    descriptionPtBr:
      'Todos os invariantes obrigatórios e portões criptográficos foram validados com evidência verificável.',
    ariaAnnouncementPrefixPtBr: 'Estado epistêmico tau: VERIFICADO.',
    tone: 'verified',
    wcagColors: EPISTEMIC_TAU_WCAG_PALETTE.VERIFICADO,
  },
  HOLD: {
    state: 'HOLD',
    labelPtBr: 'HOLD',
    shortBadgePtBr: 'τ = HOLD',
    descriptionPtBr:
      'Falha impeditiva ou bloqueio de portão de release detectado. Liberação retida em modo fail-closed.',
    ariaAnnouncementPrefixPtBr: 'Estado epistêmico tau: HOLD.',
    tone: 'hold',
    wcagColors: EPISTEMIC_TAU_WCAG_PALETTE.HOLD,
  },
  INDETERMINATE: {
    state: 'INDETERMINATE',
    labelPtBr: 'INDETERMINATE',
    shortBadgePtBr: 'τ = INDETERMINATE',
    descriptionPtBr:
      'Verificação em andamento, erro de execução ou evidência parcial com pendências externas sem conclusão definitiva.',
    ariaAnnouncementPrefixPtBr: 'Estado epistêmico tau: INDETERMINATE.',
    tone: 'indeterminate',
    wcagColors: EPISTEMIC_TAU_WCAG_PALETTE.INDETERMINATE,
  },
  NAO_DEMONSTRADO: {
    state: 'NAO_DEMONSTRADO',
    labelPtBr: 'NÃO DEMONSTRADO',
    shortBadgePtBr: 'τ = NÃO DEMONSTRADO',
    descriptionPtBr:
      'Nenhuma evidência criptográfica verificada foi produzida para o artefato atual.',
    ariaAnnouncementPrefixPtBr: 'Estado epistêmico tau: NÃO DEMONSTRADO.',
    tone: 'not_demonstrated',
    wcagColors: EPISTEMIC_TAU_WCAG_PALETTE.NAO_DEMONSTRADO,
  },
};
