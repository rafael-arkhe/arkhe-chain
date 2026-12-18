import type { MelodicLabIconName } from '../icons/melodic-lab-icons';

/** Modo de visualização ativo no comparador D3 de contorno melódico. */
export type ContourViewMode = 'superimposed' | 'split' | 'diff';

/** Estado de decisão conformal retornado pelo pipeline de alinhamento. */
export type ContourDecisionStatus = 'above_threshold' | 'below_threshold' | 'uncalibrated';

/** Representação mínima de uma nota para cálculo de domínio de altura MIDI. */
export interface ContourPitchNote {
  pitch: number;
  onset: number;
  duration: number;
  pitchName?: string;
}

/** Linha alinhada por tempo usada na tabela acessível e no modo Delta. */
export interface ContourRowInput {
  beat: number;
  pitchA: number | null;
  pitchNameA: string | null;
  pitchB: number | null;
  pitchNameB: string | null;
  delta: number | null;
}

/** Domínio dinâmico de altura MIDI e marcações do eixo Y. */
export interface ContourPitchDomain {
  minPitch: number;
  maxPitch: number;
  span: number;
  gridPitches: number[];
  tickValues: number[];
  tickStep: number;
}

/** Limites verticais em pixels de uma faixa no modo dividido. */
export interface SplitPaneBounds {
  top: number;
  bottom: number;
  height: number;
}

/** Geometria das duas faixas empilhadas (Alvo A acima de Alvo B) no modo dividido. */
export interface SplitPaneLayout {
  paneA: SplitPaneBounds;
  paneB: SplitPaneBounds;
  gap: number;
  dividerY: number;
}

/** Ponto alinhado por tempo com a diferença absoluta em semitons entre Alvo A e Alvo B. */
export interface ContourDiffPoint {
  beat: number;
  delta: number;
  pitchA: number;
  pitchB: number;
}

/** Resumo calculado das diferenças melódicas e configuração do eixo em semitons. */
export interface ContourDiffSummary {
  points: ContourDiffPoint[];
  maxDelta: number;
  yDomainMax: number;
  tickValues: number[];
  meanDelta: number;
  exactMatchCount: number;
  exactMatchRatio: number;
  verdictLabel: string;
}

/** Estado visual, ícone offline e rótulo em português do selo de alinhamento Smith-Waterman. */
export interface AlignmentBadgeState {
  status: ContourDecisionStatus;
  icon: MelodicLabIconName;
  statusLabel: string;
  containerClasses: string;
}

/** Contrato puro das funções de modelagem do gráfico de contorno melódico. */
export interface ContourChartModelContract {
  computePitchDomain(
    notesA: readonly Pick<ContourPitchNote, 'pitch'>[],
    notesB: readonly Pick<ContourPitchNote, 'pitch'>[],
    padding?: number,
  ): ContourPitchDomain;
  computeSplitPaneLayout(
    marginTop: number,
    innerHeight: number,
    gap?: number,
  ): SplitPaneLayout;
  computeContourDiffSummary(rows: readonly ContourRowInput[]): ContourDiffSummary;
  mapAlignmentBadgeState(status: ContourDecisionStatus): AlignmentBadgeState;
}
