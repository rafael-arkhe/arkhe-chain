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

const MIDI_MIN = 0;
const MIDI_MAX = 127;
const DEFAULT_MIN_PITCH = 59;
const DEFAULT_MAX_PITCH = 71;
const DENSE_TICK_SPAN_LIMIT = 16;

function buildSteppedRange(start: number, end: number, step: number): number[] {
  const values: number[] = [];
  for (let v = start; v <= end; v += step) {
    values.push(v);
  }
  if (values.length > 0 && values[values.length - 1] !== end) {
    if (end - values[values.length - 1] >= Math.ceil(step / 2)) {
      values.push(end);
    } else {
      values[values.length - 1] = end;
    }
  }
  return values;
}

function choosePitchTickStep(span: number): number {
  if (span <= DENSE_TICK_SPAN_LIMIT) return 1;
  if (span <= 32) return 2;
  if (span <= 48) return 4;
  if (span <= 72) return 6;
  return 12;
}

/**
 * Calcula dinamicamente o domínio de altura MIDI a partir de todas as notas
 * de Alvo A e Alvo B, aplicando margem vertical de 2 semitons limitada a 0..127
 * e espaçando os rótulos do eixo Y quando o intervalo excede 16 semitons.
 */
export function computePitchDomain(
  notesA: readonly Pick<ContourPitchNote, 'pitch'>[],
  notesB: readonly Pick<ContourPitchNote, 'pitch'>[],
  padding = 2,
): ContourPitchDomain {
  const pitches: number[] = [];
  for (const note of notesA) {
    if (Number.isFinite(note.pitch)) pitches.push(note.pitch);
  }
  for (const note of notesB) {
    if (Number.isFinite(note.pitch)) pitches.push(note.pitch);
  }

  let minPitch: number;
  let maxPitch: number;

  if (pitches.length === 0) {
    minPitch = DEFAULT_MIN_PITCH;
    maxPitch = DEFAULT_MAX_PITCH;
  } else {
    const rawMin = Math.min(...pitches);
    const rawMax = Math.max(...pitches);
    minPitch = Math.max(MIDI_MIN, Math.floor(rawMin) - padding);
    maxPitch = Math.min(MIDI_MAX, Math.ceil(rawMax) + padding);

    if (minPitch >= maxPitch) {
      if (maxPitch < MIDI_MAX) {
        maxPitch = Math.min(MIDI_MAX, minPitch + Math.max(1, padding));
      } else {
        minPitch = Math.max(MIDI_MIN, maxPitch - Math.max(1, padding));
      }
    }
  }

  const span = maxPitch - minPitch;
  const tickStep = choosePitchTickStep(span);
  const gridStep = span <= 24 ? 1 : tickStep;
  const gridPitches = buildSteppedRange(minPitch, maxPitch, gridStep);
  const tickValues = buildSteppedRange(minPitch, maxPitch, tickStep);

  return {
    minPitch,
    maxPitch,
    span,
    gridPitches,
    tickValues,
    tickStep,
  };
}

/**
 * Calcula a geometria vertical não sobreposta das duas faixas empilhadas
 * (Alvo A na faixa superior, Alvo B na faixa inferior) para o modo dividido.
 */
export function computeSplitPaneLayout(
  marginTop: number,
  innerHeight: number,
  gap = 24,
): SplitPaneLayout {
  const safeGap = Math.max(8, Math.min(gap, Math.floor(innerHeight * 0.25)));
  const paneHeight = Math.max(20, (innerHeight - safeGap) / 2);
  const paneATop = marginTop;
  const paneABottom = marginTop + paneHeight;
  const paneBTop = paneABottom + safeGap;
  const paneBBottom = marginTop + innerHeight;

  return {
    paneA: {
      top: paneATop,
      bottom: paneABottom,
      height: paneABottom - paneATop,
    },
    paneB: {
      top: paneBTop,
      bottom: paneBBottom,
      height: paneBBottom - paneBTop,
    },
    gap: safeGap,
    dividerY: paneABottom + safeGap / 2,
  };
}

/**
 * Constrói os pontos de diferença alinhados por tempo a partir de contourRows(),
 * define a escala em semitons [0, max(12, maxDelta)] e calcula o resumo do modo Delta.
 */
export function computeContourDiffSummary(
  rows: readonly ContourRowInput[],
): ContourDiffSummary {
  const points: ContourDiffPoint[] = [];
  for (const row of rows) {
    if (row.pitchA !== null && row.pitchB !== null) {
      const delta = row.delta ?? Math.abs(row.pitchA - row.pitchB);
      points.push({
        beat: row.beat,
        delta,
        pitchA: row.pitchA,
        pitchB: row.pitchB,
      });
    }
  }

  const maxDelta = points.length > 0 ? Math.max(...points.map((p) => p.delta)) : 0;
  const yDomainMax = Math.max(12, maxDelta);
  const tickStep = yDomainMax <= 12 ? 2 : yDomainMax <= 24 ? 4 : yDomainMax <= 48 ? 6 : Math.ceil(yDomainMax / 6);
  const tickValues = buildSteppedRange(0, yDomainMax, tickStep);

  const totalDelta = points.reduce((sum, p) => sum + p.delta, 0);
  const meanDelta = points.length > 0 ? totalDelta / points.length : 0;
  const exactMatchCount = points.filter((p) => p.delta === 0).length;
  const exactMatchRatio = points.length > 0 ? exactMatchCount / points.length : 0;

  let verdictLabel: string;
  if (points.length === 0) {
    verdictLabel = 'SEM TEMPOS ALINHADOS PARA CÁLCULO DE DELTA';
  } else if (maxDelta === 0) {
    verdictLabel = `Δ MÉDIO: 0.0 st · MÁX: 0 st · EXATOS: 100% (${exactMatchCount}/${points.length})`;
  } else {
    const exactPct = Math.round(exactMatchRatio * 100);
    verdictLabel = `Δ MÉDIO: ${meanDelta.toFixed(1)} st · MÁX: ${maxDelta} st · EXATOS: ${exactPct}% (${exactMatchCount}/${points.length})`;
  }

  return {
    points,
    maxDelta,
    yDomainMax,
    tickValues,
    meanDelta,
    exactMatchCount,
    exactMatchRatio,
    verdictLabel,
  };
}

/**
 * Mapeia o estado de decisão conformal para o estilo, ícone offline e rótulo em português
 * do selo de alinhamento Smith-Waterman.
 */
export function mapAlignmentBadgeState(
  status: ContourDecisionStatus,
): AlignmentBadgeState {
  switch (status) {
    case 'above_threshold':
      return {
        status,
        icon: 'check_circle',
        statusLabel: 'Acima do Limiar',
        containerClasses: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/20',
      };
    case 'below_threshold':
      return {
        status,
        icon: 'info',
        statusLabel: 'Abaixo do Limiar',
        containerClasses: 'bg-slate-800/80 text-slate-200 border-slate-600/60',
      };
    case 'uncalibrated':
      return {
        status,
        icon: 'warning_amber',
        statusLabel: 'Não Calibrado',
        containerClasses: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
      };
  }
}

/** Implementação canônica do contrato puro do modelo de contorno melódico. */
export const CONTOUR_CHART_MODEL: ContourChartModelContract = {
  computePitchDomain,
  computeSplitPaneLayout,
  computeContourDiffSummary,
  mapAlignmentBadgeState,
};
