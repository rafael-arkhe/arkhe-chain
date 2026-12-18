import {JumbfScanResult} from './arkhe.types';
import {C2PAVerifiedStatus} from '../services/preflight-verifier-core';

export type C2paVerifiedStatus = C2PAVerifiedStatus;

export interface LocalJumbfNotice {
  target: 'A' | 'B';
  fileName: string;
  scan: JumbfScanResult;
  status: C2PAVerifiedStatus;
}

export type IntakeMessageLevel = 'info' | 'warning' | 'error';

export interface IntakeMessage {
  id: string;
  level: IntakeMessageLevel;
  title: string;
  detail: string;
}

export const INTAKE_SEVERITY_LABELS: Readonly<Record<IntakeMessageLevel, string>> = {
  error: 'Erro',
  warning: 'Aviso',
  info: 'Informação',
};

export const INTAKE_SEVERITY_ICONS: Readonly<Record<IntakeMessageLevel, 'error' | 'warning' | 'info'>> = {
  error: 'error',
  warning: 'warning',
  info: 'info',
};

export type C2paInspectState = 'demo' | 'inspecting' | 'verified' | 'failed' | 'unavailable';

export interface MmrNodeVisual {
  id: string;
  label: string;
  x: number;
  y: number;
  height: number;
  isPeak: boolean;
  isInPath: boolean;
  isTargetLeaf: boolean;
}

export interface MmrEdgeVisual {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
}

export interface MmrMountainResult {
  valid: boolean;
  peakIndex: number;
  localIdx: number;
  height: number;
  directions: readonly string[];
  expHeights: readonly number[];
  error: string | null;
}

export interface MmrSvgVisual {
  nodes: readonly MmrNodeVisual[];
  edges: readonly MmrEdgeVisual[];
  width: number;
  height: number;
}

export interface ClopperPearsonResult {
  upper: number;
  percentage: string;
  passesGate: boolean;
}

export type AudioDeckTarget = 'A' | 'B';
export type AudioDeckSource = 'demo' | 'local';

export interface AudioDeckView {
  target: AudioDeckTarget;
  source: AudioDeckSource;
  isLocalUpload: boolean;
  isTampered: boolean;
  title: string;
  fileName: string;
  mimeType: string;
  formatLabel: string;
  subtitleLabel: string;
  subtitle: string;
  sizeKb: string;
  sampleRateHz: number | null;
  sampleRateLabel: string;
  compactFormatLabel: string;
  durationSec: number | null;
  durationLabel: string;
  channelCount: number | null;
  waveformLabel: string;
  waveformPoints: readonly number[];
  computedSha: string;
  declaredSha: string;
}

export type AudioComparativeMetricsSource = 'ledger' | 'browser_dsp' | 'analyzing' | 'unmeasured';
export type AudioMetricsSource = AudioComparativeMetricsSource;

export interface AudioComparativeMetricCard {
  id: string;
  label: string;
  value: string;
  detail: string;
  tone: 'neutral' | 'cyan' | 'amber' | 'purple' | 'emerald' | 'rose';
  valueTestId?: string;
}

export interface AudioComparativeMetricsView {
  source: AudioComparativeMetricsSource;
  badgeLabel: string;
  methodNote: string;
  cards: readonly AudioComparativeMetricCard[];
  errorDetail?: string | null;
  sourceLabel?: string;
  reason?: string | null;
  clapCosine?: string;
  pitchContourDtw?: string;
  harmonicChromaCorrelation?: string;
  rhythmOnsetIou?: string;
  melodicStatus?: string | null;
}
