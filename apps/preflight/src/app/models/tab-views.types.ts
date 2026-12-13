export interface C2paVerifiedStatus {
  integrity: string;
  signature: string;
  hard_binding: string;
  trust: string;
}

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
