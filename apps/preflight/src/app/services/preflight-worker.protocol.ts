import {
  ArkheLedger,
  C2PAManifestDetail,
  JumbfScanResult,
  PreflightVerificationReport,
  TrustPolicy,
  VerificationMode
} from '../models/arkhe.types';
import {C2PAVerifiedStatus} from './preflight-verifier-core';

export interface WorkerVerificationPayload {
  ledger: ArkheLedger;
  mode: VerificationMode;
  trustPolicy: TrustPolicy;
  requireTrustPolicy?: TrustPolicy | null;
  audioAId?: string | null;
  audioBId?: string | null;
  audioASha256?: string;
  audioBSha256?: string;
  c2paAVerified?: C2PAVerifiedStatus;
  c2paBVerified?: C2PAVerifiedStatus;
  c2paVerifyAvailable?: boolean;
  c2paInstalledVersion?: string | null;
  online?: boolean;
  solanaRpcUrl?: string;
}

export interface RegisterAudioRequest {
  type: 'REGISTER_AUDIO';
  requestId: number;
  audioId: string;
  buffer: ArrayBuffer;
}

export interface RunVerificationRequest {
  type: 'RUN_VERIFICATION';
  requestId: number;
  payload: WorkerVerificationPayload;
}

export interface ReleaseAudioRequest {
  type: 'RELEASE_AUDIO';
  requestId: number;
  audioId: string;
}

export interface AudioMetricsDspResult {
  rmsEnergyDistance: number;
  zeroCrossingDelta: number;
  spectralCentroidCosine: number;
  chromaCorrelation: number;
  sampleRate: number;
  analyzedDurationSec: number;
  computeTimeMs: number;
}

export interface ComputeAudioMetricsRequest {
  type: 'COMPUTE_AUDIO_METRICS';
  requestId: number;
  sampleRate: number;
  pcmA: Float32Array;
  pcmB: Float32Array;
}

export type PreflightWorkerRequest =
  | RegisterAudioRequest
  | RunVerificationRequest
  | ReleaseAudioRequest
  | ComputeAudioMetricsRequest;

export interface AudioRegisteredResponse {
  type: 'AUDIO_REGISTERED';
  requestId: number;
  audioId: string;
  sha256: string;
  jumbfScan: JumbfScanResult;
  hasC2paManifest: boolean;
  c2paStatus: C2PAVerifiedStatus;
  c2paManifestDetail: C2PAManifestDetail | null;
  c2paError: string | null;
}

export interface VerificationResultResponse {
  type: 'VERIFICATION_RESULT';
  requestId: number;
  report: PreflightVerificationReport;
}

export interface AudioReleasedResponse {
  type: 'AUDIO_RELEASED';
  requestId: number;
  audioId: string;
}

export interface AudioMetricsResultResponse {
  type: 'AUDIO_METRICS_RESULT';
  requestId: number;
  metrics: AudioMetricsDspResult;
}

export interface WorkerErrorResponse {
  type: 'ERROR';
  requestId: number;
  message: string;
}

export type PreflightWorkerResponse =
  | AudioRegisteredResponse
  | VerificationResultResponse
  | AudioReleasedResponse
  | AudioMetricsResultResponse
  | WorkerErrorResponse;
