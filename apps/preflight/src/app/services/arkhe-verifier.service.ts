import {DestroyRef, Injectable, InjectionToken, inject} from '@angular/core';
import {createTrustedWorkerScriptUrl} from '@arkhe/offline-web-policy/trusted-types';
import {
  ArkheLedger,
  C2PAManifestDetail,
  GoldenVectorResult,
  JumbfScanResult,
  MMRPathStep,
  MMRPeak,
  PreflightCheck,
  PreflightVerificationReport,
  TrustPolicy,
  VerificationMode
} from '../models/arkhe.types';
import {parseC2paManifestWithWasm} from './c2pa-wasm-parser';
import {sha256} from './crypto-utils';
import {scanJumbfC2pa} from './jumbf-c2pa-scanner';
import {
  ACCEPTED_TRUST_BASIS,
  ACCEPTED_TRUST_STATUSES,
  C2PAVerifiedStatus,
  COMMITMENT_DOMAIN,
  CONTENT_FIELDS,
  ED25519_PREFIX,
  MEMO_PREFIX,
  MEMO_PROGRAM_ID,
  MAX_LEDGER_JSON_BYTES,
  MMR_ALGORITHM,
  MMR_VERSION,
  REQUIRED_GROUPS,
  SCHEMA_VERSION,
  VALID_TRUST_POLICIES,
  bagPeaks,
  checkTrustContext,
  checkTrustPolicyBinding,
  computeAnchorCommitment,
  computeContentHash,
  computeEnvelopeHash,
  enforceReleaseGates,
  expectedDirections,
  expectedMemo,
  foldPath,
  formatJsonError,
  hAscii,
  isHex64,
  leafToMountain,
  pairIdCanonical,
  parseAndValidateLedgerJson,
  parseJsonRejectingDuplicates,
  runGoldenVectors,
  runPreflightVerificationCore,
  validateJsonByteLength,
  validateJsonSize
} from './preflight-verifier-core';
import {
  AudioMetricsDspResult,
  PreflightWorkerRequest,
  PreflightWorkerResponse,
  WorkerVerificationPayload
} from './preflight-worker.protocol';
import {computeAudioDspMetrics} from './preflight-worker.handler';

export {
  ACCEPTED_TRUST_BASIS,
  ACCEPTED_TRUST_STATUSES,
  COMMITMENT_DOMAIN,
  CONTENT_FIELDS,
  ED25519_PREFIX,
  MAX_LEDGER_JSON_BYTES,
  MEMO_PREFIX,
  MEMO_PROGRAM_ID,
  MMR_ALGORITHM,
  MMR_VERSION,
  REQUIRED_GROUPS,
  SCHEMA_VERSION,
  VALID_TRUST_POLICIES
};

export interface PreflightWorkerLike {
  postMessage(message: PreflightWorkerRequest, transfer?: Transferable[]): void;
  terminate(): void;
  onmessage: ((event: MessageEvent<PreflightWorkerResponse>) => void) | null;
  onerror: ((event: ErrorEvent) => void) | null;
}

export type PreflightWorkerFactory = () => PreflightWorkerLike;

export const PREFLIGHT_WORKER_FACTORY = new InjectionToken<PreflightWorkerFactory>(
  'PREFLIGHT_WORKER_FACTORY'
);

export interface RegisteredAudioResult {
  audioId: string;
  sha256: string;
  jumbfScan: JumbfScanResult;
  hasC2paManifest: boolean;
  c2paStatus: C2PAVerifiedStatus;
  c2paManifestDetail: C2PAManifestDetail | null;
  c2paError: string | null;
}

export interface RunPreflightVerificationParams {
  ledger: ArkheLedger;
  mode: VerificationMode;
  trustPolicy: TrustPolicy;
  requireTrustPolicy?: TrustPolicy | null;
  audioAId?: string | null;
  audioBId?: string | null;
  audioABytes?: Uint8Array;
  audioBBytes?: Uint8Array;
  audioASha256?: string;
  audioBSha256?: string;
  c2paAVerified?: C2PAVerifiedStatus;
  c2paBVerified?: C2PAVerifiedStatus;
  c2paVerifyAvailable?: boolean;
  c2paInstalledVersion?: string | null;
  online?: boolean;
  solanaRpcUrl?: string;
}

interface PendingRegister {
  kind: 'register';
  resolve: (value: RegisteredAudioResult) => void;
  reject: (reason: Error) => void;
}

interface PendingVerification {
  kind: 'verify';
  resolve: (value: PreflightVerificationReport) => void;
  reject: (reason: Error) => void;
}

interface PendingAudioMetrics {
  kind: 'audio_metrics';
  resolve: (value: AudioMetricsDspResult) => void;
  reject: (reason: Error) => void;
}

type PendingRequest = PendingRegister | PendingVerification | PendingAudioMetrics;

@Injectable({
  providedIn: 'root'
})
export class ArkheVerifierService {
  private readonly destroyRef = inject(DestroyRef, {optional: true});
  private readonly customWorkerFactory = inject(PREFLIGHT_WORKER_FACTORY, {optional: true});

  private worker: PreflightWorkerLike | null = null;
  private disposed = false;
  private nextRequestId = 0;
  private nextAudioSeq = 0;
  private latestVerificationRequestId = 0;

  private readonly pendingRequests = new Map<number, PendingRequest>();
  private readonly audioDigestCache = new Map<string, string>();
  private readonly workerRegisteredAudioIds = new Set<string>();
  private readonly bufferCache = new WeakMap<Uint8Array, Promise<RegisteredAudioResult>>();

  constructor() {
    this.destroyRef?.onDestroy(() => {
      this.dispose();
    });
  }

  // --- Utility Primitives (delegated to pure core) ---

  isHex64(val: unknown): boolean {
    return isHex64(val);
  }

  hAscii(str: string): string {
    return hAscii(str);
  }

  pairIdCanonical(shaA: string, shaB: string): string {
    return pairIdCanonical(shaA, shaB);
  }

  computeAnchorCommitment(contentHashHex: string, mmrRootHex: string): Uint8Array {
    return computeAnchorCommitment(contentHashHex, mmrRootHex);
  }

  expectedMemo(contentHashHex: string, mmrRootHex: string): string {
    return expectedMemo(contentHashHex, mmrRootHex);
  }

  // --- MMR Primitives ---

  foldPath(leafHex: string, path: MMRPathStep[]): string {
    return foldPath(leafHex, path);
  }

  bagPeaks(peaks: MMRPeak[]): string {
    return bagPeaks(peaks);
  }

  leafToMountain(leafIndex: number, leafCount: number): [number, number, number] {
    return leafToMountain(leafIndex, leafCount);
  }

  expectedDirections(localIndex: number, height: number): ('L' | 'R')[] {
    return expectedDirections(localIndex, height);
  }

  computeContentHash(ledger: ArkheLedger): string {
    return computeContentHash(ledger);
  }

  computeEnvelopeHash(
    contentHash: string,
    anchor: unknown,
    c2pa: unknown,
    trustPolicy: string,
    trustContext: unknown
  ): string {
    return computeEnvelopeHash(contentHash, anchor, c2pa, trustPolicy, trustContext);
  }

  parseJsonRejectingDuplicates(rawJson: string): {parsed: unknown; error: string | null} {
    return parseJsonRejectingDuplicates(rawJson);
  }

  parseAndValidateLedgerJson(rawJson: string): ArkheLedger {
    return parseAndValidateLedgerJson(rawJson);
  }

  formatJsonError(error: unknown, fallback?: string): string {
    return formatJsonError(error, fallback);
  }

  validateJsonByteLength(byteLength: number): string | null {
    return validateJsonByteLength(byteLength);
  }

  validateJsonSize(rawJson: string): string | null {
    return validateJsonSize(rawJson);
  }

  runGoldenVectors(): GoldenVectorResult[] {
    return runGoldenVectors();
  }

  checkTrustPolicyBinding(ledger: ArkheLedger, requirePolicy?: TrustPolicy | null): PreflightCheck[] {
    return checkTrustPolicyBinding(ledger, requirePolicy);
  }

  checkTrustContext(
    ledger: ArkheLedger,
    mode: VerificationMode,
    c2paVerifyAvailable = true,
    installedVersion: string | null = '1.0.0'
  ): PreflightCheck[] {
    return checkTrustContext(ledger, mode, c2paVerifyAvailable, installedVersion);
  }

  enforceReleaseGates(checks: PreflightCheck[]): [boolean, string[]] {
    return enforceReleaseGates(checks);
  }

  // --- Worker Audio Registration & Lifecycle ---

  async registerAudio(bytes: Uint8Array): Promise<RegisteredAudioResult> {
    const audioId = `audio-${++this.nextAudioSeq}`;
    const worker = this.ensureWorker();

    if (!worker) {
      const [digest, c2paParsed] = await Promise.all([
        sha256(bytes),
        parseC2paManifestWithWasm(bytes)
      ]);
      const jumbfScan = scanJumbfC2pa(bytes);
      this.audioDigestCache.set(audioId, digest);
      return {
        audioId,
        sha256: digest,
        jumbfScan,
        hasC2paManifest: c2paParsed.hasManifest,
        c2paStatus: c2paParsed.status,
        c2paManifestDetail: c2paParsed.manifestDetail,
        c2paError: c2paParsed.parseError ?? null
      };
    }

    const requestId = ++this.nextRequestId;
    // Copy exact byte slice into a standalone ArrayBuffer so transferring ownership
    // to the worker never detaches the main-thread Uint8Array buffer.
    const copied = new Uint8Array(bytes.byteLength);
    copied.set(bytes);
    const transferable = copied.buffer;

    return new Promise<RegisteredAudioResult>((resolve, reject) => {
      this.pendingRequests.set(requestId, {kind: 'register', resolve, reject});
      worker.postMessage(
        {
          type: 'REGISTER_AUDIO',
          requestId,
          audioId,
          buffer: transferable
        },
        [transferable]
      );
    });
  }

  releaseAudio(audioId: string | null | undefined): void {
    if (!audioId) return;
    this.audioDigestCache.delete(audioId);
    const hadInWorker = this.workerRegisteredAudioIds.delete(audioId);
    if (this.worker && hadInWorker) {
      const requestId = ++this.nextRequestId;
      this.worker.postMessage({
        type: 'RELEASE_AUDIO',
        requestId,
        audioId
      });
    }
  }

  async computeAudioMetrics(
    pcmA: Float32Array,
    pcmB: Float32Array,
    sampleRate: number
  ): Promise<AudioMetricsDspResult> {
    const worker = this.ensureWorker();
    if (!worker) {
      return computeAudioDspMetrics(pcmA, pcmB, sampleRate);
    }

    const requestId = ++this.nextRequestId;
    const copyA = new Float32Array(pcmA.length);
    copyA.set(pcmA);
    const copyB = new Float32Array(pcmB.length);
    copyB.set(pcmB);

    return new Promise<AudioMetricsDspResult>((resolve, reject) => {
      this.pendingRequests.set(requestId, {kind: 'audio_metrics', resolve, reject});
      worker.postMessage(
        {
          type: 'COMPUTE_AUDIO_METRICS',
          requestId,
          sampleRate,
          pcmA: copyA,
          pcmB: copyB
        },
        [copyA.buffer, copyB.buffer]
      );
    });
  }

  dispose(): void {
    this.disposed = true;
    this.terminateWorker(new Error('Verificador preflight encerrado.'));
    this.audioDigestCache.clear();
    this.workerRegisteredAudioIds.clear();
  }

  // --- Main Verification Engine (Worker Client + Core Fallback) ---

  async runPreflightVerification(params: RunPreflightVerificationParams): Promise<PreflightVerificationReport> {
    const worker = this.ensureWorker();

    let audioAId = params.audioAId ?? null;
    let audioBId = params.audioBId ?? null;
    let audioASha256 = params.audioASha256;
    let audioBSha256 = params.audioBSha256;

    // Resolve audio A digest / worker ID without rehashing identical buffers
    if (audioAId) {
      if (!audioASha256) {
        audioASha256 = this.audioDigestCache.get(audioAId);
      }
    } else if (!audioASha256 && params.audioABytes) {
      const reg = await this.getOrRegisterBuffer(params.audioABytes);
      audioAId = reg.audioId;
      audioASha256 = reg.sha256;
    }

    // Resolve audio B digest / worker ID without rehashing identical buffers
    if (audioBId) {
      if (!audioBSha256) {
        audioBSha256 = this.audioDigestCache.get(audioBId);
      }
    } else if (!audioBSha256 && params.audioBBytes) {
      const reg = await this.getOrRegisterBuffer(params.audioBBytes);
      audioBId = reg.audioId;
      audioBSha256 = reg.sha256;
    }

    const requestId = ++this.nextRequestId;
    this.latestVerificationRequestId = requestId;

    if (!worker) {
      return runPreflightVerificationCore({
        ledger: params.ledger,
        mode: params.mode,
        trustPolicy: params.trustPolicy,
        requireTrustPolicy: params.requireTrustPolicy,
        audioABytes: audioASha256 ? undefined : params.audioABytes,
        audioBBytes: audioBSha256 ? undefined : params.audioBBytes,
        audioASha256,
        audioBSha256,
        c2paAVerified: params.c2paAVerified,
        c2paBVerified: params.c2paBVerified,
        c2paVerifyAvailable: params.c2paVerifyAvailable,
        c2paInstalledVersion: params.c2paInstalledVersion,
        online: params.online,
        solanaRpcUrl: params.solanaRpcUrl
      });
    }

    const payload: WorkerVerificationPayload = {
      ledger: params.ledger,
      mode: params.mode,
      trustPolicy: params.trustPolicy,
      requireTrustPolicy: params.requireTrustPolicy,
      audioAId: audioAId && this.workerRegisteredAudioIds.has(audioAId) ? audioAId : null,
      audioBId: audioBId && this.workerRegisteredAudioIds.has(audioBId) ? audioBId : null,
      audioASha256: audioAId && this.workerRegisteredAudioIds.has(audioAId) ? undefined : audioASha256,
      audioBSha256: audioBId && this.workerRegisteredAudioIds.has(audioBId) ? undefined : audioBSha256,
      c2paAVerified: params.c2paAVerified,
      c2paBVerified: params.c2paBVerified,
      c2paVerifyAvailable: params.c2paVerifyAvailable,
      c2paInstalledVersion: params.c2paInstalledVersion,
      online: params.online,
      solanaRpcUrl: params.solanaRpcUrl
    };

    return new Promise<PreflightVerificationReport>((resolve, reject) => {
      this.pendingRequests.set(requestId, {kind: 'verify', resolve, reject});
      worker.postMessage({
        type: 'RUN_VERIFICATION',
        requestId,
        payload
      });
    });
  }

  // --- Private Worker Management ---

  private getOrRegisterBuffer(bytes: Uint8Array): Promise<RegisteredAudioResult> {
    const cached = this.bufferCache.get(bytes);
    if (cached) {
      return cached;
    }
    const pending = this.registerAudio(bytes).catch(err => {
      this.bufferCache.delete(bytes);
      throw err;
    });
    this.bufferCache.set(bytes, pending);
    return pending;
  }

  private ensureWorker(): PreflightWorkerLike | null {
    if (this.disposed) {
      return null;
    }
    if (this.worker) {
      return this.worker;
    }
    if (!this.customWorkerFactory && typeof Worker === 'undefined') {
      return null;
    }

    const instance: PreflightWorkerLike = this.customWorkerFactory
      ? this.customWorkerFactory()
      : (new Worker(
          createTrustedWorkerScriptUrl(
            new URL('./preflight-verifier.worker', import.meta.url),
          ) as unknown as URL,
          {
            type: 'module'
          },
        ) as unknown as PreflightWorkerLike);

    instance.onmessage = (event: MessageEvent<PreflightWorkerResponse>) => {
      this.handleWorkerMessage(event.data);
    };

    instance.onerror = (event: ErrorEvent) => {
      const errorMsg = event?.message || 'Erro inesperado no Web Worker de verificação preflight.';
      this.handleWorkerCrash(new Error(errorMsg));
    };

    this.worker = instance;
    return instance;
  }

  private handleWorkerMessage(message: PreflightWorkerResponse): void {
    switch (message.type) {
      case 'AUDIO_REGISTERED': {
        this.audioDigestCache.set(message.audioId, message.sha256);
        this.workerRegisteredAudioIds.add(message.audioId);
        const pending = this.pendingRequests.get(message.requestId);
        if (pending && pending.kind === 'register') {
          this.pendingRequests.delete(message.requestId);
          pending.resolve({
            audioId: message.audioId,
            sha256: message.sha256,
            jumbfScan: message.jumbfScan,
            hasC2paManifest: message.hasC2paManifest,
            c2paStatus: message.c2paStatus,
            c2paManifestDetail: message.c2paManifestDetail,
            c2paError: message.c2paError
          });
        }
        return;
      }

      case 'VERIFICATION_RESULT': {
        const pending = this.pendingRequests.get(message.requestId);
        this.pendingRequests.delete(message.requestId);

        // Drop superseded verification responses so stale reports never resolve or render
        if (message.requestId < this.latestVerificationRequestId) {
          return;
        }

        // Prune any older pending verification entries that were superseded
        for (const [id, entry] of this.pendingRequests.entries()) {
          if (entry.kind === 'verify' && id < this.latestVerificationRequestId) {
            this.pendingRequests.delete(id);
          }
        }

        if (pending && pending.kind === 'verify') {
          pending.resolve(message.report);
        }
        return;
      }

      case 'AUDIO_RELEASED': {
        return;
      }

      case 'AUDIO_METRICS_RESULT': {
        const pending = this.pendingRequests.get(message.requestId);
        this.pendingRequests.delete(message.requestId);
        if (pending && pending.kind === 'audio_metrics') {
          pending.resolve(message.metrics);
        }
        return;
      }

      case 'ERROR': {
        const pending = this.pendingRequests.get(message.requestId);
        this.pendingRequests.delete(message.requestId);
        if (pending) {
          if (pending.kind === 'verify' && message.requestId < this.latestVerificationRequestId) {
            return;
          }
          pending.reject(new Error(message.message));
        }
        return;
      }
    }
  }

  private handleWorkerCrash(error: Error): void {
    this.terminateWorker(error);
    this.workerRegisteredAudioIds.clear();
    // Restart a fresh worker immediately if not disposed
    if (!this.disposed) {
      this.ensureWorker();
    }
  }

  private terminateWorker(reason: Error): void {
    if (this.worker) {
      this.worker.onmessage = null;
      this.worker.onerror = null;
      this.worker.terminate();
      this.worker = null;
    }
    for (const [id, pending] of this.pendingRequests.entries()) {
      this.pendingRequests.delete(id);
      pending.reject(reason);
    }
  }
}
