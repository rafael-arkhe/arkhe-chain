import {DestroyRef, Injectable, InjectionToken, inject} from '@angular/core';
import {
  ArkheLedger,
  GoldenVectorResult,
  MMRPathStep,
  MMRPeak,
  PreflightCheck,
  PreflightVerificationReport,
  TrustPolicy,
  VerificationMode
} from '../models/arkhe.types';
import {sha256} from './crypto-utils';
import {
  ACCEPTED_TRUST_BASIS,
  ACCEPTED_TRUST_STATUSES,
  C2PAVerifiedStatus,
  COMMITMENT_DOMAIN,
  CONTENT_FIELDS,
  ED25519_PREFIX,
  MEMO_PREFIX,
  MEMO_PROGRAM_ID,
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
  hAscii,
  isHex64,
  leafToMountain,
  pairIdCanonical,
  parseJsonRejectingDuplicates,
  runGoldenVectors,
  runPreflightVerificationCore
} from './preflight-verifier-core';
import {
  base58Decode,
  base58Encode,
  canonicalSha256,
  clopperPearsonUpper,
  hexToBytes,
  sha256AsciiSync,
  sha256Memoized,
  sha256Sync
} from './crypto-utils';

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

type PendingRequest = PendingRegister | PendingVerification;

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

  // --- Main Verification Engine (v23) ---

  async runPreflightVerification(params: {
    ledger: ArkheLedger;
    mode: VerificationMode;
    trustPolicy: TrustPolicy;
    requireTrustPolicy?: TrustPolicy | null;
    audioABytes?: Uint8Array;
    audioBBytes?: Uint8Array;
    audioASha256?: string;
    audioBSha256?: string;
    c2paAVerified?: {integrity: string; signature: string; hard_binding: string; trust?: string};
    c2paBVerified?: {integrity: string; signature: string; hard_binding: string; trust?: string};
    online?: boolean;
    solanaRpcUrl?: string;
  }): Promise<PreflightVerificationReport> {
    const startTime = performance.now();
    let checks: PreflightCheck[] = [];
    const {ledger, mode, requireTrustPolicy} = params;

    // Self-test check first
    const selftestResults = this.runGoldenVectors();
    const selftestPassed = selftestResults.every(r => r.status === 'PASS');

  async registerAudio(bytes: Uint8Array): Promise<RegisteredAudioResult> {
    const audioId = `audio-${++this.nextAudioSeq}`;
    const worker = this.ensureWorker();

    if (!worker) {
      const digest = await sha256(bytes);
      this.audioDigestCache.set(audioId, digest);
      return {audioId, sha256: digest};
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

    // 2. Audio Binding (I1a & I1b) - P1-2: Obrigatório em ambos os modos
    const [shaA, shaB] = await Promise.all([
      params.audioASha256 !== undefined
        ? Promise.resolve(params.audioASha256)
        : params.audioABytes
          ? sha256Memoized(params.audioABytes)
          : Promise.resolve(undefined),
      params.audioBSha256 !== undefined
        ? Promise.resolve(params.audioBSha256)
        : params.audioBBytes
          ? sha256Memoized(params.audioBBytes)
          : Promise.resolve(undefined)
    ]);

    if (shaA !== undefined) {
      const matchA = shaA === ledger.target_a.sha256;
      checks.push({
        id: 'I1a',
        name: 'Audio A SHA-256',
        result: matchA ? 'PASS' : 'FAIL',
        detail: matchA ? `${shaA.slice(0, 16)}… (Match)` : `Calculado ${shaA.slice(0, 12)}… ≠ Esperado ${ledger.target_a.sha256.slice(0, 12)}…`,
        severity: 'hard',
        category: 'audio'
      });
    } else {
      checks.push({
        id: 'I1a',
        name: 'Audio A existe',
        result: 'FAIL',
        detail: 'Arquivo de áudio do Alvo A não encontrado',
        severity: 'hard',
        category: 'audio'
      });
    }
  }

    if (shaB !== undefined) {
      const matchB = shaB === ledger.target_b.sha256;
      checks.push({
        id: 'I1b',
        name: 'Audio B SHA-256',
        result: matchB ? 'PASS' : 'FAIL',
        detail: matchB ? `${shaB.slice(0, 16)}… (Match)` : `Calculado ${shaB.slice(0, 12)}… ≠ Esperado ${ledger.target_b.sha256.slice(0, 12)}…`,
        severity: 'hard',
        category: 'audio'
      });
    } else {
      checks.push({
        id: 'I1b',
        name: 'Audio B existe',
        result: 'FAIL',
        detail: 'Arquivo de áudio do Alvo B não encontrado',
        severity: 'hard',
        category: 'audio'
      });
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
      : (new Worker(new URL('./preflight-verifier.worker', import.meta.url), {
          type: 'module'
        }) as unknown as PreflightWorkerLike);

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
          pending.resolve({audioId: message.audioId, sha256: message.sha256});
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
