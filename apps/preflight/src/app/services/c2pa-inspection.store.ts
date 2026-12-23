import {DestroyRef, Injectable, computed, inject, signal} from '@angular/core';
import {C2PAManifestDetail, TrustPolicy} from '../models/arkhe.types';
import {C2paInspectState} from '../models/tab-views.types';
import {C2PAVerifiedStatus} from './preflight-verifier-core';
import {SampleScenario} from './sample-ledgers';

export interface IntakeMessage {
  id: string;
  level: 'info' | 'warning' | 'error';
  title: string;
  detail: string;
}

export interface C2paStatusResponse {
  available: boolean;
  verifier: string | null;
  installedVersion: string | null;
  error: string | null;
  remediation: string | null;
}

export interface ProbeFailureState {
  available: false;
  verifier: null;
  installedVersion: null;
  message: string;
  remediation: string;
}

export function resolveProbeFailureState(
  status: number | null,
  forceRefresh: boolean,
): ProbeFailureState | null {
  if (!forceRefresh) {
    return null;
  }

  const message =
    status !== null
      ? `Falha ao consultar o verificador C2PA local (HTTP ${status}).`
      : 'Não foi possível conectar ao servidor local para verificar o status C2PA ou a resposta recebida é inválida.';

  const remediation =
    'Verifique se o servidor local do Preflight está em execução e respondendo em /api/c2pa/status e tente novamente. As verificações SHA-256 e MMR continuam ativas localmente.';

  return {
    available: false,
    verifier: null,
    installedVersion: null,
    message,
    remediation,
  };
}

export type JsonResponseParseResult<T> = {ok: true; data: T} | {ok: false; error: string};

export async function parseJsonResponse<T>(
  response: Response,
  endpoint: string,
): Promise<JsonResponseParseResult<T>> {
  const rawContentType = response.headers?.get('content-type')?.trim() ?? '';
  const contentType = rawContentType.toLowerCase();
  if (!contentType.includes('application/json') && !contentType.includes('+json')) {
    const received = rawContentType ? ` (${rawContentType})` : ' (ausente)';
    return {
      ok: false,
      error: `Resposta não-JSON recebida de ${endpoint}: Content-Type inválido${received}.`,
    };
  }

  try {
    const data = (await response.json()) as T;
    if (data === null || typeof data !== 'object') {
      return {
        ok: false,
        error: `Resposta JSON inválida ou corrompida recebida de ${endpoint}.`,
      };
    }
    return {ok: true, data};
  } catch {
    return {
      ok: false,
      error: `Resposta JSON inválida ou corrompida recebida de ${endpoint}.`,
    };
  }
}

interface C2paInspectSuccessResponse {
  available: true;
  verifier: string;
  installedVersion: string | null;
  status: C2PAVerifiedStatus;
  manifestDetail: C2PAManifestDetail | null;
}

interface C2paInspectUnavailableResponse {
  available: false;
  code?: string;
  error?: string;
  remediation?: string;
  verifier?: null;
  installedVersion?: null;
}

const DEFAULT_PENDING_STATUS: C2PAVerifiedStatus = {
  integrity: 'scanning',
  signature: 'not_checked_browser',
  hard_binding: 'not_checked',
  trust: 'not_checked_cli_required',
  source: 'browser_jumbf_scan',
};

const DEFAULT_DEMO_STATUS: C2PAVerifiedStatus = {
  integrity: 'valid',
  signature: 'valid',
  hard_binding: 'match',
  trust: 'trusted',
};

@Injectable({providedIn: 'root'})
export class C2paInspectionStore {
  private readonly destroyRef = inject(DestroyRef);

  // Audio source tracking
  readonly audioASource = signal<'demo' | 'local'>('demo');
  readonly audioBSource = signal<'demo' | 'local'>('demo');
  readonly audioAFileName = signal<string>('');
  readonly audioBFileName = signal<string>('');

  // Verified C2PA status & manifest details
  readonly c2paAVerified = signal<C2PAVerifiedStatus>(DEFAULT_DEMO_STATUS);
  readonly c2paBVerified = signal<C2PAVerifiedStatus>(DEFAULT_DEMO_STATUS);
  readonly c2paAInspectState = signal<C2paInspectState>('demo');
  readonly c2paBInspectState = signal<C2paInspectState>('demo');
  readonly c2paAManifestDetail = signal<C2PAManifestDetail | null>(null);
  readonly c2paBManifestDetail = signal<C2PAManifestDetail | null>(null);

  // Backend verifier health & capability state
  readonly c2paBackendAvailable = signal<boolean>(true);
  readonly c2paVerifierName = signal<string | null>('encypher-c2pa');
  readonly c2paInstalledVersion = signal<string | null>('1.0.0');
  readonly c2paBackendMessage = signal<string | null>(null);
  readonly c2paBackendRemediation = signal<string | null>(null);
  readonly isProbingStatus = signal<boolean>(false);

  // Intake errors & messages
  readonly dropzoneError = signal<string | null>(null);
  readonly intakeMessages = signal<IntakeMessage[]>([]);

  // Inspector UI state
  readonly activeInspectorTarget = signal<'A' | 'B'>('A');
  readonly expandedTargetDetail = signal<'A' | 'B' | null>(null);
  readonly pendingExternalFocusTarget = signal<'A' | 'B' | null>(null);
  readonly hasLocalFileA = signal<boolean>(false);
  readonly hasLocalFileB = signal<boolean>(false);
  readonly inspectionSettledSeq = signal<number>(0);

  // Computed views for active target in forensic inspector
  readonly activeSource = computed<'demo' | 'local'>(() =>
    this.activeInspectorTarget() === 'A' ? this.audioASource() : this.audioBSource(),
  );
  readonly activeFileName = computed<string>(() =>
    this.activeInspectorTarget() === 'A' ? this.audioAFileName() : this.audioBFileName(),
  );
  readonly activeVerifiedStatus = computed<C2PAVerifiedStatus>(() =>
    this.activeInspectorTarget() === 'A' ? this.c2paAVerified() : this.c2paBVerified(),
  );
  readonly activeInspectState = computed<C2paInspectState>(() =>
    this.activeInspectorTarget() === 'A' ? this.c2paAInspectState() : this.c2paBInspectState(),
  );
  readonly activeManifestDetail = computed<C2PAManifestDetail | null>(() =>
    this.activeInspectorTarget() === 'A' ? this.c2paAManifestDetail() : this.c2paBManifestDetail(),
  );
  readonly canReinspectActive = computed<boolean>(() =>
    this.activeInspectorTarget() === 'A'
      ? this.audioASource() === 'local' && this.hasLocalFileA()
      : this.audioBSource() === 'local' && this.hasLocalFileB(),
  );

  // Per-target abort controllers & monotonic sequence counters
  private abortControllerA: AbortController | null = null;
  private abortControllerB: AbortController | null = null;
  private seqA = 0;
  private seqB = 0;
  private serverCompletedSeqA = -1;
  private serverCompletedSeqB = -1;
  private localFileA: {file: File; bytes: Uint8Array} | null = null;
  private localFileB: {file: File; bytes: Uint8Array} | null = null;
  private intakeMessageSeq = 0;

  constructor() {
    this.destroyRef.onDestroy(() => {
      this.abortTarget('A');
      this.abortTarget('B');
    });
  }

  /**
   * Probes GET /api/c2pa/status on startup (or manually via "Verificar novamente")
   * without requiring an audio upload.
   */
  async probeBackendStatus(options?: {forceRefresh?: boolean}): Promise<void> {
    if (typeof window === 'undefined' || typeof fetch !== 'function') return;

    const forceRefresh = Boolean(options?.forceRefresh);
    this.isProbingStatus.set(true);
    try {
      const url = forceRefresh ? '/api/c2pa/status?refresh=1' : '/api/c2pa/status';
      const response = await fetch(url);
      if (!response.ok) {
        const failure = resolveProbeFailureState(response.status, forceRefresh);
        if (failure) {
          this.applyProbeFailureState(failure);
        }
        return;
      }
      const parsed = await parseJsonResponse<Partial<C2paStatusResponse>>(response, '/api/c2pa/status');
      if (!parsed.ok) {
        const failure = resolveProbeFailureState(null, forceRefresh);
        if (failure) {
          this.applyProbeFailureState(failure);
        }
        return;
      }
      const data = parsed.data;
      const available = Boolean(data.available);
      this.c2paBackendAvailable.set(available);
      this.c2paVerifierName.set(typeof data.verifier === 'string' ? data.verifier : null);
      this.c2paInstalledVersion.set(typeof data.installedVersion === 'string' ? data.installedVersion : null);
      this.c2paBackendMessage.set(
        available
          ? null
          : (typeof data.error === 'string' && data.error.trim()
              ? data.error
              : 'Verificador C2PA local indisponível (encypher-c2pa ou c2patool não instalado).'),
      );
      this.c2paBackendRemediation.set(
        available
          ? null
          : (typeof data.remediation === 'string' && data.remediation.trim()
              ? data.remediation
              : 'Instale o verificador canônico com `pip install encypher-c2pa` (ou instale `c2patool` no PATH) e reinicie o servidor local.'),
      );
    } catch {
      // Preserve silent boot when forceRefresh is false; report failure on manual recheck
      const failure = resolveProbeFailureState(null, forceRefresh);
      if (failure) {
        this.applyProbeFailureState(failure);
      }
    } finally {
      this.isProbingStatus.set(false);
    }
  }

  /**
   * Initiates an abortable backend C2PA inspection for a locally uploaded audio file.
   * Rapid replacement uploads cancel the previous in-flight request for the same target.
   */
  async inspectLocalAudio(
    target: 'A' | 'B',
    file: File,
    bytes: Uint8Array,
    trustPolicy: TrustPolicy = 'signer_trusted',
  ): Promise<void> {
    this.abortTarget(target);
    const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const seq = this.nextSeq(target);

    if (target === 'A') {
      this.abortControllerA = controller;
      this.serverCompletedSeqA = -1;
      this.localFileA = {file, bytes};
      this.hasLocalFileA.set(true);
      this.audioASource.set('local');
      this.audioAFileName.set(file.name);
      this.c2paAManifestDetail.set(null);
      this.c2paAVerified.set({...DEFAULT_PENDING_STATUS});
      this.c2paAInspectState.set('inspecting');
    } else {
      this.abortControllerB = controller;
      this.serverCompletedSeqB = -1;
      this.localFileB = {file, bytes};
      this.hasLocalFileB.set(true);
      this.audioBSource.set('local');
      this.audioBFileName.set(file.name);
      this.c2paBManifestDetail.set(null);
      this.c2paBVerified.set({...DEFAULT_PENDING_STATUS});
      this.c2paBInspectState.set('inspecting');
    }

    this.dropzoneError.set(null);

    const isStale = () => this.currentSeq(target) !== seq || Boolean(controller?.signal.aborted);

    if (typeof fetch !== 'function') {
      this.setInspectState(target, 'unavailable');
      this.notifySettled();
      return;
    }

    try {
      const mimeType = file.type && file.type.startsWith('audio/') ? file.type : 'application/octet-stream';
      const bodyBuffer = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
      const response = await fetch('/api/c2pa/inspect', {
        method: 'POST',
        headers: {
          'Content-Type': mimeType,
          'X-Arkhe-Filename': encodeURIComponent(file.name || `audio_${target.toLowerCase()}.wav`),
        },
        body: bodyBuffer,
        signal: controller?.signal,
      });

      if (isStale()) return;

      if (response.status === 413) {
        const data = (await response.json().catch(() => ({}))) as {error?: string};
        const errorMsg =
          data.error || 'Arquivo excede o limite máximo de 25 MB para inspeção C2PA local (HTTP 413).';
        this.dropzoneError.set(errorMsg);
        this.addIntakeMessage('error', `Alvo ${target}: arquivo acima do limite`, errorMsg);
        this.setInspectState(target, 'failed');
        this.notifySettled();
        return;
      }

      if (response.status === 503) {
        const data = (await response.json().catch(() => ({}))) as C2paInspectUnavailableResponse;
        const message =
          data.error || 'Verificador C2PA local indisponível (encypher-c2pa ou c2patool não instalado).';
        const remediation =
          data.remediation ||
          'Instale o verificador local com `pip install encypher-c2pa` ou `c2patool` no PATH. As verificações SHA-256 e MMR continuam ativas localmente.';
        this.c2paBackendAvailable.set(false);
        this.c2paVerifierName.set(null);
        this.c2paInstalledVersion.set(null);
        this.c2paBackendMessage.set(message);
        this.c2paBackendRemediation.set(remediation);
        this.addIntakeMessage('warning', `Alvo ${target}: verificador C2PA indisponível`, remediation);
        this.setInspectState(target, 'unavailable');
        this.notifySettled();
        return;
      }

      if (!response.ok) {
        const data = (await response.json().catch(() => ({}))) as {error?: string};
        const errorMsg = data.error || `Falha na inspeção C2PA local (HTTP ${response.status}).`;
        this.dropzoneError.set(errorMsg);
        this.addIntakeMessage('error', `Alvo ${target}: falha na inspeção C2PA`, errorMsg);
        this.setInspectState(target, 'failed');
        this.notifySettled();
        return;
      }

      const parsed = await parseJsonResponse<C2paInspectSuccessResponse>(response, '/api/c2pa/inspect');
      if (isStale()) return;
      if (!parsed.ok) {
        this.dropzoneError.set(parsed.error);
        this.addIntakeMessage('error', `Alvo ${target}: resposta inválida na inspeção C2PA`, parsed.error);
        this.setInspectState(target, 'failed');
        this.notifySettled();
        return;
      }
      const payload = parsed.data;

      this.c2paBackendAvailable.set(true);
      this.c2paBackendMessage.set(null);
      this.c2paBackendRemediation.set(null);
      this.c2paVerifierName.set(payload.verifier || 'encypher-c2pa');
      this.c2paInstalledVersion.set(payload.installedVersion ?? null);

      const status: C2PAVerifiedStatus = {
        ...payload.status,
        trust: payload.status.trust ?? 'untrusted',
      };

      if (target === 'A') {
        this.serverCompletedSeqA = seq;
        this.c2paAVerified.set(status);
        this.c2paAManifestDetail.set(payload.manifestDetail ?? null);
      } else {
        this.serverCompletedSeqB = seq;
        this.c2paBVerified.set(status);
        this.c2paBManifestDetail.set(payload.manifestDetail ?? null);
      }

      const baseOk = status.integrity === 'valid' && status.signature === 'valid' && status.hard_binding === 'match';
      const trustOk = trustPolicy !== 'signer_trusted' || status.trust === 'trusted';
      this.setInspectState(target, baseOk && trustOk ? 'verified' : 'failed');
      this.notifySettled();
    } catch (error: unknown) {
      if (isStale() || this.isAbortError(error)) {
        return;
      }
      // Preserve offline SHA-256, MMR, and browser JUMBF scan fallback when backend is unreachable
      this.setInspectState(target, 'unavailable');
      this.notifySettled();
    } finally {
      if (target === 'A' && this.abortControllerA === controller) {
        this.abortControllerA = null;
      } else if (target === 'B' && this.abortControllerB === controller) {
        this.abortControllerB = null;
      }
    }
  }

  /**
   * Re-runs backend C2PA inspection for a previously uploaded local file.
   */
  async reinspectTarget(target: 'A' | 'B', trustPolicy: TrustPolicy = 'signer_trusted'): Promise<void> {
    const entry = target === 'A' ? this.localFileA : this.localFileB;
    const source = target === 'A' ? this.audioASource() : this.audioBSource();
    if (source !== 'local' || !entry) return;
    await this.inspectLocalAudio(target, entry.file, entry.bytes, trustPolicy);
  }

  /**
   * Applies structural browser JUMBF scan output for a local upload ONLY if
   * a completed server verification has not already settled for this upload sequence.
   */
  applyBrowserJumbfFallback(
    target: 'A' | 'B',
    status: C2PAVerifiedStatus,
    manifestDetail: C2PAManifestDetail | null,
  ): void {
    const source = target === 'A' ? this.audioASource() : this.audioBSource();
    if (source !== 'local') return;

    const currentSeq = this.currentSeq(target);
    const serverSeq = target === 'A' ? this.serverCompletedSeqA : this.serverCompletedSeqB;
    if (serverSeq === currentSeq) {
      return;
    }

    if (target === 'A') {
      this.c2paAVerified.set(status);
      this.c2paAManifestDetail.set(manifestDetail);
    } else {
      this.c2paBVerified.set(status);
      this.c2paBManifestDetail.set(manifestDetail);
    }
  }

  /**
   * Resets a single target back to its canonical demo scenario state.
   */
  resetTargetToDemo(
    target: 'A' | 'B',
    fileName: string,
    verified: C2PAVerifiedStatus & {manifestDetail?: C2PAManifestDetail},
  ): void {
    this.abortTarget(target);
    this.nextSeq(target);

    if (target === 'A') {
      this.serverCompletedSeqA = -1;
      this.localFileA = null;
      this.hasLocalFileA.set(false);
      this.audioASource.set('demo');
      this.audioAFileName.set(fileName);
      this.c2paAInspectState.set('demo');
      this.c2paAVerified.set(verified);
      this.c2paAManifestDetail.set(verified.manifestDetail ?? null);
    } else {
      this.serverCompletedSeqB = -1;
      this.localFileB = null;
      this.hasLocalFileB.set(false);
      this.audioBSource.set('demo');
      this.audioBFileName.set(fileName);
      this.c2paBInspectState.set('demo');
      this.c2paBVerified.set(verified);
      this.c2paBManifestDetail.set(verified.manifestDetail ?? null);
    }
  }

  /**
   * Resets both targets to a canonical demo scenario and clears transient intake alerts.
   */
  resetBothToDemo(scenario: SampleScenario): void {
    this.resetTargetToDemo('A', scenario.audioAName, scenario.c2paAVerified);
    this.resetTargetToDemo('B', scenario.audioBName, scenario.c2paBVerified);
    this.dropzoneError.set(null);
    this.intakeMessages.set([]);
    this.expandedTargetDetail.set(null);
    this.pendingExternalFocusTarget.set(null);
  }

  /**
   * Demo-only integrity toggle with defensive guard against local uploads.
   * Returns true if toggled, false if blocked because target is a local upload.
   */
  toggleDemoIntegrity(target: 'A' | 'B'): boolean {
    const source = target === 'A' ? this.audioASource() : this.audioBSource();
    if (source === 'local') {
      return false;
    }
    if (target === 'A') {
      this.c2paAVerified.update(c => ({
        ...c,
        integrity: c.integrity === 'valid' ? 'invalid' : 'valid',
      }));
    } else {
      this.c2paBVerified.update(c => ({
        ...c,
        integrity: c.integrity === 'valid' ? 'invalid' : 'valid',
      }));
    }
    return true;
  }

  /**
   * Demo-only trust toggle with defensive guard against local uploads.
   * Returns true if toggled, false if blocked because target is a local upload.
   */
  toggleDemoTrust(target: 'A' | 'B'): boolean {
    const source = target === 'A' ? this.audioASource() : this.audioBSource();
    if (source === 'local') {
      return false;
    }
    if (target === 'A') {
      this.c2paAVerified.update(c => ({
        ...c,
        trust: c.trust === 'trusted' ? 'untrusted_self_signed' : 'trusted',
      }));
    } else {
      this.c2paBVerified.update(c => ({
        ...c,
        trust: c.trust === 'trusted' ? 'untrusted_self_signed' : 'trusted',
      }));
    }
    return true;
  }

  selectInspectorTarget(target: 'A' | 'B'): void {
    this.activeInspectorTarget.set(target);
  }

  expandTargetDetail(target: 'A' | 'B'): void {
    this.activeInspectorTarget.set(target);
    this.expandedTargetDetail.set(target);
    this.pendingExternalFocusTarget.set(target);
  }

  toggleTargetDetail(target: 'A' | 'B'): void {
    this.pendingExternalFocusTarget.set(null);
    if (this.expandedTargetDetail() === target) {
      this.expandedTargetDetail.set(null);
      return;
    }
    this.activeInspectorTarget.set(target);
    this.expandedTargetDetail.set(target);
  }

  clearExternalFocusTarget(): void {
    this.pendingExternalFocusTarget.set(null);
  }

  setDropzoneError(message: string | null): void {
    this.dropzoneError.set(message);
  }

  dismissDropzoneError(): void {
    this.dropzoneError.set(null);
  }

  dismissBackendRemediation(): void {
    this.c2paBackendMessage.set(null);
    this.c2paBackendRemediation.set(null);
  }

  addIntakeMessage(level: 'info' | 'warning' | 'error', title: string, detail: string): IntakeMessage {
    const msg: IntakeMessage = {
      id: `intake-${++this.intakeMessageSeq}`,
      level,
      title,
      detail,
    };
    this.intakeMessages.update(list => [...list, msg]);
    return msg;
  }

  dismissIntakeMessage(id: string): void {
    this.intakeMessages.update(list => list.filter(m => m.id !== id));
  }

  clearIntakeMessages(): void {
    this.intakeMessages.set([]);
  }

  private applyProbeFailureState(failure: ProbeFailureState): void {
    this.c2paBackendAvailable.set(failure.available);
    this.c2paVerifierName.set(failure.verifier);
    this.c2paInstalledVersion.set(failure.installedVersion);
    this.c2paBackendMessage.set(failure.message);
    this.c2paBackendRemediation.set(failure.remediation);
  }

  private abortTarget(target: 'A' | 'B'): void {
    if (target === 'A' && this.abortControllerA) {
      this.abortControllerA.abort();
      this.abortControllerA = null;
    } else if (target === 'B' && this.abortControllerB) {
      this.abortControllerB.abort();
      this.abortControllerB = null;
    }
  }

  private nextSeq(target: 'A' | 'B'): number {
    return target === 'A' ? ++this.seqA : ++this.seqB;
  }

  private currentSeq(target: 'A' | 'B'): number {
    return target === 'A' ? this.seqA : this.seqB;
  }

  private setInspectState(target: 'A' | 'B', state: C2paInspectState): void {
    if (target === 'A') {
      this.c2paAInspectState.set(state);
    } else {
      this.c2paBInspectState.set(state);
    }
  }

  private notifySettled(): void {
    this.inspectionSettledSeq.update(n => n + 1);
  }

  private isAbortError(error: unknown): boolean {
    return error instanceof Error && error.name === 'AbortError';
  }
}
