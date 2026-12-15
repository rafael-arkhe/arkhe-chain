import {Injectable, computed, signal} from '@angular/core';
import {
  ArkheLedger,
  C2PAManifestDetail,
  JumbfScanResult,
  TrustPolicy,
} from '../models/arkhe.types';
import {C2paInspectState, C2paVerifiedStatus} from '../models/tab-views.types';

export interface C2paInspectSuccessResponse {
  available: true;
  verifier: string;
  installedVersion: string | null;
  status: C2paVerifiedStatus;
  manifestDetail: C2PAManifestDetail | null;
}

export interface C2paInspectUnavailableResponse {
  available: false;
  code?: string;
  error?: string;
  remediation?: string;
  verifier?: null;
  installedVersion?: null;
}

export interface InspectLocalAudioOptions {
  seq?: number;
  trustPolicy?: TrustPolicy;
}

const DEFAULT_MISSING_STATUS: C2paVerifiedStatus = {
  integrity: 'missing_manifest',
  signature: 'missing_manifest',
  hard_binding: 'missing_manifest',
  trust: 'missing_manifest',
};

const PENDING_STRUCTURAL_STATUS: C2paVerifiedStatus = {
  integrity: 'scanning',
  signature: 'not_checked_browser',
  hard_binding: 'not_checked',
  trust: 'not_checked_cli_required',
  source: 'browser_jumbf_scan',
};

@Injectable({
  providedIn: 'root',
})
export class C2paProvenanceStore {
  readonly c2paAVerified = signal<C2paVerifiedStatus>({...DEFAULT_MISSING_STATUS});
  readonly c2paBVerified = signal<C2paVerifiedStatus>({...DEFAULT_MISSING_STATUS});
  readonly c2paAManifestDetail = signal<C2PAManifestDetail | null>(null);
  readonly c2paBManifestDetail = signal<C2PAManifestDetail | null>(null);
  readonly c2paAInspectState = signal<C2paInspectState>('demo');
  readonly c2paBInspectState = signal<C2paInspectState>('demo');
  readonly activeInspectorTarget = signal<'A' | 'B'>('A');
  readonly drawerOpen = signal<boolean>(false);
  readonly dropzoneError = signal<string | null>(null);
  readonly c2paBackendAvailable = signal<boolean>(true);
  readonly c2paInstalledVersion = signal<string | null>('1.0.0');
  readonly c2paVerifierName = signal<string>('encypher-c2pa');
  readonly c2paBackendMessage = signal<string | null>(null);
  readonly c2paBackendRemediation = signal<string | null>(null);

  readonly activeInspectorStatus = computed<C2paVerifiedStatus>(() =>
    this.activeInspectorTarget() === 'A' ? this.c2paAVerified() : this.c2paBVerified(),
  );

  readonly activeInspectorManifest = computed<C2PAManifestDetail | null>(() =>
    this.activeInspectorTarget() === 'A' ? this.c2paAManifestDetail() : this.c2paBManifestDetail(),
  );

  readonly activeInspectorState = computed<C2paInspectState>(() =>
    this.activeInspectorTarget() === 'A' ? this.c2paAInspectState() : this.c2paBInspectState(),
  );

  private seqA = 0;
  private seqB = 0;
  private backendVerifiedSeqA = -1;
  private backendVerifiedSeqB = -1;

  resetFromScenario(
    c2paA: C2paVerifiedStatus & {manifestDetail?: C2PAManifestDetail},
    c2paB: C2paVerifiedStatus & {manifestDetail?: C2PAManifestDetail},
  ): void {
    this.seqA += 1;
    this.seqB += 1;
    this.backendVerifiedSeqA = -1;
    this.backendVerifiedSeqB = -1;
    this.c2paAVerified.set({...c2paA});
    this.c2paBVerified.set({...c2paB});
    this.c2paAManifestDetail.set(c2paA.manifestDetail ?? null);
    this.c2paBManifestDetail.set(c2paB.manifestDetail ?? null);
    this.c2paAInspectState.set('demo');
    this.c2paBInspectState.set('demo');
    this.dropzoneError.set(null);
    this.c2paBackendAvailable.set(true);
    this.c2paInstalledVersion.set('1.0.0');
    this.c2paVerifierName.set('encypher-c2pa');
    this.c2paBackendMessage.set(null);
    this.c2paBackendRemediation.set(null);
  }

  resetTargetFromScenario(
    target: 'A' | 'B',
    verified: C2paVerifiedStatus & {manifestDetail?: C2PAManifestDetail},
  ): void {
    this.bumpSeq(target);
    this.clearBackendVerifiedSeq(target);
    if (target === 'A') {
      this.c2paAVerified.set({...verified});
      this.c2paAManifestDetail.set(verified.manifestDetail ?? null);
      this.c2paAInspectState.set('demo');
    } else {
      this.c2paBVerified.set({...verified});
      this.c2paBManifestDetail.set(verified.manifestDetail ?? null);
      this.c2paBInspectState.set('demo');
    }
    this.dropzoneError.set(null);
  }

  beginLocalUpload(target: 'A' | 'B'): number {
    const seq = this.bumpSeq(target);
    this.clearBackendVerifiedSeq(target);
    this.dropzoneError.set(null);
    if (target === 'A') {
      this.c2paAVerified.set({...PENDING_STRUCTURAL_STATUS});
      this.c2paAManifestDetail.set(null);
      this.c2paAInspectState.set('inspecting');
    } else {
      this.c2paBVerified.set({...PENDING_STRUCTURAL_STATUS});
      this.c2paBManifestDetail.set(null);
      this.c2paBInspectState.set('inspecting');
    }
    return seq;
  }

  reconcileStructuralScan(
    target: 'A' | 'B',
    seq: number,
    scan: JumbfScanResult,
    computedSha: string,
    manifestDetail: C2PAManifestDetail | null,
    ledger: ArkheLedger,
  ): boolean {
    if (this.isStale(target, seq)) {
      return false;
    }
    if (this.getBackendVerifiedSeq(target) === seq) {
      return false;
    }

    const status = this.buildStructuralC2paStatus(target, scan, computedSha, ledger);
    const sanitizedManifestDetail: C2PAManifestDetail | null = manifestDetail
      ? {
          ...manifestDetail,
          certificate: {
            ...manifestDetail.certificate,
            status: 'untrusted_self_signed',
          },
        }
      : null;
    if (target === 'A') {
      this.c2paAVerified.set(status);
      this.c2paAManifestDetail.set(sanitizedManifestDetail);
    } else {
      this.c2paBVerified.set(status);
      this.c2paBManifestDetail.set(sanitizedManifestDetail);
    }
    return true;
  }

  async inspectLocalAudio(
    target: 'A' | 'B',
    file: File,
    bytes: Uint8Array,
    options: InspectLocalAudioOptions = {},
  ): Promise<boolean> {
    const seq = options.seq ?? this.beginLocalUpload(target);
    if (typeof fetch !== 'function') {
      return false;
    }

    const trustPolicy = options.trustPolicy ?? 'signer_trusted';
    this.setInspectState(target, 'inspecting');

    try {
      const mimeType =
        file.type && file.type.startsWith('audio/') ? file.type : 'application/octet-stream';
      const bodyBuffer = bytes.buffer.slice(
        bytes.byteOffset,
        bytes.byteOffset + bytes.byteLength,
      ) as ArrayBuffer;
      const response = await fetch('/api/c2pa/inspect', {
        method: 'POST',
        headers: {
          'Content-Type': mimeType,
          'X-Arkhe-Filename': encodeURIComponent(file.name || `audio_${target.toLowerCase()}.wav`),
        },
        body: bodyBuffer,
      });

      if (this.isStale(target, seq)) {
        return false;
      }

      if (response.status === 413) {
        const data = (await response.json().catch(() => ({}))) as {error?: string};
        this.dropzoneError.set(
          data.error ||
            'Arquivo excede o limite máximo de 25 MB para inspeção C2PA local (HTTP 413).',
        );
        this.setInspectState(target, 'failed');
        return false;
      }

      if (response.status === 503) {
        const data = (await response.json().catch(() => ({}))) as C2paInspectUnavailableResponse;
        this.c2paBackendAvailable.set(false);
        this.c2paInstalledVersion.set(null);
        this.c2paBackendMessage.set(
          data.error ||
            'Verificador C2PA local indisponível (encypher-c2pa ou c2patool não instalado).',
        );
        this.c2paBackendRemediation.set(
          data.remediation ||
            'Instale o verificador local com `pip install encypher-c2pa` ou `c2patool` no PATH. As verificações SHA-256 e MMR continuam ativas localmente.',
        );
        this.setInspectState(target, 'unavailable');
        return true;
      }

      if (!response.ok) {
        const data = (await response.json().catch(() => ({}))) as {error?: string};
        this.dropzoneError.set(
          data.error || `Falha na inspeção C2PA local (HTTP ${response.status}).`,
        );
        this.setInspectState(target, 'failed');
        return false;
      }

      const payload = (await response.json()) as C2paInspectSuccessResponse;
      if (this.isStale(target, seq)) {
        return false;
      }

      this.c2paBackendAvailable.set(true);
      this.c2paBackendMessage.set(null);
      this.c2paBackendRemediation.set(null);
      this.c2paVerifierName.set(payload.verifier || 'encypher-c2pa');
      this.c2paInstalledVersion.set(payload.installedVersion ?? null);
      this.setBackendVerifiedSeq(target, seq);

      const status: C2paVerifiedStatus = {
        ...payload.status,
        trust: payload.status.trust ?? 'untrusted',
      };
      if (target === 'A') {
        this.c2paAVerified.set(status);
        this.c2paAManifestDetail.set(payload.manifestDetail ?? null);
      } else {
        this.c2paBVerified.set(status);
        this.c2paBManifestDetail.set(payload.manifestDetail ?? null);
      }

      const baseOk =
        status.integrity === 'valid' &&
        status.signature === 'valid' &&
        status.hard_binding === 'match';
      const trustOk = trustPolicy !== 'signer_trusted' || status.trust === 'trusted';
      this.setInspectState(target, baseOk && trustOk ? 'verified' : 'failed');
      return true;
    } catch {
      if (this.isStale(target, seq)) {
        return false;
      }
      // Preserve local browser WASM/JUMBF SHA-256 and MMR workflow when /api/c2pa/inspect is unreachable
      this.setInspectState(target, 'demo');
      return false;
    }
  }

  toggleDemoIntegrity(target: 'A' | 'B'): void {
    const sig = target === 'A' ? this.c2paAVerified : this.c2paBVerified;
    sig.update(c => ({
      ...c,
      integrity: c.integrity === 'valid' ? 'invalid' : 'valid',
    }));
  }

  toggleDemoTrust(target: 'A' | 'B'): void {
    const statusSig = target === 'A' ? this.c2paAVerified : this.c2paBVerified;
    const manifestSig = target === 'A' ? this.c2paAManifestDetail : this.c2paBManifestDetail;
    const nextTrust = statusSig().trust === 'trusted' ? 'untrusted_self_signed' : 'trusted';

    statusSig.update(c => ({
      ...c,
      trust: nextTrust,
    }));

    manifestSig.update(detail =>
      detail
        ? {
            ...detail,
            certificate: {
              ...detail.certificate,
              status: nextTrust,
            },
          }
        : null,
    );
  }

  openInspector(target: 'A' | 'B'): void {
    this.activeInspectorTarget.set(target);
    this.drawerOpen.set(true);
  }

  closeInspector(): void {
    this.drawerOpen.set(false);
  }

  selectInspectorTarget(target: 'A' | 'B'): void {
    this.activeInspectorTarget.set(target);
  }

  dismissDropzoneError(): void {
    this.dropzoneError.set(null);
  }

  dismissBackendRemediation(): void {
    this.c2paBackendMessage.set(null);
    this.c2paBackendRemediation.set(null);
  }

  private buildStructuralC2paStatus(
    target: 'A' | 'B',
    scan: JumbfScanResult,
    computedSha: string,
    ledger: ArkheLedger,
  ): C2paVerifiedStatus {
    if (!scan.detected) {
      return {
        integrity: 'missing_manifest',
        signature: 'missing_manifest',
        hard_binding: 'missing_manifest',
        trust: 'missing_manifest',
        source: 'browser_jumbf_scan',
        jumbf: scan,
      };
    }

    const declaredSha = target === 'A' ? ledger.target_a.sha256 : ledger.target_b.sha256;
    const declaredC2paSha =
      target === 'A'
        ? ledger.c2pa?.a?.manifestDetail?.hardBindingSha256
        : ledger.c2pa?.b?.manifestDetail?.hardBindingSha256;

    let hardBinding = 'not_checked';
    if (scan.hardBindingDigestHex) {
      const digest = scan.hardBindingDigestHex.toLowerCase();
      if (
        digest === computedSha.toLowerCase() ||
        digest === declaredSha.toLowerCase() ||
        (declaredC2paSha && digest === declaredC2paSha.toLowerCase())
      ) {
        hardBinding = 'match';
      } else {
        hardBinding = 'mismatch';
      }
    }

    return {
      integrity: 'structural_only',
      signature: 'not_checked_browser',
      hard_binding: hardBinding,
      trust: 'not_checked_cli_required',
      source: 'browser_jumbf_scan',
      jumbf: scan,
    };
  }

  private bumpSeq(target: 'A' | 'B'): number {
    if (target === 'A') {
      this.seqA += 1;
      return this.seqA;
    }
    this.seqB += 1;
    return this.seqB;
  }

  private isStale(target: 'A' | 'B', seq: number): boolean {
    return (target === 'A' ? this.seqA : this.seqB) !== seq;
  }

  private setBackendVerifiedSeq(target: 'A' | 'B', seq: number): void {
    if (target === 'A') {
      this.backendVerifiedSeqA = seq;
    } else {
      this.backendVerifiedSeqB = seq;
    }
  }

  private clearBackendVerifiedSeq(target: 'A' | 'B'): void {
    if (target === 'A') {
      this.backendVerifiedSeqA = -1;
    } else {
      this.backendVerifiedSeqB = -1;
    }
  }

  private getBackendVerifiedSeq(target: 'A' | 'B'): number {
    return target === 'A' ? this.backendVerifiedSeqA : this.backendVerifiedSeqB;
  }

  private setInspectState(target: 'A' | 'B', state: C2paInspectState): void {
    if (target === 'A') {
      this.c2paAInspectState.set(state);
    } else {
      this.c2paBInspectState.set(state);
    }
  }
}
