import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {C2PAManifestDetail} from '../models/arkhe.types';
import {C2paInspectionStore} from './c2pa-inspection.store';
import {buildSampleScenarios} from './sample-ledgers';

function makeAudioFile(name: string, bytes: Uint8Array, type = 'audio/wav'): File {
  return {
    name,
    type,
    size: bytes.byteLength,
    arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
  } as unknown as File;
}

const SAMPLE_MANIFEST: C2PAManifestDetail = {
  claimGenerator: 'Arkhe C2PA Audio Toolkit v23.0.1',
  title: 'master_inverno.wav',
  format: 'audio/wav',
  hardBindingSha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
  certificate: {
    subject: 'CN=Studio Master Signer #04, O=Arkhe Audio Mastering',
    issuer: 'CN=Arkhe Root CA G2, O=Arkhe Provenance Labs, C=BR',
    serialNumber: '0x4A9F:21C8:88E0:0012:B7D1',
    validFrom: '2025-01-10T00:00:00Z',
    validTo: '2027-01-10T23:59:59Z',
    fingerprintSha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    status: 'trusted',
  },
  assertions: [
    {label: 'c2pa.actions', data: {actions: [{action: 'c2pa.created'}]}},
    {label: 'c2pa.hash.data', data: {alg: 'sha256'}},
  ],
};

describe('C2paInspectionStore', () => {
  let store: C2paInspectionStore;

  beforeEach(() => {
    TestBed.configureTestingModule({});
    store = TestBed.inject(C2paInspectionStore);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    TestBed.resetTestingModule();
  });

  it('probes GET /api/c2pa/status and updates unavailable verifier remediation state', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          available: false,
          verifier: null,
          installedVersion: null,
          error: 'Verificador C2PA local indisponível.',
          remediation: 'Execute pip install encypher-c2pa ou instale c2patool.',
        }),
        {status: 200, headers: {'Content-Type': 'application/json'}},
      ),
    );

    await store.probeBackendStatus();

    expect(fetchSpy).toHaveBeenCalledWith('/api/c2pa/status');
    expect(store.c2paBackendAvailable()).toBe(false);
    expect(store.c2paVerifierName()).toBeNull();
    expect(store.c2paInstalledVersion()).toBeNull();
    expect(store.c2paBackendMessage()).toContain('indisponível');
    expect(store.c2paBackendRemediation()).toContain('encypher-c2pa');

    // Force refresh passes ?refresh=1 and restores available state
    fetchSpy.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          available: true,
          verifier: 'c2patool',
          installedVersion: '0.9.12',
          error: null,
          remediation: null,
        }),
        {status: 200, headers: {'Content-Type': 'application/json'}},
      ),
    );

    await store.probeBackendStatus({forceRefresh: true});

    expect(fetchSpy).toHaveBeenLastCalledWith('/api/c2pa/status?refresh=1');
    expect(store.c2paBackendAvailable()).toBe(true);
    expect(store.c2paVerifierName()).toBe('c2patool');
    expect(store.c2paInstalledVersion()).toBe('0.9.12');
    expect(store.c2paBackendMessage()).toBeNull();
    expect(store.c2paBackendRemediation()).toBeNull();
  });

  it('reports pt-BR error state on probeBackendStatus({forceRefresh: true}) for HTTP 502, non-JSON HTML, and network errors', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');

    // 1. HTTP 502 Bad Gateway
    fetchSpy.mockResolvedValueOnce(
      new Response('Bad Gateway', {
        status: 502,
        headers: {'Content-Type': 'text/plain'},
      }),
    );

    await store.probeBackendStatus({forceRefresh: true});

    expect(fetchSpy).toHaveBeenLastCalledWith('/api/c2pa/status?refresh=1');
    expect(store.c2paBackendAvailable()).toBe(false);
    expect(store.c2paVerifierName()).toBeNull();
    expect(store.c2paInstalledVersion()).toBeNull();
    expect(store.c2paBackendMessage()).toContain('HTTP 502');
    expect(store.c2paBackendRemediation()).toContain('/api/c2pa/status');
    expect(store.isProbingStatus()).toBe(false);

    // Reset to available before next failure scenario
    store.c2paBackendAvailable.set(true);
    store.c2paBackendMessage.set(null);
    store.c2paBackendRemediation.set(null);

    // 2. Non-JSON HTML response (e.g. SPA fallback or proxy error page)
    fetchSpy.mockResolvedValueOnce(
      new Response('<!doctype html><html><body>Indisponível</body></html>', {
        status: 200,
        headers: {'Content-Type': 'text/html; charset=utf-8'},
      }),
    );

    await store.probeBackendStatus({forceRefresh: true});

    expect(store.c2paBackendAvailable()).toBe(false);
    expect(store.c2paVerifierName()).toBeNull();
    expect(store.c2paInstalledVersion()).toBeNull();
    expect(store.c2paBackendMessage()).toMatch(/não foi possível conectar|resposta recebida é inválida/i);
    expect(store.c2paBackendRemediation()).toBeTruthy();
    expect(store.isProbingStatus()).toBe(false);

    // Reset to available before next failure scenario
    store.c2paBackendAvailable.set(true);
    store.c2paBackendMessage.set(null);
    store.c2paBackendRemediation.set(null);

    // 3. Network failure (TypeError: Failed to fetch)
    fetchSpy.mockRejectedValueOnce(new TypeError('Failed to fetch'));

    await store.probeBackendStatus({forceRefresh: true});

    expect(store.c2paBackendAvailable()).toBe(false);
    expect(store.c2paVerifierName()).toBeNull();
    expect(store.c2paInstalledVersion()).toBeNull();
    expect(store.c2paBackendMessage()).toMatch(/não foi possível conectar/i);
    expect(store.c2paBackendRemediation()).toBeTruthy();
    expect(store.isProbingStatus()).toBe(false);
  });

  it('preserves silent boot on HTTP 502, non-JSON HTML, and network errors when forceRefresh is not enabled', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');

    fetchSpy.mockResolvedValueOnce(new Response('Bad Gateway', {status: 502}));
    await store.probeBackendStatus();
    expect(store.c2paBackendAvailable()).toBe(true);
    expect(store.c2paBackendMessage()).toBeNull();
    expect(store.c2paBackendRemediation()).toBeNull();

    fetchSpy.mockResolvedValueOnce(
      new Response('<html><body>Offline</body></html>', {
        status: 200,
        headers: {'Content-Type': 'text/html'},
      }),
    );
    await store.probeBackendStatus();
    expect(store.c2paBackendAvailable()).toBe(true);
    expect(store.c2paBackendMessage()).toBeNull();
    expect(store.c2paBackendRemediation()).toBeNull();

    fetchSpy.mockRejectedValueOnce(new TypeError('Failed to fetch'));
    await store.probeBackendStatus();
    expect(store.c2paBackendAvailable()).toBe(true);
    expect(store.c2paBackendMessage()).toBeNull();
    expect(store.c2paBackendRemediation()).toBeNull();
    expect(store.isProbingStatus()).toBe(false);
  });

  it('aborts in-flight /api/c2pa/inspect request on rapid replacement upload and commits only the latest result', async () => {
    let capturedFirstSignal: AbortSignal | undefined;
    let resolveSecond!: (res: Response) => void;

    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation((_input, init) => {
      const signal = init?.signal as AbortSignal | undefined;
      if (!capturedFirstSignal) {
        capturedFirstSignal = signal;
        return new Promise<Response>((_resolve, reject) => {
          signal?.addEventListener('abort', () => {
            const err = new Error('Aborted');
            err.name = 'AbortError';
            reject(err);
          });
        });
      }
      return new Promise<Response>(resolve => {
        resolveSecond = resolve;
      });
    });

    const bytes1 = new Uint8Array([1, 2, 3, 4]);
    const bytes2 = new Uint8Array([5, 6, 7, 8]);
    const file1 = makeAudioFile('first_take.wav', bytes1);
    const file2 = makeAudioFile('master_inverno.wav', bytes2);

    const p1 = store.inspectLocalAudio('A', file1, bytes1);
    expect(store.c2paAInspectState()).toBe('inspecting');
    expect(store.audioASource()).toBe('local');
    expect(capturedFirstSignal?.aborted).toBe(false);

    // Rapid replacement upload cancels first request
    const p2 = store.inspectLocalAudio('A', file2, bytes2);
    expect(capturedFirstSignal?.aborted).toBe(true);
    expect(store.audioAFileName()).toBe('master_inverno.wav');
    expect(store.c2paAManifestDetail()).toBeNull();

    resolveSecond(
      new Response(
        JSON.stringify({
          available: true,
          verifier: 'encypher-c2pa',
          installedVersion: '1.0.0',
          status: {
            integrity: 'valid',
            signature: 'valid',
            hard_binding: 'match',
            trust: 'trusted',
          },
          manifestDetail: SAMPLE_MANIFEST,
        }),
        {status: 200, headers: {'Content-Type': 'application/json'}},
      ),
    );

    await Promise.all([p1, p2]);

    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(store.c2paAInspectState()).toBe('verified');
    expect(store.c2paAVerified().trust).toBe('trusted');
    expect(store.c2paAManifestDetail()?.certificate.issuer).toBe(
      'CN=Arkhe Root CA G2, O=Arkhe Provenance Labs, C=BR',
    );
    expect(store.inspectionSettledSeq()).toBe(1);
  });

  it('prevents browser JUMBF structural fallback from overwriting a completed server verification', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          available: true,
          verifier: 'encypher-c2pa',
          installedVersion: '1.0.0',
          status: {
            integrity: 'valid',
            signature: 'valid',
            hard_binding: 'match',
            trust: 'trusted',
          },
          manifestDetail: SAMPLE_MANIFEST,
        }),
        {status: 200, headers: {'Content-Type': 'application/json'}},
      ),
    );

    const bytes = new Uint8Array([1, 2, 3, 4]);
    await store.inspectLocalAudio('A', makeAudioFile('master_inverno.wav', bytes), bytes);

    // Late structural JUMBF scan arrives after server completed
    store.applyBrowserJumbfFallback(
      'A',
      {
        integrity: 'structural_only',
        signature: 'not_checked_browser',
        hard_binding: 'not_checked',
        trust: 'not_checked_cli_required',
        source: 'browser_jumbf_scan',
      },
      null,
    );

    // Verified backend status and manifest detail must remain intact
    expect(store.c2paAVerified().signature).toBe('valid');
    expect(store.c2paAVerified().trust).toBe('trusted');
    expect(store.c2paAManifestDetail()).toEqual(SAMPLE_MANIFEST);
  });

  it('handles HTTP 503 unavailable and HTTP 413 payload-too-large responses cleanly', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          available: false,
          code: 'C2PA_VERIFIER_UNAVAILABLE',
          error: 'Verificador ausente.',
          remediation: 'Execute pip install encypher-c2pa.',
        }),
        {status: 503, headers: {'Content-Type': 'application/json'}},
      ),
    );

    const bytes = new Uint8Array([1, 2, 3, 4]);
    await store.inspectLocalAudio('A', makeAudioFile('a.wav', bytes), bytes);

    expect(store.c2paBackendAvailable()).toBe(false);
    expect(store.c2paAInspectState()).toBe('unavailable');
    expect(store.c2paBackendRemediation()).toContain('encypher-c2pa');
    expect(store.intakeMessages().length).toBe(1);

    // 413 sets dropzoneError and failed state
    fetchSpy.mockResolvedValueOnce(
      new Response(JSON.stringify({error: 'Arquivo excede 25 MB.'}), {
        status: 413,
        headers: {'Content-Type': 'application/json'},
      }),
    );

    await store.inspectLocalAudio('B', makeAudioFile('huge.wav', bytes), bytes);
    expect(store.c2paBInspectState()).toBe('failed');
    expect(store.dropzoneError()).toBe('Arquivo excede 25 MB.');
  });

  it('reports pt-BR error state on inspectLocalAudio when POST /api/c2pa/inspect returns HTTP 200 non-JSON HTML', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response('<!doctype html><html><body>Proxy Fallback</body></html>', {
        status: 200,
        headers: {'Content-Type': 'text/html; charset=utf-8'},
      }),
    );

    const bytes = new Uint8Array([1, 2, 3, 4]);
    await store.inspectLocalAudio('A', makeAudioFile('master_inverno.wav', bytes), bytes);

    expect(store.c2paAInspectState()).toBe('failed');
    expect(store.dropzoneError()).toContain('/api/c2pa/inspect');
    expect(store.dropzoneError()).toMatch(/não-json|content-type inválido/i);
    expect(store.intakeMessages().length).toBe(1);
    expect(store.intakeMessages()[0].level).toBe('error');
    expect(store.intakeMessages()[0].detail).toBe(store.dropzoneError());
    expect(store.inspectionSettledSeq()).toBe(1);
  });

  it('reports pt-BR error state on inspectLocalAudio when POST /api/c2pa/inspect returns HTTP 200 corrupted JSON and preserves unavailable on network failure', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');

    fetchSpy.mockResolvedValueOnce(
      new Response('{json-corrompido', {
        status: 200,
        headers: {'Content-Type': 'application/json'},
      }),
    );

    const bytes = new Uint8Array([1, 2, 3, 4]);
    await store.inspectLocalAudio('A', makeAudioFile('corrupted.wav', bytes), bytes);

    expect(store.c2paAInspectState()).toBe('failed');
    expect(store.dropzoneError()).toContain('/api/c2pa/inspect');
    expect(store.dropzoneError()).toMatch(/json inválida ou corrompida/i);
    expect(store.intakeMessages().length).toBe(1);
    expect(store.intakeMessages()[0].level).toBe('error');

    // Network/transport failure must still fall back to 'unavailable' without dropzoneError
    fetchSpy.mockRejectedValueOnce(new TypeError('Failed to fetch'));
    await store.inspectLocalAudio('B', makeAudioFile('offline.wav', bytes), bytes);

    expect(store.c2paBInspectState()).toBe('unavailable');
    expect(store.dropzoneError()).toBeNull();
    expect(store.intakeMessages().length).toBe(1);
  });

  it('locks demo integrity and trust toggles for local uploads and allows them for demo scenarios', () => {
    const scenarios = buildSampleScenarios();
    store.resetBothToDemo(scenarios[0]);

    expect(store.toggleDemoIntegrity('A')).toBe(true);
    expect(store.c2paAVerified().integrity).toBe('invalid');
    expect(store.toggleDemoTrust('B')).toBe(true);
    expect(store.c2paBVerified().trust).toBe('untrusted_self_signed');

    // Switch A to local -> toggles must be rejected
    store.audioASource.set('local');
    const beforeIntegrity = store.c2paAVerified().integrity;
    const beforeTrust = store.c2paAVerified().trust;
    expect(store.toggleDemoIntegrity('A')).toBe(false);
    expect(store.toggleDemoTrust('A')).toBe(false);
    expect(store.c2paAVerified().integrity).toBe(beforeIntegrity);
    expect(store.c2paAVerified().trust).toBe(beforeTrust);
  });

  it('tracks expandedTargetDetail via toggleTargetDetail and expandTargetDetail', () => {
    expect(store.expandedTargetDetail()).toBeNull();

    store.toggleTargetDetail('A');
    expect(store.activeInspectorTarget()).toBe('A');
    expect(store.expandedTargetDetail()).toBe('A');

    store.toggleTargetDetail('A');
    expect(store.expandedTargetDetail()).toBeNull();

    store.toggleTargetDetail('B');
    expect(store.activeInspectorTarget()).toBe('B');
    expect(store.expandedTargetDetail()).toBe('B');

    store.expandTargetDetail('B');
    expect(store.activeInspectorTarget()).toBe('B');
    expect(store.expandedTargetDetail()).toBe('B');

    store.expandTargetDetail('A');
    expect(store.activeInspectorTarget()).toBe('A');
    expect(store.expandedTargetDetail()).toBe('A');
  });
});
