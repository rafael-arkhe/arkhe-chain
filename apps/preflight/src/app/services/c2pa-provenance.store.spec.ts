import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {C2PAManifestDetail, JumbfScanResult} from '../models/arkhe.types';
import {C2paProvenanceStore} from './c2pa-provenance.store';
import {buildSampleScenarios} from './sample-ledgers';

const SAMPLE_MANIFEST: C2PAManifestDetail = {
  claimGenerator: 'Arkhe Test Verifier v23.0.1',
  title: 'Test Recording Master',
  format: 'audio/wav',
  hardBindingSha256: 'a'.repeat(64),
  certificate: {
    subject: 'CN=Test Mastering Studio',
    issuer: 'CN=Arkhe Test Root CA',
    serialNumber: '01:02:03:04',
    validFrom: '2026-01-01T00:00:00Z',
    validTo: '2028-01-01T00:00:00Z',
    fingerprintSha256: 'b'.repeat(64),
    status: 'trusted',
  },
  assertions: [
    {
      label: 'c2pa.actions',
      data: {actions: [{action: 'c2pa.created'}]},
    },
  ],
};

describe('C2paProvenanceStore', () => {
  let store: C2paProvenanceStore;
  const scenarios = buildSampleScenarios();

  beforeEach(() => {
    TestBed.configureTestingModule({});
    store = TestBed.inject(C2paProvenanceStore);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('starts with explicit missing-manifest state and zero hardcoded certificates', () => {
    expect(store.c2paAManifestDetail()).toBeNull();
    expect(store.c2paBManifestDetail()).toBeNull();
    expect(store.c2paAVerified().trust).toBe('missing_manifest');
    expect(store.c2paBVerified().trust).toBe('missing_manifest');
    expect(store.drawerOpen()).toBe(false);
  });

  it('resets all signals cleanly on scenario selection and target restoration', () => {
    store.dropzoneError.set('Erro temporário');
    store.c2paBackendAvailable.set(false);
    store.c2paBackendMessage.set('Indisponível');
    store.c2paBackendRemediation.set('pip install encypher-c2pa');

    store.resetFromScenario(scenarios[0].c2paAVerified, scenarios[0].c2paBVerified);

    expect(store.c2paAVerified().trust).toBe('trusted');
    expect(store.c2paAManifestDetail()?.claimGenerator).toBeTruthy();
    expect(store.c2paBManifestDetail()?.claimGenerator).toBeTruthy();
    expect(store.c2paAInspectState()).toBe('demo');
    expect(store.c2paBInspectState()).toBe('demo');
    expect(store.dropzoneError()).toBeNull();
    expect(store.c2paBackendAvailable()).toBe(true);
    expect(store.c2paBackendMessage()).toBeNull();
    expect(store.c2paBackendRemediation()).toBeNull();

    store.beginLocalUpload('A');
    expect(store.c2paAManifestDetail()).toBeNull();
    expect(store.c2paAVerified().integrity).toBe('scanning');

    store.resetTargetFromScenario('A', scenarios[0].c2paAVerified);
    expect(store.c2paAVerified().trust).toBe('trusted');
    expect(store.c2paAManifestDetail()?.certificate.serialNumber).toBe(
      scenarios[0].c2paAVerified.manifestDetail?.certificate.serialNumber,
    );
  });

  it('reconciles structural browser JUMBF scans for detected and missing manifests', () => {
    const seq = store.beginLocalUpload('A');
    const detectedScan: JumbfScanResult = {
      detected: true,
      container: 'wav',
      boxType: 'c2pa',
      claimGenerator: 'Browser Scan Tool',
      title: 'local.wav',
      hardBindingDigestHex: 'c'.repeat(64),
      assertionLabels: ['c2pa.actions'],
      boxCount: 2,
      jumbfByteLength: 256,
      structuralOnly: true,
    };

    const applied = store.reconcileStructuralScan(
      'A',
      seq,
      detectedScan,
      'c'.repeat(64),
      SAMPLE_MANIFEST,
      scenarios[0].ledger,
    );
    expect(applied).toBe(true);
    expect(store.c2paAVerified().integrity).toBe('structural_only');
    expect(store.c2paAVerified().hard_binding).toBe('match');
    expect(store.c2paAVerified().trust).toBe('not_checked_cli_required');
    expect(store.c2paAManifestDetail()?.claimGenerator).toBe(SAMPLE_MANIFEST.claimGenerator);
    expect(store.c2paAManifestDetail()?.certificate.status).toBe('untrusted_self_signed');

    const seqMissing = store.beginLocalUpload('B');
    const missingScan: JumbfScanResult = {
      detected: false,
      container: 'wav',
      assertionLabels: [],
      boxCount: 0,
      jumbfByteLength: 0,
      structuralOnly: true,
    };
    store.reconcileStructuralScan(
      'B',
      seqMissing,
      missingScan,
      'd'.repeat(64),
      null,
      scenarios[0].ledger,
    );
    expect(store.c2paBVerified().integrity).toBe('missing_manifest');
    expect(store.c2paBVerified().trust).toBe('missing_manifest');
    expect(store.c2paBManifestDetail()).toBeNull();
  });

  it('populates manifest detail and verified status on HTTP 200 from /api/c2pa/inspect', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          available: true,
          verifier: 'encypher-c2pa',
          installedVersion: '1.2.3',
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

    const file = new File([new Uint8Array([1, 2, 3, 4])], 'master.wav', {type: 'audio/wav'});
    const updated = await store.inspectLocalAudio('A', file, new Uint8Array([1, 2, 3, 4]), {
      trustPolicy: 'signer_trusted',
    });

    expect(updated).toBe(true);
    expect(store.c2paBackendAvailable()).toBe(true);
    expect(store.c2paInstalledVersion()).toBe('1.2.3');
    expect(store.c2paAInspectState()).toBe('verified');
    expect(store.c2paAVerified().trust).toBe('trusted');
    expect(store.c2paAManifestDetail()).toEqual(SAMPLE_MANIFEST);
  });

  it('surfaces dismissible dropzoneError on HTTP 413 and remediation banner on HTTP 503', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          error: 'Arquivo excede o limite máximo permitido de 25 MB para inspeção C2PA local.',
        }),
        {status: 413, headers: {'Content-Type': 'application/json'}},
      ),
    );

    const file = new File([new Uint8Array([1, 2])], 'huge.wav', {type: 'audio/wav'});
    await store.inspectLocalAudio('A', file, new Uint8Array([1, 2]));

    expect(store.dropzoneError()).toContain('25 MB');
    expect(store.c2paAInspectState()).toBe('failed');

    store.dismissDropzoneError();
    expect(store.dropzoneError()).toBeNull();

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          available: false,
          code: 'C2PA_VERIFIER_UNAVAILABLE',
          error: 'Verificador C2PA local indisponível.',
          remediation: 'Execute pip install encypher-c2pa.',
        }),
        {status: 503, headers: {'Content-Type': 'application/json'}},
      ),
    );

    const updated = await store.inspectLocalAudio('B', file, new Uint8Array([1, 2]));
    expect(updated).toBe(true);
    expect(store.c2paBackendAvailable()).toBe(false);
    expect(store.c2paBackendMessage()).toContain('indisponível');
    expect(store.c2paBackendRemediation()).toContain('pip install encypher-c2pa');
    expect(store.c2paBInspectState()).toBe('unavailable');

    store.dismissBackendRemediation();
    expect(store.c2paBackendMessage()).toBeNull();
    expect(store.c2paBackendRemediation()).toBeNull();
  });

  it('discards stale inspectLocalAudio responses when a newer upload or scenario reset occurs', async () => {
    let resolveFirst!: (res: Response) => void;
    vi.spyOn(globalThis, 'fetch').mockImplementationOnce(
      () =>
        new Promise<Response>(resolve => {
          resolveFirst = resolve;
        }),
    );

    const seq1 = store.beginLocalUpload('A');
    const file = new File([new Uint8Array([1, 2])], 'first.wav', {type: 'audio/wav'});
    const firstPromise = store.inspectLocalAudio('A', file, new Uint8Array([1, 2]), {seq: seq1});

    // Scenario reset bumps sequence before first request resolves
    store.resetFromScenario(scenarios[0].c2paAVerified, scenarios[0].c2paBVerified);

    resolveFirst(
      new Response(
        JSON.stringify({
          available: false,
          error: 'Stale error',
          remediation: 'Stale remediation',
        }),
        {status: 503, headers: {'Content-Type': 'application/json'}},
      ),
    );

    const updated = await firstPromise;
    expect(updated).toBe(false);
    expect(store.c2paBackendAvailable()).toBe(true);
    expect(store.c2paBackendMessage()).toBeNull();
    expect(store.c2paAInspectState()).toBe('demo');
  });
});
