import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {App} from './app';
import {ArkheVerifierService} from './services/arkhe-verifier.service';
import {sha256Sync} from './services/crypto-utils';
import {PreflightVerificationReport} from './models/arkhe.types';
import {PREFLIGHT_VERSION} from './preflight-version';

async function flushMicrotasks(): Promise<void> {
  for (let i = 0; i < 6; i++) {
    await Promise.resolve();
  }
}

describe('App', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [App],
    }).compileComponents();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('should create the app', () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    expect(app).toBeTruthy();
  });

  it('hashes uploaded audio buffer once and triggers zero buffer hashes on policy and C2PA toggles', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    const digestSpy = vi.spyOn(crypto.subtle, 'digest');
    const uploadedBytes = new Uint8Array([0x52, 0x49, 0x46, 0x46, 0x01, 0x02, 0x03, 0x04]);
    const fakeFile = {
      name: 'studio-take.wav',
      arrayBuffer: async () => uploadedBytes.buffer.slice(0),
    } as unknown as File;

    await app.handleAudioFileUpload('A', {target: {files: [fakeFile]}} as unknown as Event);
    await vi.waitFor(() => {
      expect(app.audioAComputedSha()).toBe(sha256Sync(uploadedBytes));
      expect(app.isVerifying()).toBe(false);
    });

    expect(digestSpy).toHaveBeenCalledTimes(1);

    digestSpy.mockClear();

    app.setMode('sanity');
    app.setMode('release');
    app.setRequireTrustPolicy('integrity_only');
    app.toggleArtifactTrustPolicy();
    app.toggleOnline();
    app.toggleC2paIntegrity('A');
    app.toggleC2paTrust('B');
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    expect(digestSpy).not.toHaveBeenCalled();
  });

  it('debounces rapid JSON edits by 250ms while updating rawJsonString and jsonError immediately', async () => {
    vi.useFakeTimers();
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    const verifier = TestBed.inject(ArkheVerifierService);
    const runSpy = vi.spyOn(verifier, 'runPreflightVerification');

    await vi.advanceTimersByTimeAsync(0);
    runSpy.mockClear();

    const baseLedger = JSON.parse(app.rawJsonString());
    for (let i = 0; i < 10; i++) {
      const updated = JSON.stringify({...baseLedger, generated_at: `2026-10-11T12:00:0${i}Z`}, null, 2);
      app.onJsonEditorChange(updated);
      expect(app.rawJsonString()).toBe(updated);
      expect(app.jsonError()).toBeNull();
    }

    await vi.advanceTimersByTimeAsync(249);
    expect(runSpy).not.toHaveBeenCalled();

    await vi.advanceTimersByTimeAsync(1);
    expect(runSpy).toHaveBeenCalledTimes(1);

    // Invalid JSON updates jsonError immediately and does not schedule verification
    runSpy.mockClear();
    app.onJsonEditorChange('{invalid json');
    expect(app.rawJsonString()).toBe('{invalid json');
    expect(app.jsonError()).not.toBeNull();

    await vi.advanceTimersByTimeAsync(300);
    expect(runSpy).not.toHaveBeenCalled();
  });

  it('clears pending JSON debounce timers on selectScenario, recalculateContentHash, and component destroy', async () => {
    vi.useFakeTimers();
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    const verifier = TestBed.inject(ArkheVerifierService);
    const runSpy = vi.spyOn(verifier, 'runPreflightVerification');

    await vi.advanceTimersByTimeAsync(0);
    runSpy.mockClear();

    const validJson = app.rawJsonString();
    app.onJsonEditorChange(validJson);
    app.selectScenario(app.scenarios()[0].id);
    expect(runSpy).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(300);
    expect(runSpy).toHaveBeenCalledTimes(1);

    runSpy.mockClear();
    app.onJsonEditorChange(validJson);
    app.recalculateContentHash();
    expect(runSpy).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(300);
    expect(runSpy).toHaveBeenCalledTimes(1);

    runSpy.mockClear();
    app.onJsonEditorChange(validJson);
    fixture.destroy();

    await vi.advanceTimersByTimeAsync(300);
    expect(runSpy).not.toHaveBeenCalled();
  });

  it('discards stale async verification reports when a newer request completes first', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    const verifier = TestBed.inject(ArkheVerifierService);
    await flushMicrotasks();

    let resolveFirst!: (report: PreflightVerificationReport) => void;
    let resolveSecond!: (report: PreflightVerificationReport) => void;

    const baseReport: PreflightVerificationReport = {
      timestamp: '2026-10-11T12:00:00Z',
      mode: 'release',
      trustPolicy: 'signer_trusted',
      overallStatus: 'PASS',
      isReleaseGrade: true,
      checks: [],
      hardFailures: [],
      releaseIssues: [],
      executionTimeMs: 1,
      selftestPassed: true,
    };

    const firstReport: PreflightVerificationReport = {...baseReport, overallStatus: 'FAIL', executionTimeMs: 100};
    const secondReport: PreflightVerificationReport = {...baseReport, overallStatus: 'PASS', executionTimeMs: 5};

    vi.spyOn(verifier, 'runPreflightVerification')
      .mockImplementationOnce(() => new Promise<PreflightVerificationReport>(resolve => {
        resolveFirst = resolve;
      }))
      .mockImplementationOnce(() => new Promise<PreflightVerificationReport>(resolve => {
        resolveSecond = resolve;
      }));

    const p1 = app.executeVerification();
    const p2 = app.executeVerification();

    resolveSecond(secondReport);
    await p2;
    expect(app.verificationReport()).toBe(secondReport);
    expect(app.isVerifying()).toBe(false);

    resolveFirst(firstReport);
    await p1;
    expect(app.verificationReport()).toBe(secondReport);
  });

  it('guards audioAComputedSha against late async hash resolutions overwriting newer uploads', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await flushMicrotasks();

    let resolveFirstDigest!: (buf: ArrayBuffer) => void;
    let resolveSecondDigest!: (buf: ArrayBuffer) => void;

    const firstDigestBytes = new Uint8Array(32).fill(0xaa);
    const secondDigestBytes = new Uint8Array(32).fill(0xbb);

    vi.spyOn(crypto.subtle, 'digest')
      .mockImplementationOnce(() => new Promise<ArrayBuffer>(resolve => {
        resolveFirstDigest = resolve;
      }))
      .mockImplementationOnce(() => new Promise<ArrayBuffer>(resolve => {
        resolveSecondDigest = resolve;
      }));

    const file1 = {
      name: 'first.wav',
      arrayBuffer: async () => new Uint8Array([1, 2, 3]).buffer,
    } as unknown as File;
    const file2 = {
      name: 'second.wav',
      arrayBuffer: async () => new Uint8Array([4, 5, 6]).buffer,
    } as unknown as File;

    await app.handleAudioFileUpload('A', {target: {files: [file1]}} as unknown as Event);
    await app.handleAudioFileUpload('A', {target: {files: [file2]}} as unknown as Event);

    resolveSecondDigest(secondDigestBytes.buffer);
    await flushMicrotasks();
    expect(app.audioAComputedSha()).toBe('bb'.repeat(32));

    resolveFirstDigest(firstDigestBytes.buffer);
    await flushMicrotasks();
    expect(app.audioAComputedSha()).toBe('bb'.repeat(32));
  });

  it('renders a visible fail-closed error banner with retry when verification throws', async () => {
    const verifier = TestBed.inject(ArkheVerifierService);
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await fixture.whenStable();

    vi.spyOn(verifier, 'runPreflightVerification').mockRejectedValueOnce(new Error('RPC timeout'));
    await app.executeVerification();
    fixture.detectChanges();

    expect(app.verificationError()).toBe('RPC timeout');
    const alert = fixture.nativeElement.querySelector('[role="alert"]');
    expect(alert).toBeTruthy();
    expect(alert.textContent).toContain('RPC timeout');
    expect(alert.textContent).toContain('Tentar Novamente');
  });

  it('applies status-mapped colors, dialog ARIA attributes, and Escape dismissal on the check modal', () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    app.setTab('matrix');
    app.selectedCheck.set({
      id: 'I5',
      name: 'Validade On-Chain',
      result: 'FAIL',
      detail: 'Transação não encontrada no RPC.',
      severity: 'hard',
      category: 'solana'
    });
    fixture.detectChanges();

    const dialog: HTMLElement | null = fixture.nativeElement.querySelector('[role="dialog"]');
    expect(dialog).toBeTruthy();
    expect(dialog?.getAttribute('aria-modal')).toBe('true');
    expect(dialog?.textContent).not.toContain('v21');
    expect(dialog?.textContent).toContain(PREFLIGHT_VERSION.downloadFilename);

    const failBadge = Array.from(dialog?.querySelectorAll('span') ?? []).find(el => el.textContent?.trim() === 'FAIL');
    expect(failBadge?.classList.contains('text-rose-400')).toBe(true);
    expect(failBadge?.classList.contains('text-emerald-400')).toBe(false);

    document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'}));
    fixture.detectChanges();
    expect(app.selectedCheck()).toBeNull();
    expect(fixture.nativeElement.querySelector('[role="dialog"]')).toBeNull();
  });

  it('displays v23 version labels and no v21 strings in header or script download controls', () => {
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();

    const header: HTMLElement | null = fixture.nativeElement.querySelector('header');
    expect(header?.textContent).toContain(PREFLIGHT_VERSION.versionTag);
    expect(header?.textContent).toContain(`Script Python ${PREFLIGHT_VERSION.versionTag}`);
    expect(header?.textContent).not.toContain('v21');
  });

  it('should render canonical verifier metadata from shared manifest', async () => {
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const text = compiled.textContent ?? '';
    expect(text).toContain(`${PREFLIGHT_VERSION.versionTag} · ${PREFLIGHT_VERSION.releaseDateDisplay}`);
    expect(text).toContain(`Script Python ${PREFLIGHT_VERSION.versionTag}`);
    expect(text).toContain(`Especificação ${PREFLIGHT_VERSION.versionTag} · ${PREFLIGHT_VERSION.releaseDateDisplay}`);
    const downloadButton = compiled.querySelector(`button[title*="${PREFLIGHT_VERSION.downloadFilename}"]`);
    expect(downloadButton).toBeTruthy();
    await fixture.componentInstance.executeVerification();
    expect(fixture.componentInstance.generateCliOutput()).toContain(
      `ARKHE PREFLIGHT ${PREFLIGHT_VERSION.versionTag} — MODO`,
    );
  });
});
