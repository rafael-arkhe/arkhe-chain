import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {App} from './app';
import {ArkheVerifierService} from './services/arkhe-verifier.service';
import {sha256Sync} from './services/crypto-utils';
import {PreflightCheck, PreflightVerificationReport} from './models/arkhe.types';
import {PREFLIGHT_VERSION} from './preflight-version';

const flushMicrotasks = async (): Promise<void> => {
  await Promise.resolve();
  await Promise.resolve();
};

describe('App (Modular Four-Step Preflight Verifier)', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('creates the app with the four-step pipeline rail, synced v23 version badge, and no permanent header retry button', async () => {
    await TestBed.configureTestingModule({
      imports: [App]
    }).compileComponents();

    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.isVerifying()).toBe(false);
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const versionBadge = el.querySelector('[data-testid="header-version-badge"]')?.textContent?.trim();
    expect(versionBadge).toContain(`${PREFLIGHT_VERSION.versionTag} · ${PREFLIGHT_VERSION.releaseDateDisplay}`);

    // Header must render canonical script download label, no v21 strings, no raw --require: flag, and no stray retry button
    const header = el.querySelector('header');
    const headerText = header?.textContent || '';
    expect(headerText).toContain(`Script Python ${PREFLIGHT_VERSION.versionTag}`);
    expect(headerText).not.toContain('--require:');
    expect(headerText).not.toContain('v21');
    expect(header?.querySelector('[data-testid="top-error-retry-btn"]')).toBeNull();
    expect(el.querySelector('[data-testid="top-error-retry-btn"]')).toBeNull();

    // CLI output must reflect canonical verifier metadata
    expect(fixture.componentInstance.generateCliOutput()).toContain(
      `ARKHE PREFLIGHT ${PREFLIGHT_VERSION.versionTag} — MODO`
    );

    // Four pipeline steps are rendered
    expect(el.querySelector('[data-testid="pipeline-step-setup"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="pipeline-step-matrix"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="pipeline-step-solana"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="pipeline-step-export"]')).toBeTruthy();
  });

  it('renders a single h1 main heading', async () => {
    await TestBed.configureTestingModule({
      imports: [App]
    }).compileComponents();

    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const headings = fixture.nativeElement.querySelectorAll('h1');
    expect(headings.length).toBe(1);
    expect(headings[0].textContent?.trim().length).toBeGreaterThan(0);
  });

  it('surfaces executeVerification exceptions in a persistent top alert banner with retry', async () => {
    await TestBed.configureTestingModule({
      imports: [App]
    }).compileComponents();

    const verifier = TestBed.inject(ArkheVerifierService);
    const spy = vi
      .spyOn(verifier, 'runPreflightVerification')
      .mockRejectedValueOnce(new Error('Falha simulada no motor criptográfico'));

    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.isVerifying()).toBe(false);
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const banner = el.querySelector('[data-testid="top-error-banner"]');
    expect(banner).toBeTruthy();
    expect(banner?.getAttribute('role')).toBe('alert');
    expect(banner?.textContent).toContain('Falha simulada no motor criptográfico');

    // Clicking retry inside the alert banner re-runs verification and clears error when verifier succeeds
    spy.mockRestore();
    const retryBtn = banner?.querySelector('[data-testid="top-error-retry-btn"]') as HTMLButtonElement;
    expect(retryBtn).toBeTruthy();
    retryBtn.click();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.isVerifying()).toBe(false);
    });
    fixture.detectChanges();

    expect(el.querySelector('[data-testid="top-error-banner"]')).toBeNull();
    expect(el.querySelector('[data-testid="top-error-retry-btn"]')).toBeNull();
  });

  it('opens an accessible slide-over check drawer when clicking a matrix row and closes on Escape', async () => {
    await TestBed.configureTestingModule({
      imports: [App]
    }).compileComponents();

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const firstRow = el.querySelector('[data-testid^="check-row-"]') as HTMLElement | null;
    expect(firstRow).toBeTruthy();
    firstRow!.click();
    fixture.detectChanges();

    expect(app.selectedCheck()).not.toBeNull();
    expect(el.querySelector('[data-testid="check-inspector-drawer"]')).toBeTruthy();

    const cases: {result: PreflightCheck['result']; expectedClass: string}[] = [
      {result: 'FAIL', expectedClass: 'text-rose-300'},
      {result: 'WARN', expectedClass: 'text-amber-300'},
      {result: 'PASS', expectedClass: 'text-emerald-300'}
    ];

    for (const c of cases) {
      app.selectedCheck.set({
        id: 'I12',
        name: 'Ancoragem On-Chain Solana',
        result: c.result,
        detail: 'Detalhe de teste',
        severity: 'hard',
        category: 'solana'
      });
      fixture.detectChanges();

      const drawer = el.querySelector('[data-testid="check-inspector-drawer"]');
      expect(drawer).toBeTruthy();
      expect(drawer?.getAttribute('role')).toBe('dialog');
      expect(drawer?.getAttribute('aria-modal')).toBe('true');

      const badge = el.querySelector('[data-testid="drawer-status-badge"]');
      expect(badge?.textContent).toContain(c.result);
      expect(badge?.className).toContain(c.expectedClass);
    }

    // Escape key closes the drawer
    document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'}));
    fixture.detectChanges();
    expect(app.selectedCheck()).toBeNull();
    expect(el.querySelector('[data-testid="check-inspector-drawer"]')).toBeNull();
  });

  it('opens the Advanced Policy popover to configure --require-trust-policy without cluttering header', async () => {
    await TestBed.configureTestingModule({
      imports: [App]
    }).compileComponents();

    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="advanced-policy-popover"]')).toBeNull();

    const trigger = el.querySelector('[data-testid="policy-popover-trigger"]') as HTMLButtonElement;
    trigger.click();
    fixture.detectChanges();

    const popover = el.querySelector('[data-testid="advanced-policy-popover"]');
    expect(popover).toBeTruthy();
    expect(popover?.textContent).toContain('--require-trust-policy');
  });

  it('switches across all four modular pipeline steps', async () => {
    await TestBed.configureTestingModule({
      imports: [App]
    }).compileComponents();

    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('app-integrity-matrix-step')).toBeTruthy();

    (el.querySelector('[data-testid="pipeline-step-setup"]') as HTMLButtonElement).click();
    fixture.detectChanges();
    expect(el.querySelector('app-artifact-setup-step')).toBeTruthy();

    (el.querySelector('[data-testid="pipeline-step-solana"]') as HTMLButtonElement).click();
    fixture.detectChanges();
    expect(el.querySelector('app-solana-anchor-step')).toBeTruthy();

    (el.querySelector('[data-testid="pipeline-step-export"]') as HTMLButtonElement).click();
    fixture.detectChanges();
    expect(el.querySelector('app-export-report-step')).toBeTruthy();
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
      arrayBuffer: async () => uploadedBytes.buffer.slice(0)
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
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    const verifier = TestBed.inject(ArkheVerifierService);
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    vi.useFakeTimers();
    const runSpy = vi.spyOn(verifier, 'runPreflightVerification');

    const validJson = app.rawJsonString();
    app.onJsonEditorChange(validJson);
    app.selectScenario(app.scenarios()[0].id);
    await vi.advanceTimersByTimeAsync(0);
    expect(runSpy).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(300);
    expect(runSpy).toHaveBeenCalledTimes(1);

    runSpy.mockClear();
    app.onJsonEditorChange(validJson);
    app.recalculateContentHash();
    await vi.advanceTimersByTimeAsync(0);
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
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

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
      selftestPassed: true
    };

    const firstReport: PreflightVerificationReport = {...baseReport, overallStatus: 'FAIL', executionTimeMs: 100};
    const secondReport: PreflightVerificationReport = {...baseReport, overallStatus: 'PASS', executionTimeMs: 5};

    vi.spyOn(verifier, 'runPreflightVerification')
      .mockImplementationOnce(
        () =>
          new Promise<PreflightVerificationReport>(resolve => {
            resolveFirst = resolve;
          })
      )
      .mockImplementationOnce(
        () =>
          new Promise<PreflightVerificationReport>(resolve => {
            resolveSecond = resolve;
          })
      );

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
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    let resolveFirstDigest!: (buf: ArrayBuffer) => void;
    let resolveSecondDigest!: (buf: ArrayBuffer) => void;

    const firstDigestBytes = new Uint8Array(32).fill(0xaa);
    const secondDigestBytes = new Uint8Array(32).fill(0xbb);

    vi.spyOn(crypto.subtle, 'digest')
      .mockImplementationOnce(
        () =>
          new Promise<ArrayBuffer>(resolve => {
            resolveFirstDigest = resolve;
          })
      )
      .mockImplementationOnce(
        () =>
          new Promise<ArrayBuffer>(resolve => {
            resolveSecondDigest = resolve;
          })
      );

    const file1 = {
      name: 'first.wav',
      arrayBuffer: async () => new Uint8Array([1, 2, 3]).buffer
    } as unknown as File;
    const file2 = {
      name: 'second.wav',
      arrayBuffer: async () => new Uint8Array([4, 5, 6]).buffer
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
});
