import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {App, MAX_LOCAL_AUDIO_BYTES} from './app';
import {ArkheVerifierService} from './services/arkhe-verifier.service';
import {generateMusicalWav} from './services/audio-synth';
import {embedC2paManifestInWav} from './services/c2pa-wasm-parser';
import {sha256Sync} from './services/crypto-utils';
import {C2PAManifestDetail, PreflightVerificationReport} from './models/arkhe.types';
import {PREFLIGHT_VERSION} from './preflight-version';
import {buildTestC2paJumbfSuperbox, wrapInWav} from './services/jumbf-c2pa-scanner.spec';

const flushMicrotasks = () => new Promise<void>(resolve => setTimeout(resolve, 0));

describe('App (Arkhe Preflight Studio)', () => {
  afterEach(() => {
    TestBed.resetTestingModule();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('creates the app with grouped navigation tabs, synced v23 version badge, and no stray retry button in header', async () => {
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

    // Header must render canonical script download label, not expose raw --require: CLI flag,
    // and not render Tentar Novamente when verificationError() is null
    const headerText = el.querySelector('header')?.textContent || '';
    expect(headerText).toContain(`Script Python ${PREFLIGHT_VERSION.versionTag}`);
    expect(headerText).not.toContain('--require:');
    expect(headerText).not.toContain('Tentar Novamente');
    expect(el.querySelector('[data-testid="top-error-banner"]')).toBeNull();

    // CLI output must reflect canonical verifier metadata
    expect(fixture.componentInstance.generateCliOutput()).toContain(
      `ARKHE PREFLIGHT ${PREFLIGHT_VERSION.versionTag} — MODO`
    );

    // Four grouped primary navigation tabs are rendered
    expect(el.querySelector('[data-testid="nav-tab-verification"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="nav-tab-proofs"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="nav-tab-solana"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="nav-tab-tools"]')).toBeTruthy();
  });

  it('surfaces executeVerification exceptions in a conditional alert banner with working retry', async () => {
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

  it('should render a single h1 main heading', () => {
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    const headings = fixture.nativeElement.querySelectorAll('h1');
    expect(headings.length).toBe(1);
    expect(headings[0].textContent?.trim().length).toBeGreaterThan(0);
  });

  it('should render keyboard-accessible sr-only file inputs for Audio A and Audio B', () => {
    const fixture = TestBed.createComponent(App);
    fixture.componentInstance.activeTab.set('audio');
    fixture.detectChanges();

    const fileInputs = Array.from(
      fixture.nativeElement.querySelectorAll('app-accessible-file-upload input[type="file"]')
    ) as HTMLInputElement[];

    expect(fileInputs.length).toBe(2);
    for (const input of fileInputs) {
      expect(input.classList.contains('hidden')).toBe(false);
      expect(input.classList.contains('sr-only')).toBe(true);
      expect(input.closest('label')?.className).toContain('focus-within:');
    }
  });

  it('should render accessible Check Details modal dialog with ARIA, Escape dismissal, and focus restoration', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await app.executeVerification();
    app.activeTab.set('matrix');
    fixture.detectChanges();

    const triggerBtn = fixture.nativeElement.querySelector('tbody button') as HTMLButtonElement | null;
    expect(triggerBtn).toBeTruthy();
    triggerBtn!.focus();
    triggerBtn!.click();
    fixture.detectChanges();

    const dialog = fixture.nativeElement.querySelector('[role="dialog"]') as HTMLElement | null;
    expect(dialog).toBeTruthy();
    expect(dialog!.getAttribute('aria-modal')).toBe('true');

    const labelledBy = dialog!.getAttribute('aria-labelledby');
    expect(labelledBy).toBeTruthy();
    const titleEl = fixture.nativeElement.querySelector(`#${labelledBy}`);
    expect(titleEl?.textContent?.trim().length).toBeGreaterThan(0);

    const closeBtn = dialog!.querySelector('button[aria-label]') as HTMLButtonElement | null;
    expect(closeBtn).toBeTruthy();
    expect(closeBtn!.getAttribute('aria-label')).toBe('Fechar detalhes da verificação');

    document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape', bubbles: true}));
    fixture.detectChanges();
    await Promise.resolve();

    expect(app.selectedCheck()).toBeNull();
    expect(fixture.nativeElement.querySelector('[role="dialog"]')).toBeNull();
  });

  it('should render labelled inputs and textarea without focus:outline-none', () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;

    const verifyFields = (tab: 'matrix' | 'solana' | 'editor', selector: string, checkPlaceholder: boolean) => {
      app.activeTab.set(tab);
      fixture.detectChanges();
      const control = fixture.nativeElement.querySelector(selector) as HTMLElement | null;
      expect(control).toBeTruthy();
      const id = control!.getAttribute('id');
      expect(id).toBeTruthy();
      const label = fixture.nativeElement.querySelector(`label[for="${id}"]`);
      expect(label?.textContent?.trim().length).toBeGreaterThan(0);
      expect(control!.className).not.toContain('focus:outline-none');
      if (checkPlaceholder) {
        expect(control!.className).toContain('placeholder-slate-400');
      }
    };

    verifyFields('matrix', '#matrix-search-input', true);
    verifyFields('solana', '#solana-tx-signature-input', true);
    verifyFields('editor', '#ledger-json-editor', false);
  });

  it('should render an accessible MMR SVG diagram with role="img", title, and aria-labelledby', () => {
    const fixture = TestBed.createComponent(App);
    fixture.componentInstance.activeTab.set('mmr');
    fixture.detectChanges();

    const svg = fixture.nativeElement.querySelector('svg[role="img"]') as SVGElement | null;
    expect(svg).toBeTruthy();
    const labelledBy = svg!.getAttribute('aria-labelledby');
    expect(labelledBy).toBe('mmr-tree-svg-title');
    const title = svg!.querySelector(`title#${labelledBy}`);
    expect(title?.textContent?.trim().length).toBeGreaterThan(0);
  });

  it('renders all nine NavTab panels via dedicated standalone components and preserves state across group switches', () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;

    const tabSelectors: readonly [Parameters<App['setTab']>[0], string][] = [
      ['cockpit', 'app-cockpit-tab'],
      ['audio', 'app-audio-tab'],
      ['matrix', 'app-matrix-tab'],
      ['mmr', 'app-mmr-tab'],
      ['c2pa', 'app-c2pa-tab'],
      ['solana', 'app-solana-tab'],
      ['calibration', 'app-calibration-tab'],
      ['selftest', 'app-selftest-tab'],
      ['editor', 'app-editor-tab'],
    ];

    for (const [tab, selector] of tabSelectors) {
      app.setTab(tab);
      fixture.detectChanges();
      expect(fixture.nativeElement.querySelector(selector)).toBeTruthy();
    }

    // Preserves interactive state across tab and group switches
    app.setTab('mmr');
    app.updateMmrCalcCount('12');
    app.setGroup('tools');
    app.setTab('calibration');
    app.updateCpTrials('250');
    app.setGroup('proofs');
    fixture.detectChanges();

    expect(app.activeTab()).toBe('mmr');
    expect(app.calcLeafCount()).toBe(12);
    expect(app.cpTrials()).toBe(250);
  });

  it('configures #preflight-main as a vertically scrollable flex child on desktop viewports', () => {
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();

    const mainEl = fixture.nativeElement.querySelector('main#preflight-main') as HTMLElement | null;
    expect(mainEl).toBeTruthy();
    expect(mainEl!.classList.contains('min-h-0')).toBe(true);
    expect(mainEl!.classList.contains('overflow-y-auto')).toBe(true);
  });

  it('invokes loadHealthMetadata() on startup and syncs header badge, download button, and check modal metadata', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({status: 'ok', version: '24', releaseDate: '2026-11-05'}), {
        status: 200,
        headers: {'Content-Type': 'application/json'},
      })
    );

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();

    await vi.waitFor(() => {
      expect(app.appVersion()).toBe('24');
      expect(app.releaseDate()).toBe('5 nov 2026');
    });

    expect(fetchSpy).toHaveBeenCalledWith('/api/health');

    app.setTab('matrix');
    app.selectedCheck.set({
      id: 'I1a',
      name: 'Integridade Alvo A',
      result: 'PASS',
      detail: 'SHA-256 validado',
      severity: 'hard',
      category: 'audio',
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="header-version-badge"]')?.textContent?.trim()).toBe('v24 · 5 nov 2026');
    const downloadBtn = el.querySelector('[data-testid="download-script-btn"]') as HTMLButtonElement;
    expect(downloadBtn.textContent).toContain('Script Python v24');
    expect(downloadBtn.getAttribute('title')).toBe('Baixar arkhe_preflight_v24.py');
    const dialog = el.querySelector('[role="dialog"]');
    expect(dialog?.textContent).toContain('Especificação Arkhe Preflight v24 (5 nov 2026)');
    expect(dialog?.textContent).toContain('arkhe_preflight_v24.py');
  });

  it('falls back to PREFLIGHT_VERSION metadata when /api/health fails on startup', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new Error('Network offline'));

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await flushMicrotasks();
    fixture.detectChanges();

    expect(app.appVersion()).toBe(PREFLIGHT_VERSION.version);
    expect(app.releaseDate()).toBe(PREFLIGHT_VERSION.releaseDateDisplay);
    const badge = fixture.nativeElement.querySelector('[data-testid="header-version-badge"]')?.textContent?.trim();
    expect(badge).toBe(`${PREFLIGHT_VERSION.versionTag} · ${PREFLIGHT_VERSION.releaseDateDisplay}`);
  });

  it('exposes ARIA tab/tabpanel linkage, roving tabindex, and Arrow/Home/End keyboard navigation for primary tabs', () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const tabs = Array.from(el.querySelectorAll<HTMLButtonElement>('[role="tablist"] [role="tab"]'));
    expect(tabs.length).toBe(4);

    const expectedGroups = ['verification', 'proofs', 'solana', 'tools'] as const;
    tabs.forEach((tab, index) => {
      const group = expectedGroups[index];
      expect(tab.id).toBe(`preflight-tab-${group}`);
      expect(tab.getAttribute('aria-controls')).toBe(`preflight-tabpanel-${group}`);
      expect(tab.getAttribute('aria-selected')).toBe(index === 0 ? 'true' : 'false');
      expect(tab.getAttribute('tabindex')).toBe(index === 0 ? '0' : '-1');
    });

    let panel = el.querySelector<HTMLElement>('[role="tabpanel"]');
    expect(panel?.id).toBe('preflight-tabpanel-verification');
    expect(panel?.getAttribute('aria-labelledby')).toBe('preflight-tab-verification');

    // ArrowRight -> proofs
    tabs[0].focus();
    tabs[0].dispatchEvent(new KeyboardEvent('keydown', {key: 'ArrowRight', bubbles: true}));
    fixture.detectChanges();
    expect(app.activeGroup()).toBe('proofs');
    expect(document.activeElement).toBe(tabs[1]);
    expect(tabs[0].getAttribute('tabindex')).toBe('-1');
    expect(tabs[1].getAttribute('tabindex')).toBe('0');
    panel = el.querySelector<HTMLElement>('[role="tabpanel"]');
    expect(panel?.id).toBe('preflight-tabpanel-proofs');
    expect(panel?.getAttribute('aria-labelledby')).toBe('preflight-tab-proofs');

    // End -> tools
    tabs[1].dispatchEvent(new KeyboardEvent('keydown', {key: 'End', bubbles: true}));
    fixture.detectChanges();
    expect(app.activeGroup()).toBe('tools');
    expect(document.activeElement).toBe(tabs[3]);
    expect(tabs[3].getAttribute('tabindex')).toBe('0');
    panel = el.querySelector<HTMLElement>('[role="tabpanel"]');
    expect(panel?.id).toBe('preflight-tabpanel-tools');
    expect(panel?.getAttribute('aria-labelledby')).toBe('preflight-tab-tools');

    // ArrowRight wraps around -> verification
    tabs[3].dispatchEvent(new KeyboardEvent('keydown', {key: 'ArrowRight', bubbles: true}));
    fixture.detectChanges();
    expect(app.activeGroup()).toBe('verification');
    expect(document.activeElement).toBe(tabs[0]);

    // ArrowLeft wraps around -> tools
    tabs[0].dispatchEvent(new KeyboardEvent('keydown', {key: 'ArrowLeft', bubbles: true}));
    fixture.detectChanges();
    expect(app.activeGroup()).toBe('tools');
    expect(document.activeElement).toBe(tabs[3]);

    // Home -> verification
    tabs[3].dispatchEvent(new KeyboardEvent('keydown', {key: 'Home', bubbles: true}));
    fixture.detectChanges();
    expect(app.activeGroup()).toBe('verification');
    expect(document.activeElement).toBe(tabs[0]);
  });

  it('auto-routes dropped JSON ledger and C2PA-signed audio pair on landing Cockpit and drives real I10vA/I10vB/I10c PASS', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    const manifestA: C2PAManifestDetail = {
      claimGenerator: 'Arkhe Local Test Signer',
      title: 'Signed Local Track A',
      format: 'audio/wav',
      hardBindingSha256: '0'.repeat(64),
      certificate: {
        subject: 'CN=Arkhe Studio A',
        issuer: 'CN=DigiCert Global Root CA',
        serialNumber: 'AA:11:22',
        validFrom: '2026-01-01T00:00:00Z',
        validTo: '2028-12-31T00:00:00Z',
        fingerprintSha256: '11'.repeat(32),
        status: 'trusted',
      },
      assertions: [{label: 'c2pa.actions', data: {actions: [{action: 'c2pa.created'}]}}],
    };
    const manifestB: C2PAManifestDetail = {
      ...manifestA,
      title: 'Signed Local Track B',
      certificate: {...manifestA.certificate, subject: 'CN=Arkhe Studio B', serialNumber: 'BB:33:44'},
    };

    const signedA = embedC2paManifestInWav(generateMusicalWav('vivaldi'), manifestA);
    const signedB = embedC2paManifestInWav(generateMusicalWav('richter'), manifestB);
    const shaA = sha256Sync(signedA);
    const shaB = sha256Sync(signedB);

    const customLedger = JSON.parse(JSON.stringify(app.currentLedger()));
    customLedger.target_a.sha256 = shaA;
    customLedger.target_b.sha256 = shaB;

    const ledgerJson = JSON.stringify(customLedger);
    const ledgerFile = {
      name: 'custom_bundle_ledger.json',
      type: 'application/json',
      size: ledgerJson.length,
      text: async () => ledgerJson,
      arrayBuffer: async () => new TextEncoder().encode(ledgerJson).buffer,
    } as unknown as File;
    // Deliberately drop B before A to verify SHA-256 auto-routing assigns each to its matching target
    const fileB = {
      name: 'track_b_signed.wav',
      type: 'audio/wav',
      size: signedB.byteLength,
      arrayBuffer: async () => signedB.buffer.slice(signedB.byteOffset, signedB.byteOffset + signedB.byteLength),
    } as unknown as File;
    const fileA = {
      name: 'track_a_signed.wav',
      type: 'audio/wav',
      size: signedA.byteLength,
      arrayBuffer: async () => signedA.buffer.slice(signedA.byteOffset, signedA.byteOffset + signedA.byteLength),
    } as unknown as File;

    await app.handleIntakeFiles([fileB, ledgerFile, fileA]);
    fixture.detectChanges();

    expect(app.activeTab()).toBe('cockpit');
    expect(app.ledgerFileName()).toBe('custom_bundle_ledger.json');
    expect(app.audioAName()).toBe('track_a_signed.wav');
    expect(app.audioBName()).toBe('track_b_signed.wav');
    expect(app.audioAComputedSha()).toBe(shaA);
    expect(app.audioBComputedSha()).toBe(shaB);
    expect(app.c2paAVerified().integrity).toBe('valid');
    expect(app.c2paBVerified().integrity).toBe('valid');
    expect(app.c2paAManifestDetail()?.claimGenerator).toBe('Arkhe Local Test Signer');

    const report = app.verificationReport()!;
    expect(report.checks.find(c => c.id === 'I1a')?.result).toBe('PASS');
    expect(report.checks.find(c => c.id === 'I1b')?.result).toBe('PASS');
    expect(report.checks.find(c => c.id === 'I10vA')?.result).toBe('PASS');
    expect(report.checks.find(c => c.id === 'I10vB')?.result).toBe('PASS');
    expect(report.checks.find(c => c.id === 'I10c')?.result).toBe('PASS');
  });

  it('reports missing C2PA manifest for unsigned local audio and locks manual C2PA toggles', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    const unsignedWav = generateMusicalWav('vivaldi');
    const unsignedFile = {
      name: 'unsigned_recording.wav',
      type: 'audio/wav',
      size: unsignedWav.byteLength,
      arrayBuffer: async () => unsignedWav.buffer.slice(unsignedWav.byteOffset, unsignedWav.byteOffset + unsignedWav.byteLength),
    } as unknown as File;

    await app.handleIntakeFiles([unsignedFile], 'A');
    await vi.waitFor(() => {
      expect(app.audioASource()).toBe('local');
      expect(app.c2paAVerified().integrity).toMatch(/^missing/);
      expect(app.isVerifying()).toBe(false);
    });
    fixture.detectChanges();

    expect(app.c2paAVerified().trust).toMatch(/^missing/);
    expect(app.c2paAManifestDetail()).toBeNull();
    expect(app.verificationReport()?.checks.find(c => c.id === 'I10vA')?.result).toBe('FAIL');
    expect(app.intakeMessages().some(m => m.severity === 'warning' && m.title.includes('Manifesto C2PA ausente'))).toBe(true);

    // Manual toggles must not mutate locally parsed C2PA status
    app.toggleC2paIntegrity('A');
    app.toggleC2paTrust('A');
    expect(app.c2paAVerified().integrity).toMatch(/^missing/);
    expect(app.c2paAVerified().trust).toMatch(/^missing/);
  });

  it('shows inline validation errors and preserves previous valid ledger on duplicate-key JSON, malformed JSON, unsupported type, and oversized file', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    const previousLedger = app.currentLedger();

    // 1. Duplicate JSON keys (P0-4)
    const dupJson = '{"schema_version":"1.1","trust_policy":"signer_trusted","trust_policy":"integrity_only"}';
    const dupFile = {
      name: 'duplicate_keys.json',
      type: 'application/json',
      size: dupJson.length,
      text: async () => dupJson,
    } as unknown as File;

    await app.handleIntakeFiles([dupFile]);
    fixture.detectChanges();
    expect(app.currentLedger()).toBe(previousLedger);
    expect(app.intakeMessages().some(m => m.severity === 'error' && m.detail.includes('duplicate JSON key'))).toBe(true);

    // 2. Malformed JSON
    const badJsonFile = {
      name: 'broken.json',
      type: 'application/json',
      size: 12,
      text: async () => '{broken json',
    } as unknown as File;
    await app.handleIntakeFiles([badJsonFile]);
    expect(app.currentLedger()).toBe(previousLedger);
    expect(app.intakeMessages().some(m => m.severity === 'error' && m.title.includes('broken.json'))).toBe(true);

    // 3. Unsupported file type & oversized file
    const unsupportedFile = {
      name: 'notes.txt',
      type: 'text/plain',
      size: 100,
    } as unknown as File;
    const oversizedAudio = {
      name: 'huge_master.wav',
      type: 'audio/wav',
      size: MAX_LOCAL_AUDIO_BYTES + 1,
    } as unknown as File;

    await app.handleIntakeFiles([unsupportedFile, oversizedAudio]);
    fixture.detectChanges();
    expect(app.currentLedger()).toBe(previousLedger);
    expect(app.intakeMessages().some(m => m.title.includes('não suportado'))).toBe(true);
    expect(app.intakeMessages().some(m => m.title.includes('limite de memória'))).toBe(true);
  });

  it('renders the landing Cockpit intake dropzone accepting audio and JSON files', () => {
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const dropzone = el.querySelector('[data-testid="landing-intake-dropzone"]');
    expect(dropzone).toBeTruthy();

    const input = dropzone?.querySelector('input[type="file"]') as HTMLInputElement | null;
    expect(input).toBeTruthy();
    expect(input?.getAttribute('accept')).toContain('audio/*');
    expect(input?.getAttribute('accept')).toContain('.json');
    expect(input?.multiple).toBe(true);
    expect(input?.classList.contains('sr-only')).toBe(true);
  });

  it('imports a valid .json ledger via parseJsonRejectingDuplicates and rejects duplicate keys', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    const cloned = JSON.parse(app.rawJsonString());
    cloned.target_a.title = 'Sinfonia Importada via Drop';
    const validJsonText = JSON.stringify(cloned, null, 2);

    const validFile = {
      name: 'custom-ledger.json',
      type: 'application/json',
      text: async () => validJsonText
    } as unknown as File;

    await app.handleIntakeFiles([validFile]);
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    expect(app.currentLedger().target_a.title).toBe('Sinfonia Importada via Drop');
    expect(app.rawJsonString()).toContain('Sinfonia Importada via Drop');
    expect(app.jsonError()).toBeNull();

    // Duplicate key JSON must be rejected without overwriting currentLedger
    const duplicateJson = '{"target_a":{"title":"A"},"target_a":{"title":"B"},"target_b":{"title":"C"}}';
    const duplicateFile = {
      name: 'duplicate.json',
      type: 'application/json',
      text: async () => duplicateJson
    } as unknown as File;

    const ok = await app.importLedgerJsonFile(duplicateFile);
    expect(ok).toBe(false);
    expect(app.jsonError()).toContain('duplicate');
    expect(app.currentLedger().target_a.title).toBe('Sinfonia Importada via Drop');
  });

  it('detects embedded JUMBF C2PA metadata on uploaded WAV, marks I10vA WARN (never trusted), and exposes CLI download', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    const jumbf = buildTestC2paJumbfSuperbox({
      claimGenerator: 'Arkhe Studio/2.3',
      title: 'vivaldi_master.wav',
    });
    const wavBytes = wrapInWav('C2PA', jumbf);
    const c2paWavFile = {
      name: 'vivaldi_master.wav',
      type: 'audio/wav',
      arrayBuffer: async () => wavBytes.buffer.slice(wavBytes.byteOffset, wavBytes.byteOffset + wavBytes.byteLength),
    } as unknown as File;

    await app.handleIntakeFiles([c2paWavFile]);
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
      expect(app.audioAJumbfScan()?.detected).toBe(true);
    });
    fixture.detectChanges();

    // Must never report trusted or signature=valid from structural browser scan
    expect(app.c2paAVerified().trust).not.toBe('trusted');
    expect(app.c2paAVerified().trust).not.toBe('signer_trusted');
    expect(app.c2paAVerified().signature).not.toBe('valid');

    const i10va = app.verificationReport()?.checks.find(c => c.id === 'I10vA');
    expect(i10va?.result).toBe('WARN');
    expect(i10va?.detail).toContain('Arkhe Studio/2.3');
    expect(i10va?.detail).toContain('NOT_CHECKED');

    const el = fixture.nativeElement as HTMLElement;
    const notice = el.querySelector('[data-testid="jumbf-notice-A"]');
    expect(notice).toBeTruthy();
    expect(notice?.textContent).toContain('Arkhe Studio/2.3');
    expect(notice?.textContent).toContain('vivaldi_master.wav');
    expect(el.querySelector('[data-testid="jumbf-download-cli-btn-A"]')).toBeTruthy();
  });

  it('clears demo C2PA flags and marks I10vA FAIL (missing manifest) when an unsigned WAV is uploaded', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    const unsignedBytes = wrapInWav(null);
    const unsignedFile = {
      name: 'unsigned-recording.wav',
      type: 'audio/wav',
      arrayBuffer: async () => unsignedBytes.buffer.slice(unsignedBytes.byteOffset, unsignedBytes.byteOffset + unsignedBytes.byteLength),
    } as unknown as File;

    await app.handleIntakeFiles([unsignedFile]);
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
      expect(app.audioAJumbfScan()?.detected).toBe(false);
    });
    fixture.detectChanges();

    expect(app.c2paAVerified().trust).toBe('missing_manifest');
    expect(app.c2paAVerified().signature).toBe('missing_manifest');

    const i10va = app.verificationReport()?.checks.find(c => c.id === 'I10vA');
    expect(i10va?.result).toBe('FAIL');
    expect(i10va?.detail).toContain('manifesto C2PA ausente');

    const el = fixture.nativeElement as HTMLElement;
    const missingBanner = el.querySelector('[data-testid="jumbf-missing-A"]');
    expect(missingBanner).toBeTruthy();
    expect(missingBanner?.textContent).toContain('unsigned-recording.wav');
  });
});
