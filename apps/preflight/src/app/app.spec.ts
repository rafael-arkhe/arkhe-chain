import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {App} from './app';
import {ArkheVerifierService} from './services/arkhe-verifier.service';
import {sha256Sync} from './services/crypto-utils';
import {PreflightVerificationReport} from './models/arkhe.types';
import {PREFLIGHT_VERSION} from './preflight-version';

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

  it('drops ledger JSON and audio files on the landing Cockpit, calls /api/c2pa/inspect, and drives I10vA/I10vB/I10c/I10ctx', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });
    fixture.detectChanges();

    const scenario = app.scenarios()[0];
    const ledgerJson = JSON.stringify(scenario.ledger);
    const ledgerFile = {
      name: 'release_ledger.json',
      type: 'application/json',
      size: ledgerJson.length,
      text: async () => ledgerJson,
      arrayBuffer: async () => new TextEncoder().encode(ledgerJson).buffer,
    } as unknown as File;

    const audioAFile = {
      name: 'vivaldi_master.wav',
      type: 'audio/wav',
      size: scenario.audioABytes.byteLength,
      arrayBuffer: async () => scenario.audioABytes.buffer.slice(0),
    } as unknown as File;

    const audioBFile = {
      name: 'richter_recomposed.wav',
      type: 'audio/wav',
      size: scenario.audioBBytes.byteLength,
      arrayBuffer: async () => scenario.audioBBytes.buffer.slice(0),
    } as unknown as File;

    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/c2pa/inspect') {
        return new Response(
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
            manifestDetail: {
              claimGenerator: 'Arkhe Mastering Studio v23',
              title: 'Master Recording',
              format: 'audio/wav',
              hardBindingSha256: scenario.ledger.target_a.sha256,
              certificate: {
                subject: 'CN=Arkhe Vault',
                issuer: 'DigiCert Content Credentials CA',
                serialNumber: '01:02:03',
                validFrom: '2026-01-01T00:00:00Z',
                validTo: '2028-12-31T23:59:59Z',
                fingerprintSha256: 'ab'.repeat(32),
                status: 'trusted',
              },
              assertions: [],
            },
          }),
          {status: 200, headers: {'Content-Type': 'application/json'}},
        );
      }
      return new Response('{}', {status: 404});
    });

    await app.handleLandingFiles([ledgerFile, audioAFile, audioBFile]);
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
      expect(app.c2paAInspectState()).toBe('verified');
      expect(app.c2paBInspectState()).toBe('verified');
    });
    fixture.detectChanges();

    expect(fetchSpy).toHaveBeenCalledWith(
      '/api/c2pa/inspect',
      expect.objectContaining({method: 'POST'}),
    );
    expect(fetchSpy).toHaveBeenCalledTimes(2);

    const report = app.verificationReport();
    expect(report).toBeTruthy();
    expect(report?.checks.find(c => c.id === 'I10vA')?.result).toBe('PASS');
    expect(report?.checks.find(c => c.id === 'I10vB')?.result).toBe('PASS');
    expect(report?.checks.find(c => c.id === 'I10c')?.result).toBe('PASS');
    expect(report?.checks.find(c => c.id === 'I10ctx')?.result).toBe('PASS');

    const el = fixture.nativeElement as HTMLElement;
    const inspector = el.querySelector('[data-testid="c2pa-inspector-card"]');
    expect(inspector?.textContent).toContain('encypher-c2pa v1.0.0');
    expect(inspector?.textContent).toContain('DigiCert Content Credentials CA');
    expect(inspector?.textContent).toContain('I10ctx PASS');
  });

  it('degrades gracefully on 503 C2PA verifier unavailable while keeping SHA-256 and MMR checks active', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    const scenario = app.scenarios()[0];
    const audioAFile = {
      name: 'vivaldi_master.wav',
      type: 'audio/wav',
      size: scenario.audioABytes.byteLength,
      arrayBuffer: async () => scenario.audioABytes.buffer.slice(0),
    } as unknown as File;

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          available: false,
          code: 'C2PA_VERIFIER_UNAVAILABLE',
          error: 'Verificador C2PA local indisponível.',
          remediation: 'Instale com pip install encypher-c2pa.',
          verifier: null,
          installedVersion: null,
        }),
        {status: 503, headers: {'Content-Type': 'application/json'}},
      ),
    );

    await app.handleLandingFiles([audioAFile]);
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
      expect(app.c2paBackendAvailable()).toBe(false);
    });
    fixture.detectChanges();

    const report = app.verificationReport();
    expect(report?.checks.find(c => c.id === 'I1a')?.result).toBe('PASS');
    expect(report?.checks.find(c => c.id === 'I8b')?.result).toBe('PASS');
    expect(report?.checks.find(c => c.id === 'I10vA')?.result).toBe('FAIL');
    expect(report?.checks.find(c => c.id === 'I10ctx')?.result).toBe('FAIL');

    const el = fixture.nativeElement as HTMLElement;
    const banner = el.querySelector('[data-testid="c2pa-unavailable-banner"]');
    expect(banner?.textContent).toContain('Verificador C2PA local indisponível');
    expect(banner?.textContent).toContain('pip install encypher-c2pa');
  });

  it('handles dragover, dragleave, and drop on the landing dropzone and surfaces 413 payload limits', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const dropzone = el.querySelector('[data-testid="landing-dropzone"]') as HTMLElement | null;
    expect(dropzone).toBeTruthy();

    dropzone!.dispatchEvent(new Event('dragover', {bubbles: true, cancelable: true}));
    fixture.detectChanges();
    expect(dropzone!.classList.contains('border-cyan-400')).toBe(true);

    dropzone!.dispatchEvent(new Event('dragleave', {bubbles: true, cancelable: true}));
    fixture.detectChanges();
    expect(dropzone!.classList.contains('border-cyan-400')).toBe(false);

    const oversizedFile = {
      name: 'huge_master.wav',
      type: 'audio/wav',
      size: 26 * 1024 * 1024,
      arrayBuffer: async () => new ArrayBuffer(0),
    } as unknown as File;

    await app.handleLandingFiles([oversizedFile]);
    fixture.detectChanges();

    const errorBanner = el.querySelector('[data-testid="dropzone-error-banner"]');
    expect(errorBanner?.textContent).toContain('25 MB');
  });
});
