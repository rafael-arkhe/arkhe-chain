import {LiveAnnouncer} from '@angular/cdk/a11y';
import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {App, MAX_LEDGER_JSON_BYTES} from './app';
import {ArkheVerifierService} from './services/arkhe-verifier.service';
import {sha256Sync} from './services/crypto-utils';
import {PreflightVerificationReport} from './models/arkhe.types';
import {PREFLIGHT_VERSION} from './preflight-version';
import {buildTestC2paJumbfSuperbox, wrapInWav} from './services/jumbf-c2pa-scanner.spec';
import {ReportExportService} from './services/report-export.service';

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
      `ARKHE PREFLIGHT ${PREFLIGHT_VERSION.versionTag} – MODO`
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

  it('keeps top-error-banner in normal document flow and enforces responsive sticky header and scroll-padding-top (WCAG 2.2 SC 2.4.11 / SC 1.4.10)', async () => {
    const fsModule = 'node:fs';
    const pathModule = 'node:path';
    const {existsSync, readFileSync} = (await import(/* @vite-ignore */ fsModule)) as {
      existsSync: (filePath: string) => boolean;
      readFileSync: (filePath: string, encoding: string) => string;
    };
    const {resolve} = (await import(/* @vite-ignore */ pathModule)) as {
      resolve: (...segments: string[]) => string;
    };
    const cwd = (globalThis as unknown as {process: {cwd: () => string}}).process.cwd();
    const directCssPath = resolve(cwd, 'src/app/app.css');
    const appCssPath = existsSync(directCssPath) ? directCssPath : resolve(cwd, 'apps/preflight/src/app/app.css');
    const appCss = readFileSync(appCssPath, 'utf-8');

    // app.css must not pin [data-testid='top-error-banner'] with position: fixed
    expect(appCss).not.toMatch(/top-error-banner[\s\S]*?position\s*:\s*fixed/i);

    // app.css must define responsive .preflight-sticky-header and #preflight-main scroll-padding-top
    expect(appCss).toMatch(/\.preflight-sticky-header\s*\{[^}]*position\s*:\s*static\s*;/i);
    expect(appCss).toMatch(
      /@media\s*\(\s*min-height\s*:\s*500px\s*\)\s*and\s*\(\s*min-width\s*:\s*640px\s*\)\s*\{[\s\S]*?\.preflight-sticky-header\s*\{[^}]*position\s*:\s*sticky\s*;[^}]*top\s*:\s*0\s*;/i
    );
    expect(appCss).toMatch(/#preflight-main\s*\{[^}]*scroll-padding-top\s*:/i);

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });
    app.verificationError.set('Erro simulado para validar fluxo sem sobreposição');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const header = el.querySelector('header') as HTMLElement | null;
    expect(header).toBeTruthy();
    expect(header!.classList.contains('preflight-sticky-header')).toBe(true);
    expect(header!.classList.contains('sticky')).toBe(false);
    expect(header!.classList.contains('top-0')).toBe(false);

    const main = el.querySelector('main#preflight-main') as HTMLElement | null;
    const banner = main?.querySelector('[data-testid="top-error-banner"]') as HTMLElement | null;
    expect(banner).toBeTruthy();
    expect(banner!.classList.contains('fixed')).toBe(false);
    expect(banner!.classList.contains('z-50')).toBe(false);

    // All decorative mat-icon elements in header and top-error-banner must have aria-hidden="true"
    const headerIcons = Array.from(header!.querySelectorAll('mat-icon'));
    expect(headerIcons.length).toBeGreaterThanOrEqual(4);
    for (const icon of headerIcons) {
      expect(icon.getAttribute('aria-hidden')).toBe('true');
    }

    const bannerIcons = Array.from(banner!.querySelectorAll('mat-icon'));
    expect(bannerIcons.length).toBe(3);
    for (const icon of bannerIcons) {
      expect(icon.getAttribute('aria-hidden')).toBe('true');
    }
  });

  it('dismisses verificationError on Escape when no modal is open, and closes check modal first when both are active', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    app.setTab('matrix');
    app.verificationError.set('Falha de verificação ativa');
    app.selectedCheck.set({
      id: 'I5',
      name: 'Validade On-Chain',
      result: 'FAIL',
      detail: 'Transação não encontrada no RPC.',
      severity: 'hard',
      category: 'solana'
    });
    fixture.detectChanges();

    // First Escape closes the modal without clearing verificationError()
    document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape', bubbles: true}));
    fixture.detectChanges();
    expect(app.selectedCheck()).toBeNull();
    expect(app.verificationError()).toBe('Falha de verificação ativa');
    expect(fixture.nativeElement.querySelector('[data-testid="top-error-banner"]')).toBeTruthy();

    // Second Escape (with selectedCheck() === null) clears verificationError()
    document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape', bubbles: true}));
    fixture.detectChanges();
    expect(app.verificationError()).toBeNull();
    expect(fixture.nativeElement.querySelector('[data-testid="top-error-banner"]')).toBeNull();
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

  it('onJsonEditorChange_rejects_malformed_ledger_shapes_without_crashing_views', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });
    fixture.detectChanges();

    vi.useFakeTimers();
    const verifier = TestBed.inject(ArkheVerifierService);
    const runSpy = vi.spyOn(verifier, 'runPreflightVerification');

    const lastValidLedger = app.currentLedger();
    const withoutTargetB = JSON.parse(app.rawJsonString()) as Record<string, unknown>;
    delete withoutTargetB['target_b'];

    const malformedPayloads = [
      'null',
      '{}',
      '[]',
      JSON.stringify(withoutTargetB),
      '{"target_a":"not-an-object","target_b":{"title":"B"}}',
      '{"target_a":{"title":"A"},"target_a":{"title":"A2"},"target_b":{"title":"B"}}',
    ];

    for (const payload of malformedPayloads) {
      app.onJsonEditorChange(payload);

      expect(app.rawJsonString()).toBe(payload);
      expect(app.currentLedger()).toBe(lastValidLedger);
      expect(app.jsonError()).toBeTruthy();

      expect(() => app.generateCliOutput()).not.toThrow();
      expect(app.generateCliOutput()).toContain(`trust_policy (artefato): ${lastValidLedger.trust_policy}`);

      for (const tab of ['cockpit', 'audio', 'editor'] as const) {
        app.setTab(tab);
        expect(() => fixture.detectChanges()).not.toThrow();
      }

      app.recalculateContentHash();
      expect(app.currentLedger()).toBe(lastValidLedger);
      expect(app.jsonError()).toBeTruthy();
    }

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
      fixture.nativeElement.querySelectorAll('arkhe-file-upload input[type="file"]')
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

  it('should not render low-contrast text-slate-500, text-slate-600, or text-slate-700 classes on dark surfaces', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await app.executeVerification();

    for (const tab of ['cockpit', 'audio', 'matrix', 'mmr', 'c2pa', 'solana', 'calibration', 'selftest', 'editor'] as const) {
      app.setTab(tab);
      fixture.detectChanges();
      const lowContrast = fixture.nativeElement.querySelectorAll(
        '.text-slate-500, .text-slate-600, .text-slate-700'
      );
      expect(lowContrast.length, `Found low-contrast slate text in Preflight tab "${tab}"`).toBe(0);
    }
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
    expect(mainEl!.classList.contains('flex-1')).toBe(true);
    expect(mainEl!.classList.contains('min-h-0')).toBe(true);
    expect(mainEl!.classList.contains('overflow-y-auto')).toBe(true);
  });

  it('invokes loadHealthMetadata() on startup and syncs header badge, download button, check modal, and CLI output', async () => {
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
    expect(app.generateCliOutput()).toContain('ARKHE PREFLIGHT v24 – MODO');
    expect(app.generateCliOutput()).toContain('(5 nov 2026)');
    const dialog = el.querySelector('[role="dialog"]');
    expect(dialog?.textContent).toContain('Especificação Arkhe Preflight v24 (5 nov 2026)');
    expect(dialog?.textContent).toContain('arkhe_preflight_v24.py');
  });

  it('falls back to PREFLIGHT_VERSION metadata when /api/health fails on startup', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new Error('Network offline'));

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith('/api/health');
    });
    await flushMicrotasks();
    fixture.detectChanges();

    expect(app.appVersion()).toBe(PREFLIGHT_VERSION.version);
    expect(app.releaseDate()).toBe(PREFLIGHT_VERSION.releaseDateDisplay);
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="header-version-badge"]')?.textContent?.trim()).toBe(
      `${PREFLIGHT_VERSION.versionTag} · ${PREFLIGHT_VERSION.releaseDateDisplay}`
    );
    expect(el.querySelector('[data-testid="download-script-btn"]')?.textContent).toContain(
      `Script Python ${PREFLIGHT_VERSION.versionTag}`
    );
  });

  it('renders MatTabsModule workflow tabs with tablist, linked tabpanel, roving tabindex, and arrow-key navigation', async () => {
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
    const tablist = el.querySelector<HTMLElement>('[role="tablist"]');
    expect(tablist).toBeTruthy();

    const tabs = Array.from(el.querySelectorAll<HTMLElement>('[role="tab"]'));
    expect(tabs.length).toBe(4);
    expect(tabs[0].getAttribute('aria-selected')).toBe('true');
    expect(tabs[0].getAttribute('tabindex')).toBe('0');
    expect(tabs[1].getAttribute('aria-selected')).toBe('false');
    expect(tabs[1].getAttribute('tabindex')).toBe('-1');

    const panelId = tabs[0].getAttribute('aria-controls');
    expect(panelId).toBeTruthy();
    const panel = el.querySelector<HTMLElement>(`#${panelId}[role="tabpanel"]`);
    expect(panel).toBeTruthy();
    expect(panel?.getAttribute('aria-labelledby')).toBe(tabs[0].id);

    // ArrowRight / End / Home roving tabindex
    tabs[0].focus();
    tabs[0].dispatchEvent(new KeyboardEvent('keydown', {key: 'ArrowRight', keyCode: 39, bubbles: true}));
    fixture.detectChanges();
    expect(tabs[1].getAttribute('tabindex')).toBe('0');

    tabs[1].dispatchEvent(new KeyboardEvent('keydown', {key: 'End', keyCode: 35, bubbles: true}));
    fixture.detectChanges();
    expect(tabs[3].getAttribute('tabindex')).toBe('0');

    tabs[3].dispatchEvent(new KeyboardEvent('keydown', {key: 'Home', keyCode: 36, bubbles: true}));
    fixture.detectChanges();
    expect(tabs[0].getAttribute('tabindex')).toBe('0');

    // Clicking second tab calls setGroup('proofs') and activates proofs tabpanel
    tabs[1].click();
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    expect(fixture.componentInstance.activeGroup()).toBe('proofs');
    expect(fixture.componentInstance.activeTab()).toBe('mmr');
    expect(tabs[1].getAttribute('aria-selected')).toBe('true');
    const proofsPanelId = tabs[1].getAttribute('aria-controls');
    expect(proofsPanelId).toBeTruthy();
    const proofsPanel = el.querySelector<HTMLElement>(`#${proofsPanelId}[role="tabpanel"]`);
    expect(proofsPanel).toBeTruthy();
    expect(proofsPanel?.getAttribute('aria-labelledby')).toBe(tabs[1].id);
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

  it('rejects empty or oversized ledger JSON files before reading', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    const initialTitle = app.currentLedger().target_a.title;

    const emptyTextSpy = vi.fn(async () => '');
    const emptyFile = {
      name: 'empty-ledger.json',
      type: 'application/json',
      size: 0,
      text: emptyTextSpy,
    } as unknown as File;

    const emptyOk = await app.importLedgerJsonFile(emptyFile);
    expect(emptyOk).toBe(false);
    expect(emptyTextSpy).not.toHaveBeenCalled();
    expect(app.jsonError()).toContain('vazio');
    expect(app.currentLedger().target_a.title).toBe(initialTitle);

    const oversizedTextSpy = vi.fn(async () => '{}');
    const oversizedFile = {
      name: 'huge-ledger.json',
      type: 'application/json',
      size: MAX_LEDGER_JSON_BYTES + 1,
      text: oversizedTextSpy,
    } as unknown as File;

    const oversizedOk = await app.importLedgerJsonFile(oversizedFile);
    expect(oversizedOk).toBe(false);
    expect(oversizedTextSpy).not.toHaveBeenCalled();
    expect(app.jsonError()).toContain('5 MB');
    expect(app.currentLedger().target_a.title).toBe(initialTitle);
  });

  it('rejects oversized ledger JSON files before reading content and preserves currentLedger', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    const previousLedger = app.currentLedger();
    const textSpy = vi.fn(async () => '{}');
    const hugeFile = {
      name: 'ledger-gigante.json',
      type: 'application/json',
      size: MAX_LEDGER_JSON_BYTES + 1,
      text: textSpy,
    } as unknown as File;

    const ok = await app.importLedgerJsonFile(hugeFile);
    expect(ok).toBe(false);
    expect(textSpy).not.toHaveBeenCalled();
    expect(app.currentLedger()).toBe(previousLedger);
    expect(app.jsonError()).toContain('ledger-gigante.json');
    expect(app.jsonError()).toContain('excede o limite máximo');
  });

  it('unifies pt-BR JSON syntax error messages across importLedgerJsonFile, onJsonEditorChange, and formatJson while rejecting duplicate keys', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    const invalidSyntax = '{invalid json';
    const invalidFile = {
      name: 'broken.json',
      type: 'application/json',
      size: invalidSyntax.length,
      text: async () => invalidSyntax,
    } as unknown as File;

    const imported = await app.importLedgerJsonFile(invalidFile);
    expect(imported).toBe(false);
    const importError = app.jsonError() ?? '';
    expect(importError).toContain('Erro ao importar broken.json: JSON inválido:');
    expect(importError).not.toMatch(/SyntaxError|Unexpected token|Expected property name/i);

    app.onJsonEditorChange(invalidSyntax);
    const editorError = app.jsonError() ?? '';
    expect(editorError).toMatch(/^JSON inválido:/);
    expect(editorError).not.toMatch(/SyntaxError|Unexpected token|Expected property name/i);
    expect(importError).toBe(`Erro ao importar broken.json: ${editorError}`);

    app.formatJson();
    const formatError = app.jsonError() ?? '';
    expect(formatError).toBe(editorError);

    // Duplicate keys must also be rejected in formatJson with pt-BR error
    app.rawJsonString.set('{"target_a":{"title":"A"},"target_a":{"title":"B"}}');
    app.formatJson();
    expect(app.jsonError()).toBe('Chave JSON duplicada: "target_a".');
  });

  it('downloadLedgerJson delegates to ReportExportService.downloadJson using Blob URL and async revocation instead of data: URI', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    vi.useFakeTimers();
    const exporter = TestBed.inject(ReportExportService);
    const downloadJsonSpy = vi.spyOn(exporter, 'downloadJson');
    const createdBlobs: Blob[] = [];
    vi.spyOn(URL, 'createObjectURL').mockImplementation(obj => {
      createdBlobs.push(obj as Blob);
      return 'blob:ledger-download';
    });
    const revokeSpy = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    let capturedHref = '';
    let capturedDownload = '';
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      capturedHref = this.getAttribute('href') ?? '';
      capturedDownload = this.getAttribute('download') ?? '';
    });

    app.downloadLedgerJson();

    expect(downloadJsonSpy).toHaveBeenCalledTimes(1);
    expect(downloadJsonSpy).toHaveBeenCalledWith(
      app.rawJsonString(),
      expect.stringMatching(/^arkhe_ledger_.*_v.*\.json$/),
    );
    expect(createdBlobs).toHaveLength(1);
    expect(createdBlobs[0].type).toContain('application/json');
    expect(capturedHref).toBe('blob:ledger-download');
    expect(capturedHref.startsWith('data:')).toBe(false);
    expect(capturedDownload).toMatch(/^arkhe_ledger_.*\.json$/);
    expect(revokeSpy).not.toHaveBeenCalled();

    vi.advanceTimersByTime(1000);
    expect(revokeSpy).toHaveBeenCalledWith('blob:ledger-download');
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

  it('exposes aria-current="page" on active sub-nav buttons and aria-pressed on the Online/Offline toggle', () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const subNav = el.querySelector('nav[aria-label="Subseções de Verificação"]');
    expect(subNav).toBeTruthy();

    const subNavButtons = Array.from(subNav!.querySelectorAll('button'));
    const cockpitBtn = subNavButtons.find(b => b.textContent?.includes('Cockpit'));
    const matrixBtn = subNavButtons.find(b => b.textContent?.includes('Matriz'));
    expect(cockpitBtn?.getAttribute('aria-current')).toBe('page');
    expect(matrixBtn?.getAttribute('aria-current')).toBeNull();

    app.setTab('matrix');
    fixture.detectChanges();
    expect(cockpitBtn?.getAttribute('aria-current')).toBeNull();
    expect(matrixBtn?.getAttribute('aria-current')).toBe('page');

    const onlineToggle = Array.from(el.querySelectorAll('button')).find(b =>
      b.textContent?.includes('Offline') || b.textContent?.includes('Online')
    );
    expect(onlineToggle).toBeTruthy();
    expect(onlineToggle?.getAttribute('aria-pressed')).toBe('false');
    onlineToggle!.click();
    fixture.detectChanges();
    expect(onlineToggle?.getAttribute('aria-pressed')).toBe('true');
  });

  it('exposes aria-current="page" on active sub-navigation buttons across all three nav bars', async () => {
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
    const findNavBtn = (text: string) =>
      Array.from(el.querySelectorAll('nav button')).find(b => b.textContent?.includes(text));

    // Verification group: cockpit -> matrix -> audio
    expect(findNavBtn('Cockpit Geral')?.getAttribute('aria-current')).toBe('page');
    expect(findNavBtn('Matriz I1–I15b')?.getAttribute('aria-current')).toBeNull();
    expect(findNavBtn('Laboratório de Áudio')?.getAttribute('aria-current')).toBeNull();

    app.setTab('matrix');
    fixture.detectChanges();
    expect(findNavBtn('Matriz I1–I15b')?.getAttribute('aria-current')).toBe('page');
    expect(findNavBtn('Cockpit Geral')?.getAttribute('aria-current')).toBeNull();

    app.setTab('audio');
    fixture.detectChanges();
    expect(findNavBtn('Laboratório de Áudio')?.getAttribute('aria-current')).toBe('page');

    // Proofs group: mmr -> c2pa
    app.setTab('mmr');
    fixture.detectChanges();
    expect(findNavBtn('Árvore & MMR')?.getAttribute('aria-current')).toBe('page');
    expect(findNavBtn('Manifesto C2PA')?.getAttribute('aria-current')).toBeNull();

    app.setTab('c2pa');
    fixture.detectChanges();
    expect(findNavBtn('Manifesto C2PA')?.getAttribute('aria-current')).toBe('page');

    // Tools group: editor -> calibration -> selftest
    app.setTab('editor');
    fixture.detectChanges();
    expect(findNavBtn('Estúdio JSON')?.getAttribute('aria-current')).toBe('page');
    expect(findNavBtn('Calibração')?.getAttribute('aria-current')).toBeNull();
    expect(findNavBtn('Vetores Dourados')?.getAttribute('aria-current')).toBeNull();

    app.setTab('calibration');
    fixture.detectChanges();
    expect(findNavBtn('Calibração')?.getAttribute('aria-current')).toBe('page');

    app.setTab('selftest');
    fixture.detectChanges();
    expect(findNavBtn('Vetores Dourados')?.getAttribute('aria-current')).toBe('page');
  });

  it('calls POST /api/c2pa/inspect once per local upload, renders dynamic certificate fields, and blocks demo toggles', async () => {
    const serverManifest = {
      claimGenerator: 'encypher-c2pa 1.0.0',
      title: 'Local Studio Master',
      format: 'audio/wav',
      hardBindingSha256: 'cc'.repeat(32),
      certificate: {
        issuer: 'CN=Real Local Audio CA, O=Arkhe Studio',
        subject: 'CN=Local Master Signer, C=BR',
        serialNumber: 'AA:BB:CC:DD:11:22',
        validFrom: '2026-03-01T00:00:00Z',
        validTo: '2028-03-01T00:00:00Z',
        fingerprintSha256: 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
        status: 'trusted' as const,
      },
      assertions: [{label: 'c2pa.actions', data: {actions: [{action: 'c2pa.created'}]}}],
    };

    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === '/api/health') {
        return new Response(JSON.stringify({status: 'ok', version: '23', releaseDate: '2026-10-11'}), {
          status: 200,
          headers: {'Content-Type': 'application/json'},
        });
      }
      if (url === '/api/c2pa/inspect') {
        return new Response(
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
            manifestDetail: serverManifest,
          }),
          {status: 200, headers: {'Content-Type': 'application/json'}}
        );
      }
      return new Response(null, {status: 404});
    });

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    const wavBytes = wrapInWav(null);
    const localFile = {
      name: 'local-master.wav',
      type: 'audio/wav',
      arrayBuffer: async () => wavBytes.buffer.slice(wavBytes.byteOffset, wavBytes.byteOffset + wavBytes.byteLength),
    } as unknown as File;

    await app.loadLocalAudioFile('A', localFile);
    await vi.waitFor(() => {
      expect(app.c2paAInspectState()).toBe('verified');
      expect(app.isVerifying()).toBe(false);
    });

    const inspectCalls = fetchSpy.mock.calls.filter(([url]) => String(url) === '/api/c2pa/inspect');
    expect(inspectCalls.length).toBe(1);
    expect(app.audioASource()).toBe('local');
    expect(app.c2paAVerified().trust).toBe('trusted');
    expect(app.c2paAManifestDetail()?.certificate.issuer).toBe('CN=Real Local Audio CA, O=Arkhe Studio');

    // Switch to C2PA tab and verify dynamic cert rendering and locked demo toggles
    app.setTab('c2pa');
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;
    const certBoxA = el.querySelector('[data-testid="c2pa-card-A"]')?.textContent ?? '';
    expect(certBoxA).toContain('CN=Real Local Audio CA, O=Arkhe Studio');
    expect(certBoxA).toContain('CN=Local Master Signer, C=BR');
    expect(certBoxA).toContain('AA:BB:CC:DD:11:22');
    expect(certBoxA).toContain('2026-03-01T00:00:00Z');
    expect(certBoxA).toContain('abcdef0123456789');
    expect(certBoxA).toContain('c2pa.actions');

    const integrityBtnA = el.querySelector('[data-testid="c2pa-toggle-integrity-A"]') as HTMLButtonElement;
    const trustBtnA = el.querySelector('[data-testid="c2pa-toggle-trust-A"]') as HTMLButtonElement;
    expect(integrityBtnA.disabled).toBe(true);
    expect(trustBtnA.disabled).toBe(true);

    // Defensive guards in app.ts must block manual toggles for local uploads
    app.toggleC2paIntegrity('A');
    app.toggleC2paTrust('A');
    expect(app.c2paAVerified().integrity).toBe('valid');
    expect(app.c2paAVerified().trust).toBe('trusted');

    // Switching back to a demo scenario resets source, inspect state, and restores scenario manifestDetail
    app.selectScenario(app.scenarios()[0].id);
    fixture.detectChanges();
    expect(app.audioASource()).toBe('demo');
    expect(app.c2paAInspectState()).toBe('demo');
    expect(app.c2paAManifestDetail()?.certificate.serialNumber).toBe(
      app.scenarios()[0].c2paAVerified.manifestDetail?.certificate.serialNumber
    );
    const reenabledIntegrityBtn = el.querySelector('[data-testid="c2pa-toggle-integrity-A"]') as HTMLButtonElement;
    expect(reenabledIntegrityBtn).toBeTruthy();
    expect(reenabledIntegrityBtn.disabled).toBe(false);
  });

  it('prevents late registerAudioBuffer structural results from overwriting completed backend C2PA inspection', async () => {
    const verifier = TestBed.inject(ArkheVerifierService);
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    let resolveRegister!: (value: Awaited<ReturnType<ArkheVerifierService['registerAudio']>>) => void;
    vi.spyOn(verifier, 'registerAudio').mockImplementationOnce(
      () =>
        new Promise(resolve => {
          resolveRegister = resolve;
        })
    );

    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
      if (String(input) === '/api/c2pa/inspect') {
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
              claimGenerator: 'encypher-c2pa',
              title: 'Backend Verified Master',
              format: 'audio/wav',
              hardBindingSha256: 'dd'.repeat(32),
              certificate: {
                issuer: 'CN=Backend Trusted CA',
                subject: 'CN=Backend Signer',
                serialNumber: '01:02:03',
                validFrom: '2026-01-01T00:00:00Z',
                validTo: '2027-01-01T00:00:00Z',
                fingerprintSha256: 'ee'.repeat(32),
                status: 'trusted',
              },
              assertions: [],
            },
          }),
          {status: 200, headers: {'Content-Type': 'application/json'}}
        );
      }
      return new Response(null, {status: 404});
    });

    const wavBytes = wrapInWav(null);
    const localFile = {
      name: 'race-test.wav',
      type: 'audio/wav',
      arrayBuffer: async () => wavBytes.buffer.slice(wavBytes.byteOffset, wavBytes.byteOffset + wavBytes.byteLength),
    } as unknown as File;

    await app.loadLocalAudioFile('A', localFile);
    await vi.waitFor(() => {
      expect(app.c2paAInspectState()).toBe('verified');
    });

    // Now resolve the slower browser registerAudioBuffer with an unsigned structural scan
    resolveRegister({
      audioId: 'audio-race-1',
      sha256: 'ff'.repeat(32),
      jumbfScan: {
        detected: false,
        container: 'wav',
        assertionLabels: [],
        boxCount: 0,
        jumbfByteLength: 0,
        structuralOnly: true,
      },
      hasC2paManifest: false,
      c2paStatus: {
        integrity: 'missing_manifest',
        signature: 'missing_manifest',
        hard_binding: 'missing_manifest',
        trust: 'missing_manifest',
      },
      c2paManifestDetail: null,
      c2paError: null,
    });
    await flushMicrotasks();

    // Backend verified status and manifestDetail must remain intact
    expect(app.c2paAVerified().integrity).toBe('valid');
    expect(app.c2paAVerified().trust).toBe('trusted');
    expect(app.c2paAManifestDetail()?.certificate.issuer).toBe('CN=Backend Trusted CA');
  });

  it('surfaces HTTP 503 remediation and HTTP 413 dropzoneError in Cockpit and C2PA tabs with working dismiss', async () => {
    let inspectResponseStatus = 503;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
      if (String(input) === '/api/health') {
        return new Response(JSON.stringify({status: 'ok', version: '23', releaseDate: '2026-10-11'}), {
          status: 200,
          headers: {'Content-Type': 'application/json'},
        });
      }
      if (String(input) === '/api/c2pa/inspect') {
        if (inspectResponseStatus === 503) {
          return new Response(
            JSON.stringify({
              available: false,
              code: 'C2PA_VERIFIER_UNAVAILABLE',
              error: 'Verificador C2PA local indisponível (encypher-c2pa ou c2patool não instalado).',
              remediation: 'Instale com pip install encypher-c2pa ou c2patool no PATH.',
              verifier: null,
              installedVersion: null,
            }),
            {status: 503, headers: {'Content-Type': 'application/json'}}
          );
        }
        return new Response(
          JSON.stringify({error: 'Arquivo excede o limite de 25 MB para inspeção C2PA.'}),
          {status: 413, headers: {'Content-Type': 'application/json'}}
        );
      }
      return new Response(null, {status: 404});
    });

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    const wavBytes = wrapInWav(null);
    const localFile = {
      name: 'offline-workstation.wav',
      type: 'audio/wav',
      arrayBuffer: async () => wavBytes.buffer.slice(wavBytes.byteOffset, wavBytes.byteOffset + wavBytes.byteLength),
    } as unknown as File;

    // 1) HTTP 503 remediation
    await app.loadLocalAudioFile('A', localFile);
    await vi.waitFor(() => {
      expect(app.c2paAInspectState()).toBe('unavailable');
      expect(app.c2paBackendAvailable()).toBe(false);
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="c2pa-backend-remediation-banner"]')?.textContent).toContain(
      'pip install encypher-c2pa'
    );

    app.setTab('c2pa');
    fixture.detectChanges();
    expect(el.querySelector('[data-testid="c2pa-backend-remediation-banner"]')?.textContent).toContain(
      'pip install encypher-c2pa'
    );
    expect(el.querySelector('[data-testid="c2pa-state-unavailable-A"]')).toBeTruthy();

    // 2) HTTP 413 error + working dismiss action
    inspectResponseStatus = 413;
    app.setTab('cockpit');
    fixture.detectChanges();
    await app.loadLocalAudioFile('B', localFile);
    await vi.waitFor(() => {
      expect(app.dropzoneError()).toContain('25 MB');
    });
    fixture.detectChanges();

    expect(el.querySelector('[data-testid="c2pa-dropzone-error-banner"]')?.textContent).toContain('25 MB');
    const dismissBtn = el.querySelector('[data-testid="dismiss-dropzone-error-btn"]') as HTMLButtonElement;
    dismissBtn.click();
    fixture.detectChanges();
    expect(app.dropzoneError()).toBeNull();
    expect(el.querySelector('[data-testid="c2pa-dropzone-error-banner"]')).toBeNull();

    // 3) Restoring single target via setAudioToMatchTarget resets inspect state and manifestDetail
    app.setAudioToMatchTarget('A');
    expect(app.audioASource()).toBe('demo');
    expect(app.c2paAInspectState()).toBe('demo');
    expect(app.c2paAManifestDetail()?.certificate.serialNumber).toBe(
      app.scenarios()[0].c2paAVerified.manifestDetail?.certificate.serialNumber
    );
  });

  it('discards stale /api/c2pa/inspect responses using sequence counters and resets manifest details on scenario switch and restore', async () => {
    let resolveFirstInspect!: (res: Response) => void;
    let resolveSecondInspect!: (res: Response) => void;
    let inspectCalls = 0;

    vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url === '/api/c2pa/inspect') {
        inspectCalls++;
        return new Promise<Response>((resolve) => {
          if (inspectCalls === 1) resolveFirstInspect = resolve;
          else resolveSecondInspect = resolve;
        });
      }
      return Promise.resolve(new Response('{}', {status: 200}));
    });

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => expect(app.isVerifying()).toBe(false));

    const wavBytes = wrapInWav(null);
    const file1 = {
      name: 'first_signed.wav',
      type: 'audio/wav',
      arrayBuffer: async () => wavBytes.buffer.slice(wavBytes.byteOffset, wavBytes.byteOffset + wavBytes.byteLength),
    } as unknown as File;
    const file2 = {
      name: 'second_signed.wav',
      type: 'audio/wav',
      arrayBuffer: async () => wavBytes.buffer.slice(wavBytes.byteOffset, wavBytes.byteOffset + wavBytes.byteLength),
    } as unknown as File;

    await app.loadLocalAudioFile('A', file1);
    await app.loadLocalAudioFile('A', file2);

    resolveSecondInspect(
      new Response(
        JSON.stringify({
          available: true,
          verifier: 'encypher-c2pa',
          installedVersion: '1.0.0',
          status: {integrity: 'valid', signature: 'valid', hard_binding: 'match', trust: 'trusted'},
          manifestDetail: {
            claimGenerator: 'Second Upload Signer',
            title: 'second_signed.wav',
            format: 'audio/wav',
            hardBindingSha256: '2222',
            certificate: {
              subject: 'CN=Second Key',
              issuer: 'CN=Second CA',
              serialNumber: '02',
              validFrom: '2026-01-01',
              validTo: '2027-01-01',
              fingerprintSha256: 'ff22',
              status: 'trusted',
            },
            assertions: [],
          },
        }),
        {status: 200, headers: {'Content-Type': 'application/json'}}
      )
    );

    await vi.waitFor(() => {
      expect(app.c2paAManifestDetail()?.claimGenerator).toBe('Second Upload Signer');
    });

    resolveFirstInspect(
      new Response(
        JSON.stringify({
          available: true,
          verifier: 'encypher-c2pa',
          installedVersion: '1.0.0',
          status: {integrity: 'valid', signature: 'valid', hard_binding: 'match', trust: 'trusted'},
          manifestDetail: {
            claimGenerator: 'Stale First Upload Signer',
            title: 'first_signed.wav',
            format: 'audio/wav',
            hardBindingSha256: '1111',
            certificate: {
              subject: 'CN=First Key',
              issuer: 'CN=First CA',
              serialNumber: '01',
              validFrom: '2026-01-01',
              validTo: '2027-01-01',
              fingerprintSha256: 'ff11',
              status: 'trusted',
            },
            assertions: [],
          },
        }),
        {status: 200, headers: {'Content-Type': 'application/json'}}
      )
    );
    await flushMicrotasks();
    expect(app.c2paAManifestDetail()?.claimGenerator).toBe('Second Upload Signer');

    app.dropzoneError.set('Erro temporário');
    app.setAudioToMatchTarget('A');
    expect(app.c2paAInspectState()).toBe('demo');
    expect(app.dropzoneError()).toBeNull();
    expect(app.c2paAManifestDetail()?.claimGenerator).toBe(
      app.scenarios()[0].c2paAVerified.manifestDetail?.claimGenerator
    );

    app.dropzoneError.set('Erro antes da troca');
    app.selectScenario('c2pa-untrusted');
    expect(app.c2paAInspectState()).toBe('demo');
    expect(app.c2paBInspectState()).toBe('demo');
    expect(app.dropzoneError()).toBeNull();
    expect(app.c2paBManifestDetail()?.certificate.status).toBe('untrusted_self_signed');
    expect(app.c2paBManifestDetail()?.certificate.issuer).toContain('Unknown Self-Signed Authority');
  });

  it('keeps Cockpit total and Matriz I1–I15b subtab badge unfiltered when Matrix filters change', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => expect(app.isVerifying()).toBe(false));
    fixture.detectChanges();

    const totalBefore = app.verificationSummary().total;
    const passBefore = app.verificationSummary().pass;
    expect(totalBefore).toBeGreaterThan(5);

    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="matrix-subtab-badge"]')?.textContent?.trim()).toBe(
      `${passBefore}/${totalBefore}`,
    );
    expect(el.querySelector('[data-testid="cockpit-total-checks"]')?.textContent?.trim()).toBe(
      String(totalBefore),
    );

    // Apply restrictive Matrix filter & search query that leaves zero or 1 filtered check
    app.matrixFilter.set('fail');
    app.matrixSearchQuery.set('I1a');
    fixture.detectChanges();

    expect(app.filteredChecks().length).toBeLessThan(totalBefore);
    expect(app.verificationSummary().total).toBe(totalBefore);
    expect(el.querySelector('[data-testid="matrix-subtab-badge"]')?.textContent?.trim()).toBe(
      `${passBefore}/${totalBefore}`,
    );
    expect(el.querySelector('[data-testid="cockpit-total-checks"]')?.textContent?.trim()).toBe(
      String(totalBefore),
    );
  });

  it('renders Solana errors in <app-toast-host> with role="region", persists errors, and avoids duplicate live announcements', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => expect(app.isVerifying()).toBe(false));

    const liveAnnouncer = TestBed.inject(LiveAnnouncer);
    const announceSpy = vi.spyOn(liveAnnouncer, 'announce').mockResolvedValue(undefined);

    vi.useFakeTimers();
    vi.spyOn(app.solanaService, 'connectInjectedWallet').mockRejectedValueOnce(
      new Error('Falha ao conectar Phantom Wallet'),
    );

    await app.connectPhantomOrSolflare();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const toastHost = el.querySelector('[data-testid="preflight-toast-host"]');
    expect(toastHost).toBeTruthy();
    expect(toastHost?.getAttribute('role')).toBe('region');
    expect(toastHost?.getAttribute('aria-label')).toBe('Notificações do sistema');

    const errorToast = el.querySelector('[data-testid="toast-item-error"]');
    expect(errorToast).toBeTruthy();
    expect(errorToast?.getAttribute('role')).toBeNull();
    expect(errorToast?.getAttribute('aria-live')).toBeNull();
    expect(errorToast?.getAttribute('aria-atomic')).toBeNull();
    expect(errorToast?.textContent).toContain('Falha ao conectar Phantom Wallet');

    // Announced once through ArkheLiveAnnouncerService -> LiveAnnouncer without duplicate DOM live region
    expect(announceSpy).toHaveBeenCalledTimes(1);
    expect(announceSpy).toHaveBeenCalledWith('Falha ao conectar Phantom Wallet', 'assertive');

    // Error toast persists beyond the old 6s timeout until manually dismissed
    vi.advanceTimersByTime(10_000);
    fixture.detectChanges();
    expect(el.querySelector('[data-testid="toast-item-error"]')).toBeTruthy();
    expect(app.notifications.toasts().length).toBe(1);

    // Hover pauses non-critical timed toasts and mouseleave resumes remaining duration
    app.notifications.warning('Aviso temporário', 2000);
    fixture.detectChanges();
    const warningToast = el.querySelector('[data-testid="toast-item-warning"]') as HTMLElement;
    expect(warningToast).toBeTruthy();
    warningToast.dispatchEvent(new MouseEvent('mouseenter'));
    vi.advanceTimersByTime(5000);
    fixture.detectChanges();
    expect(el.querySelector('[data-testid="toast-item-warning"]')).toBeTruthy();

    warningToast.dispatchEvent(new MouseEvent('mouseleave'));
    vi.advanceTimersByTime(2000);
    fixture.detectChanges();
    expect(el.querySelector('[data-testid="toast-item-warning"]')).toBeNull();

    // Queue 4 more notifications and confirm <app-toast-host> caps simultaneous visible items to 3
    // while keeping persistent error toasts visible
    app.notifications.warning('Alerta 1');
    app.notifications.info('Info 2');
    app.notifications.success('Sucesso 3');
    app.notifications.error('Erro 4');
    fixture.detectChanges();

    const renderedToasts = el.querySelectorAll('[data-testid="preflight-toast-host"] [data-toast-id]');
    expect(renderedToasts.length).toBe(3);
    expect(el.querySelectorAll('[data-testid="toast-item-error"]').length).toBe(2);

    // Manual dismiss button removes toast
    const dismissBtn = el.querySelector('[data-testid="toast-dismiss-btn"]') as HTMLButtonElement;
    expect(dismissBtn).toBeTruthy();
    dismissBtn.click();
    fixture.detectChanges();
    expect(app.notifications.toasts().length).toBe(4);
  });

  it('derives live audioMetrics from currentLedger().similarity and switches to unmeasured immediately on tamper or local upload', async () => {
    await TestBed.configureTestingModule({
      imports: [App],
    }).compileComponents();

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
      expect(app.audioMetrics().source).toBe('ledger');
    });

    expect(app.audioMetrics().clapCosine).toBe('0.8872');
    expect(app.audioMetrics().pitchContourDtw).toBe('0.942');
    expect(app.audioMetrics().harmonicChromaCorrelation).toBe('0.891');
    expect(app.audioMetrics().rhythmOnsetIou).toBe('0.835');

    app.setTab('audio');
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="metric-clap-cosine"]')?.textContent?.trim()).toBe('0.8872');
    expect(el.querySelector('[data-testid="metric-pitch-contour"]')?.textContent?.trim()).toBe('0.942');
    expect(el.textContent).not.toContain('0.042');
    expect(el.textContent).not.toContain('0.912');

    // Tampering immediately switches audioMetrics to unmeasured
    app.tamperAudio('A');
    expect(app.audioMetrics().source).toBe('unmeasured');
    fixture.detectChanges();
    expect(el.querySelector('[data-testid="audio-metrics-unmeasured-banner"]')).toBeTruthy();
    expect(el.textContent).not.toContain('0.8872');

    // Restoring default audio returns to ledger metrics
    app.setAudioToMatchTarget('A');
    await vi.waitFor(() => {
      expect(app.audioMetrics().source).toBe('ledger');
    });
    expect(app.audioMetrics().clapCosine).toBe('0.8872');

    // Local audio upload transitions to unmeasured
    const localBytes = new Uint8Array([0x52, 0x49, 0x46, 0x46, 0x10, 0x20, 0x30, 0x40]);
    const localFile = {
      name: 'local_take.wav',
      type: 'audio/wav',
      arrayBuffer: async () => localBytes.buffer.slice(0),
    } as unknown as File;
    await app.loadLocalAudioFile('B', localFile);
    expect(app.audioMetrics().source).toBe('unmeasured');
    expect(app.audioMetrics().reason).toContain('Deck B');
  });

  it('loads the first two audio files and emits an intake warning and toast listing every ignored file when >2 audio files drop', async () => {
    await TestBed.configureTestingModule({
      imports: [App],
    }).compileComponents();

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    const makeAudioFile = (name: string, seed: number): File => {
      const bytes = new Uint8Array([0x52, 0x49, 0x46, 0x46, seed, seed + 1, seed + 2, seed + 3]);
      return {
        name,
        type: 'audio/wav',
        arrayBuffer: async () => bytes.buffer.slice(0),
      } as unknown as File;
    };

    await app.handleIntakeFiles([
      makeAudioFile('track_one.wav', 1),
      makeAudioFile('track_two.wav', 2),
      makeAudioFile('extra_third.wav', 3),
      makeAudioFile('extra_fourth.flac', 4),
    ]);

    expect(app.audioAName()).toBe('track_one.wav');
    expect(app.audioBName()).toBe('track_two.wav');
    const warningToast = app.notifications
      .toasts()
      .find(t => t.severity === 'warning' && t.message.includes('extra_third.wav'));
    expect(warningToast).toBeTruthy();
    expect(warningToast?.message).toContain('extra_fourth.flac');

    const warningMsg = app.intakeMessages().find(m => m.level === 'warning' && m.detail.includes('extra_third.wav'));
    expect(warningMsg).toBeTruthy();
    expect(warningMsg?.detail).toContain('extra_fourth.flac');
  });

  it('exports PreflightVerificationReport as JSON and CSV containing every check while preserving downloadLedgerJson', async () => {
    await TestBed.configureTestingModule({
      imports: [App],
    }).compileComponents();

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
      expect(app.verificationReport()).not.toBeNull();
    });

    const blobs: Blob[] = [];
    vi.spyOn(URL, 'createObjectURL').mockImplementation(obj => {
      blobs.push(obj as Blob);
      return `blob:test-${blobs.length}`;
    });
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);

    app.exportVerificationReport('json');
    app.exportVerificationReport('csv');
    app.downloadLedgerJson();

    expect(blobs).toHaveLength(3);
    expect(clickSpy).toHaveBeenCalledTimes(3);

    const readBlobText = (blob: Blob): Promise<string> =>
      new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result ?? ''));
        reader.onerror = () => reject(reader.error);
        reader.readAsText(blob);
      });

    expect(blobs[2].type).toContain('application/json');
    expect(await readBlobText(blobs[2])).toBe(app.rawJsonString());

    const report = app.verificationReport()!;
    const exportedJson = JSON.parse(await readBlobText(blobs[0])) as PreflightVerificationReport;
    expect(exportedJson.checks.map(c => c.id)).toEqual(report.checks.map(c => c.id));

    const exportedCsv = await readBlobText(blobs[1]);
    for (const check of report.checks) {
      expect(exportedCsv).toContain(check.id);
    }
  });

  it('navigates from Cockpit inspect button to C2PA tab with target detail expanded', async () => {
    await TestBed.configureTestingModule({
      imports: [App],
    }).compileComponents();

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const inspectBtnB = el.querySelector('[data-testid="cockpit-inspect-c2pa-B"]') as HTMLButtonElement;
    expect(inspectBtnB).toBeTruthy();

    inspectBtnB.click();
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    expect(app.activeTab()).toBe('c2pa');
    expect(app.c2paStore.activeInspectorTarget()).toBe('B');
    expect(app.c2paStore.expandedTargetDetail()).toBe('B');

    const toggleB = el.querySelector('[data-testid="c2pa-toggle-detail-B"]') as HTMLButtonElement;
    expect(toggleB).toBeTruthy();
    expect(toggleB.getAttribute('aria-expanded')).toBe('true');
    expect(el.querySelector('[data-testid="c2pa-inline-detail-B"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="c2pa-manifest-json-B"]')).toBeTruthy();
  });

  it('routes sequential single-file drops to Target A then Target B, rejects files above 25 MB, and preserves MIME type on download', async () => {
    await TestBed.configureTestingModule({
      imports: [App],
    }).compileComponents();

    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input: RequestInfo | URL) => {
      if (String(input) === '/api/c2pa/inspect') {
        return new Response(
          JSON.stringify({
            available: true,
            verifier: 'encypher-c2pa',
            installedVersion: '1.0.0',
            status: {integrity: 'missing_manifest', signature: 'missing_manifest', hard_binding: 'missing_manifest', trust: 'missing_manifest'},
            manifestDetail: null,
          }),
          {status: 200, headers: {'Content-Type': 'application/json'}},
        );
      }
      return new Response('{}', {status: 200});
    });

    const originalAudioContext = (window as unknown as {AudioContext?: unknown}).AudioContext;
    const decodeAudioData = vi.fn(async () => {
      const samples = new Float32Array(4800).fill(0.5);
      return {
        sampleRate: 48000,
        duration: 4.0,
        length: samples.length,
        numberOfChannels: 2,
        getChannelData: () => samples,
      } as unknown as AudioBuffer;
    });
    (window as unknown as {AudioContext?: unknown}).AudioContext = function MockAudioContext() {
      return {state: 'running', decodeAudioData};
    };

    try {
      const fixture = TestBed.createComponent(App);
      const app = fixture.componentInstance;
      fixture.detectChanges();
      await vi.waitFor(() => {
        expect(app.isVerifying()).toBe(false);
      });

      // 1) First single-file drop loads Target A and advances intake routing to Target B
      const mp3Bytes = new Uint8Array(128).fill(0xaa);
      const mp3File = {
        name: 'faixa_original.mp3',
        type: 'audio/mpeg',
        size: mp3Bytes.byteLength,
        arrayBuffer: async () => mp3Bytes.buffer.slice(0),
      } as unknown as File;

      await app.handleIntakeFiles([mp3File]);
      expect(app.audioAName()).toBe('faixa_original.mp3');
      expect(app.audioAIsLocalUpload()).toBe(true);
      expect(app.intakeAudioTarget()).toBe('B');

      // 2) Second single-file drop loads Target B without overwriting Target A
      const m4aBytes = new Uint8Array(128).fill(0xbb);
      const m4aFile = {
        name: 'faixa_comparada.m4a',
        type: 'audio/mp4',
        size: m4aBytes.byteLength,
        arrayBuffer: async () => m4aBytes.buffer.slice(0),
      } as unknown as File;

      await app.handleIntakeFiles([m4aFile]);
      expect(app.audioAName()).toBe('faixa_original.mp3');
      expect(app.audioBName()).toBe('faixa_comparada.m4a');
      expect(app.audioBIsLocalUpload()).toBe(true);

      // 3) Oversized (> 25 MB) file is rejected client-side before reading bytes, decoding, or calling /api/c2pa/inspect
      fetchSpy.mockClear();
      decodeAudioData.mockClear();
      const readSpy = vi.fn(async () => new ArrayBuffer(8));
      const hugeFlac = {
        name: 'enorme_30mb.flac',
        type: 'audio/flac',
        size: 30 * 1024 * 1024,
        arrayBuffer: readSpy,
      } as unknown as File;

      await app.loadLocalAudioFile('A', hugeFlac);
      expect(readSpy).not.toHaveBeenCalled();
      expect(decodeAudioData).not.toHaveBeenCalled();
      expect(fetchSpy.mock.calls.filter(([u]) => String(u) === '/api/c2pa/inspect')).toHaveLength(0);
      expect(app.dropzoneError()).toContain('25 MB');
      expect(app.audioAName()).toBe('faixa_original.mp3');

      // 4) Format-preserving download preserves MIME type and original filename
      const createdBlobs: Blob[] = [];
      vi.spyOn(URL, 'createObjectURL').mockImplementation(obj => {
        createdBlobs.push(obj as Blob);
        return 'blob:preserved-audio';
      });
      vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
      let downloadedName = '';
      vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
        downloadedName = this.download;
      });

      app.downloadAudio('A');
      expect(createdBlobs[0].type).toBe('audio/mpeg');
      expect(downloadedName).toBe('faixa_original.mp3');

      app.downloadAudio('B');
      expect(createdBlobs[1].type).toBe('audio/mp4');
      expect(downloadedName).toBe('faixa_comparada.m4a');
    } finally {
      (window as unknown as {AudioContext?: unknown}).AudioContext = originalAudioContext;
    }
  });

  it('does not show success notification and reports error when clipboard writeText fails or is unavailable', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    const originalClipboardDescriptor = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
    const setClipboard = (value: unknown) => {
      Object.defineProperty(navigator, 'clipboard', {
        value,
        configurable: true,
        writable: true,
      });
    };

    try {
      const successSpy = vi.spyOn(app.notifications, 'success');
      const errorSpy = vi.spyOn(app.notifications, 'error');

      // 1) writeText rejects (e.g., permission denied)
      const rejectingWriteText = vi.fn().mockRejectedValue(new DOMException('Permission denied', 'NotAllowedError'));
      setClipboard({writeText: rejectingWriteText});

      const rejectedResult = await app.copyText('pubkey-123', 'Chave Pública');
      expect(rejectedResult).toBe(false);
      expect(rejectingWriteText).toHaveBeenCalledWith('pubkey-123');
      expect(successSpy).not.toHaveBeenCalled();
      expect(errorSpy).toHaveBeenCalledWith(
        'Não foi possível copiar Chave Pública. Verifique a permissão da área de transferência.'
      );

      successSpy.mockClear();
      errorSpy.mockClear();
      rejectingWriteText.mockClear();

      const rejectedCliResult = await app.copyCliText();
      expect(rejectedCliResult).toBe(false);
      expect(rejectingWriteText).toHaveBeenCalledWith(app.generateCliOutput());
      expect(successSpy).not.toHaveBeenCalled();
      expect(errorSpy).toHaveBeenCalledWith(
        'Não foi possível copiar Saída do terminal CLI. Verifique a permissão da área de transferência.'
      );

      // 2) navigator.clipboard unavailable
      successSpy.mockClear();
      errorSpy.mockClear();
      setClipboard(undefined);

      const unavailableResult = await app.copyText('pubkey-123', 'Chave Pública');
      expect(unavailableResult).toBe(false);
      expect(successSpy).not.toHaveBeenCalled();
      expect(errorSpy).toHaveBeenCalledWith(
        'Não foi possível copiar Chave Pública. Verifique a permissão da área de transferência.'
      );

      successSpy.mockClear();
      errorSpy.mockClear();

      const unavailableCliResult = await app.copyCliText();
      expect(unavailableCliResult).toBe(false);
      expect(successSpy).not.toHaveBeenCalled();
      expect(errorSpy).toHaveBeenCalledWith(
        'Não foi possível copiar Saída do terminal CLI. Verifique a permissão da área de transferência.'
      );

      // 3) writeText resolves: success notification only after promise resolves
      successSpy.mockClear();
      errorSpy.mockClear();
      let resolveWrite!: () => void;
      const deferredWriteText = vi.fn(
        () =>
          new Promise<void>(resolve => {
            resolveWrite = resolve;
          })
      );
      setClipboard({writeText: deferredWriteText});

      const pendingCopy = app.copyText('pubkey-456', 'Chave Pública');
      expect(successSpy).not.toHaveBeenCalled();
      expect(errorSpy).not.toHaveBeenCalled();

      resolveWrite();
      const resolvedResult = await pendingCopy;
      expect(resolvedResult).toBe(true);
      expect(deferredWriteText).toHaveBeenCalledWith('pubkey-456');
      expect(successSpy).toHaveBeenCalledWith('Chave Pública copiado!');
      expect(errorSpy).not.toHaveBeenCalled();
    } finally {
      if (originalClipboardDescriptor) {
        Object.defineProperty(navigator, 'clipboard', originalClipboardDescriptor);
      } else {
        delete (navigator as unknown as {clipboard?: unknown}).clipboard;
      }
    }
  });

  it('exposes tabindex="-1" on #preflight-main and >= 3:1 control borders on subnav buttons', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const mainEl = el.querySelector('main#preflight-main') as HTMLElement | null;
    expect(mainEl).toBeTruthy();
    expect(mainEl!.getAttribute('tabindex')).toBe('-1');

    const subnavGroups: readonly {
      navLabel: string;
      tabs: readonly Parameters<App['setTab']>[0][];
    }[] = [
      {navLabel: 'Subseções de Verificação', tabs: ['cockpit', 'matrix', 'audio']},
      {navLabel: 'Subseções de Provas e MMR', tabs: ['mmr', 'c2pa']},
      {navLabel: 'Subseções de Ferramentas', tabs: ['editor', 'calibration', 'selftest']},
    ];

    for (const group of subnavGroups) {
      for (const tab of group.tabs) {
        app.setTab(tab);
        fixture.detectChanges();

        const nav = el.querySelector(`nav[aria-label="${group.navLabel}"]`);
        expect(nav, `Subnav "${group.navLabel}" deve existir na aba "${tab}"`).toBeTruthy();
        const buttons = Array.from(nav!.querySelectorAll<HTMLButtonElement>('button'));
        expect(buttons.length).toBe(group.tabs.length);

        const activeButtons = buttons.filter(btn => btn.getAttribute('aria-current') === 'page');
        expect(activeButtons.length).toBe(1);

        for (const btn of buttons) {
          expect(btn.classList.contains('border-slate-800')).toBe(false);
          expect(btn.classList.contains('border-cyan-500/50')).toBe(false);
          if (btn.getAttribute('aria-current') === 'page') {
            expect(btn.classList.contains('border-cyan-400')).toBe(true);
          } else {
            expect(btn.classList.contains('preflight-control-border')).toBe(true);
          }
        }
      }
    }
  });

  it('enforces WCAG 2.2 SC 1.4.11 control borders and SC 2.5.8 >= 24x24px target size across Matrix, Editor, Solana, and C2PA alert buttons', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;

    // 1. MatrixTabComponent: print button & I10vA modal CLI download button (SC 1.4.11)
    app.setTab('matrix');
    app.selectedCheck.set({
      id: 'I10vA',
      name: 'Manifesto C2PA (Alvo A)',
      result: 'WARN',
      detail: 'Validação estrutural JUMBF executada no navegador.',
      severity: 'external',
      category: 'c2pa',
    });
    fixture.detectChanges();

    const printBtn = el.querySelector<HTMLButtonElement>('[data-testid="matrix-print-report"]');
    expect(printBtn, 'Botão Imprimir em MatrixTabComponent deve existir').toBeTruthy();
    expect(printBtn!.classList.contains('border-slate-700')).toBe(false);
    expect(printBtn!.classList.contains('preflight-control-border')).toBe(true);

    const modalDownloadBtn = el.querySelector<HTMLButtonElement>('[data-testid="modal-download-cli-btn"]');
    expect(modalDownloadBtn, 'Botão de download CLI no modal de MatrixTabComponent deve existir').toBeTruthy();
    expect(modalDownloadBtn!.classList.contains('border-amber-500/40')).toBe(false);
    expect(modalDownloadBtn!.classList.contains('preflight-control-border')).toBe(true);
    app.selectedCheck.set(null);

    // 2. EditorTabComponent: Recalcular Hashes Canônicos button (SC 1.4.11)
    app.setTab('editor');
    fixture.detectChanges();

    const recalcBtn = Array.from(el.querySelectorAll<HTMLButtonElement>('app-editor-tab button')).find(btn =>
      btn.textContent?.includes('Recalcular Hashes Canônicos'),
    );
    expect(recalcBtn, 'Botão Recalcular Hashes Canônicos em EditorTabComponent deve existir').toBeTruthy();
    expect(recalcBtn!.classList.contains('border-cyan-500/30')).toBe(false);
    expect(recalcBtn!.classList.contains('preflight-control-border')).toBe(true);

    // 3. SolanaTabComponent: +1 SOL Airdrop button when wallet connected (SC 1.4.11)
    app.solanaWallet.set({
      ...app.solanaWallet(),
      connected: true,
      publicKey: '9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin',
      walletName: 'Carteira Efêmera',
      providerType: 'ephemeral',
    });
    app.setTab('solana');
    fixture.detectChanges();

    const airdropBtn = Array.from(el.querySelectorAll<HTMLButtonElement>('app-solana-tab button')).find(btn =>
      btn.textContent?.includes('+1 SOL Airdrop'),
    );
    expect(airdropBtn, 'Botão +1 SOL Airdrop em SolanaTabComponent deve existir').toBeTruthy();
    expect(airdropBtn!.classList.contains('border-purple-500/30')).toBe(false);
    expect(airdropBtn!.classList.contains('preflight-control-border')).toBe(true);

    // 4. C2paAlertBannerComponent: dismiss icon buttons must enforce >= 24x24px target size (SC 2.5.8)
    app.c2paStore.dropzoneError.set('Arquivo excede o limite de 25 MB.');
    app.c2paStore.c2paBackendMessage.set('Verificador C2PA indisponível localmente.');
    app.c2paStore.c2paBackendRemediation.set('Execute o verificador CLI localmente.');
    app.setTab('cockpit');
    fixture.detectChanges();

    for (const testId of ['dismiss-dropzone-error-btn', 'dismiss-remediation-btn'] as const) {
      const dismissBtn = el.querySelector<HTMLButtonElement>(`[data-testid="${testId}"]`);
      expect(dismissBtn, `Botão ${testId} deve existir no banner C2PA`).toBeTruthy();
      expect(dismissBtn!.classList.contains('inline-flex')).toBe(true);
      expect(dismissBtn!.classList.contains('items-center')).toBe(true);
      expect(dismissBtn!.classList.contains('justify-center')).toBe(true);
      expect(dismissBtn!.classList.contains('min-w-6')).toBe(true);
      expect(dismissBtn!.classList.contains('min-h-6')).toBe(true);
      expect(dismissBtn!.classList.contains('preflight-target-min')).toBe(true);
    }
  });

  it('renders MatrixTabComponent check details modal close button with WCAG 2.2 SC 2.5.8 target size classes', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });

    app.setTab('matrix');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const triggerBtn = el.querySelector<HTMLButtonElement>('app-matrix-tab tbody button');
    expect(triggerBtn, 'Botão de item na tabela de MatrixTabComponent deve existir').toBeTruthy();
    triggerBtn!.click();
    fixture.detectChanges();

    const dialog = el.querySelector<HTMLElement>('[role="dialog"]');
    expect(dialog, 'Modal de detalhes da verificação deve estar aberto').toBeTruthy();

    const closeBtn = dialog!.querySelector<HTMLButtonElement>('button[aria-label="Fechar detalhes da verificação"]');
    expect(closeBtn, 'Botão de fechar do modal em MatrixTabComponent deve existir').toBeTruthy();
    expect(closeBtn!.classList.contains('inline-flex')).toBe(true);
    expect(closeBtn!.classList.contains('items-center')).toBe(true);
    expect(closeBtn!.classList.contains('justify-center')).toBe(true);
    expect(closeBtn!.classList.contains('min-w-6')).toBe(true);
    expect(closeBtn!.classList.contains('min-h-6')).toBe(true);
    expect(closeBtn!.classList.contains('preflight-target-min')).toBe(true);
  });

  it('renders audit feedback when agiActionSubmitted is emitted from cockpit-tab and handles evidenceCopied', async () => {
    await TestBed.configureTestingModule({
      imports: [App],
    }).compileComponents();

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const agiModal = el.querySelector<HTMLElement>('[data-testid="preflight-agi-fail-closed-modal"]');
    const agiInspector = el.querySelector<HTMLElement>('[data-testid="preflight-agi-evidence-inspector"]');
    expect(agiModal, 'Modal AGI fail-closed deve estar presente no Cockpit').toBeTruthy();
    expect(agiInspector, 'Inspetor de evidências AGI deve estar presente no Cockpit').toBeTruthy();

    // Emite arkhe-submit pelo Custom Element dentro do AgiPrimitivesPanel -> CockpitTab -> App
    agiModal!.dispatchEvent(
      new CustomEvent('arkhe-submit', {
        detail: {
          modalKind: 'agi-dispatch-action',
          verdict: 'ALLOWED',
          summaryPtBr: 'Pré-condições ActionGate G0–G5 verificadas.',
          payload: {tau: 'VERIFIED'},
        },
        bubbles: true,
        composed: true,
      }),
    );
    fixture.detectChanges();

    const intakeRegion = el.querySelector<HTMLElement>('[data-testid="cockpit-intake-messages"]');
    expect(intakeRegion?.textContent).toContain('agi-dispatch-action');
    expect(intakeRegion?.textContent).toContain('ALLOWED');
    expect(intakeRegion?.textContent).toContain('Pré-condições ActionGate G0–G5 verificadas.');
    expect(
      app.notifications.toasts().some(t => t.message.includes('agi-dispatch-action') && t.message.includes('ALLOWED')),
    ).toBe(true);

    // Emite arkhe-copy (sucesso) pelo inspetor de evidências AGI
    agiInspector!.dispatchEvent(
      new CustomEvent('arkhe-copy', {
        detail: {
          jcsSha256: 'sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
          copied: true,
        },
        bubbles: true,
        composed: true,
      }),
    );
    fixture.detectChanges();

    const updatedIntakeText = el.querySelector<HTMLElement>('[data-testid="cockpit-intake-messages"]')?.textContent ?? '';
    expect(updatedIntakeText).toContain('Evidência AGI JCS copiada');
    expect(
      app.notifications.toasts().some(t => t.message.includes('Evidência AGI JCS copiada')),
    ).toBe(true);

    // Emite arkhe-copy (falha) para garantir que falhas de cópia também geram feedback acessível
    agiInspector!.dispatchEvent(
      new CustomEvent('arkhe-copy', {
        detail: {
          jcsSha256: '',
          copied: false,
        },
        bubbles: true,
        composed: true,
      }),
    );
    fixture.detectChanges();

    const failureIntakeText = el.querySelector<HTMLElement>('[data-testid="cockpit-intake-messages"]')?.textContent ?? '';
    expect(failureIntakeText).toContain('Falha ao copiar evidência AGI JCS');
    expect(
      app.notifications.toasts().some(t => t.severity === 'warning' && t.message.includes('evidência AGI JCS')),
    ).toBe(true);
  });

  it('wires (agiActionSubmitted) and (evidenceCopied) from CockpitTabComponent to visible toast feedback', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const openDispatchBtn = el.querySelector<HTMLButtonElement>('[data-testid="agi-open-dispatch-modal-btn"]');
    expect(openDispatchBtn, 'Botão de despacho AGI deve existir no Cockpit').toBeTruthy();
    openDispatchBtn!.click();
    fixture.detectChanges();

    const modal = el.querySelector<HTMLElement>('arkhe-agi-fail-closed-modal');
    expect(modal, 'Modal AGI fail-closed deve existir no Cockpit').toBeTruthy();

    modal!.setAttribute('tau', 'VERIFIED');
    modal!.setAttribute('freeze-gate', 'AUTHORIZED');
    modal!.setAttribute('action-scope', 'usf://agi/preflight/verify');
    modal!.setAttribute('consent-scope', 'lgpd:auditoria-preflight');
    modal!.setAttribute('budget-cost', '5');
    modal!.setAttribute('budget-remaining', '20');
    modal!.setAttribute('pii-detected', 'false');
    modal!.setAttribute('safety-veto', 'false');
    modal!.setAttribute('gates-passed', 'G0,G1,G2,G3,G4,G5');

    const submitBtn = modal!.shadowRoot?.querySelector<HTMLButtonElement>('[data-testid="agi-modal-submit-btn"]');
    expect(submitBtn, 'Botão de submissão no modal AGI deve existir').toBeTruthy();
    submitBtn!.click();
    fixture.detectChanges();

    expect(app.lastAgiActionSubmission()?.modalKind).toBe('agi-dispatch-action');
    const toastHost = el.querySelector<HTMLElement>('[data-testid="preflight-toast-host"]');
    expect(toastHost, 'Toast host deve exibir feedback visível após submissão AGI').toBeTruthy();
    expect(toastHost!.textContent).toContain('agi-dispatch-action');

    // Testa propagação de (evidenceCopied) com sucesso e com falha
    const inspector = el.querySelector<HTMLElement>('arkhe-agi-evidence-inspector');
    expect(inspector, 'Inspetor de evidências AGI deve existir no Cockpit').toBeTruthy();

    const sampleDigest = 'sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';
    const digestPrefix = sampleDigest.slice(0, 20);
    inspector!.dispatchEvent(
      new CustomEvent('arkhe-copy', {
        detail: {jcsSha256: sampleDigest, copied: true},
        bubbles: true,
        composed: true,
      }),
    );
    fixture.detectChanges();

    const successToasts = Array.from(el.querySelectorAll<HTMLElement>('[data-testid="toast-item-success"]'));
    expect(
      successToasts.some(node => node.textContent?.includes(digestPrefix)),
      'Toast de sucesso deve exibir o prefixo do digest JCS copiado',
    ).toBe(true);

    inspector!.dispatchEvent(
      new CustomEvent('arkhe-copy', {
        detail: {jcsSha256: sampleDigest, copied: false},
        bubbles: true,
        composed: true,
      }),
    );
    fixture.detectChanges();

    const warningToasts = Array.from(el.querySelectorAll<HTMLElement>('[data-testid="toast-item-warning"]'));
    expect(
      warningToasts.some(node => node.textContent?.includes(digestPrefix)),
      'Toast de aviso deve informar falha na cópia da evidência JCS',
    ).toBe(true);
  });
});
