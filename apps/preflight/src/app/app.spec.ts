import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {App} from './app';
import {ArkheVerifierService} from './services/arkhe-verifier.service';
import {PREFLIGHT_VERSION} from './preflight-version';

describe('App (Modular Four-Step Preflight Verifier)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('creates the app with the four-step pipeline rail and synced v23 version badge', async () => {
    await TestBed.configureTestingModule({
      imports: [App]
    }).compileComponents();

    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const versionBadge = el.querySelector('[data-testid="header-version-badge"]')?.textContent?.trim();
    expect(versionBadge).toContain(`${PREFLIGHT_VERSION.versionTag} · ${PREFLIGHT_VERSION.releaseDateDisplay}`);

    // Header must render canonical script download label and not expose raw --require: CLI flag
    const headerText = el.querySelector('header')?.textContent || '';
    expect(headerText).toContain(`Script Python ${PREFLIGHT_VERSION.versionTag}`);
    expect(headerText).not.toContain('--require:');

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

  it('surfaces executeVerification exceptions in a persistent top alert banner with retry', async () => {
    await TestBed.configureTestingModule({
      imports: [App]
    }).compileComponents();

    const verifier = TestBed.inject(ArkheVerifierService);
    const spy = vi.spyOn(verifier, 'runPreflightVerification').mockRejectedValueOnce(new Error('Falha simulada no motor criptográfico'));

    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const banner = el.querySelector('[data-testid="top-error-banner"]');
    expect(banner).toBeTruthy();
    expect(banner?.getAttribute('role')).toBe('alert');
    expect(banner?.textContent).toContain('Falha simulada no motor criptográfico');

    // Clicking retry re-runs verification and clears error when verifier succeeds
    spy.mockRestore();
    const retryBtn = el.querySelector('[data-testid="top-error-retry-btn"]') as HTMLButtonElement;
    expect(retryBtn).toBeTruthy();
    retryBtn.click();
    await fixture.whenStable();
    fixture.detectChanges();

    expect(el.querySelector('[data-testid="top-error-banner"]')).toBeNull();
  });

  it('opens an accessible slide-over check drawer with status-accurate colors and Escape dismissal', async () => {
    await TestBed.configureTestingModule({
      imports: [App]
    }).compileComponents();

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await fixture.whenStable();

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

      const el = fixture.nativeElement as HTMLElement;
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
    expect((fixture.nativeElement as HTMLElement).querySelector('[data-testid="check-inspector-drawer"]')).toBeNull();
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
});
