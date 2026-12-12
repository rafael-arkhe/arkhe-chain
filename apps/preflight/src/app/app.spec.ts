import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {App} from './app';
import {ArkheVerifierService} from './services/arkhe-verifier.service';
import {SolanaWeb3Service} from './services/solana-web3.service';
import {PreflightCheck} from './models/arkhe.types';
import {PREFLIGHT_VERSION} from './preflight-version';

describe('App (Arkhe Preflight Verifier)', () => {
  const originalFetch = globalThis.fetch;

  beforeEach(async () => {
    globalThis.fetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/health')) {
        return new Response(
          JSON.stringify({
            status: 'ok',
            app: 'Arkhe Preflight v23 Provenance Engine',
            version: '23',
            releaseDate: '2026-10-11'
          }),
          {status: 200, headers: {'Content-Type': 'application/json'}}
        );
      }
      return new Response(JSON.stringify({error: 'RPC indisponível (HTTP 502).'}), {
        status: 502,
        headers: {'Content-Type': 'application/json'}
      });
    }) as typeof fetch;

    await TestBed.configureTestingModule({
      imports: [App]
    }).compileComponents();
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
    vi.restoreAllMocks();
  });

  it('should create the app and sync v23 metadata from /api/health', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    await app.loadHealthMetadata();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(app).toBeTruthy();
    expect(el.querySelector('[data-testid="header-version-badge"]')?.textContent).toContain('v23');
    expect(el.querySelector('[data-testid="header-version-badge"]')?.textContent).toContain('11 out 2026');
    expect(el.querySelector('[data-testid="download-script-btn"]')?.textContent).toContain('Script Python v23');
  });

  it('should render a single h1 main heading and keyboard-accessible audio file uploads', () => {
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const headings = el.querySelectorAll('h1');
    expect(headings.length).toBe(1);
    expect(headings[0].textContent?.trim().length).toBeGreaterThan(0);

    fixture.componentInstance.setTab('audio');
    fixture.detectChanges();
    const fileInputs = Array.from(
      el.querySelectorAll('app-accessible-file-upload input[type="file"]')
    ) as HTMLInputElement[];
    expect(fileInputs.length).toBe(2);
    for (const input of fileInputs) {
      expect(input.classList.contains('hidden')).toBe(false);
      expect(input.classList.contains('sr-only')).toBe(true);
    }
  });

  it('should render no raw --require: flags in header and show 4 grouped workflow tabs', () => {
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const header = el.querySelector('header');
    expect(header?.textContent).not.toContain('--require:');

    const policySelect = el.querySelector('[data-testid="trust-policy-select"]') as HTMLSelectElement | null;
    expect(policySelect).toBeTruthy();

    const tabs = el.querySelectorAll('header [role="tablist"] [role="tab"]');
    expect(tabs.length).toBe(4);
    expect(Array.from(tabs).map(t => t.textContent?.trim())).toEqual([
      expect.stringContaining('Verificação'),
      expect.stringContaining('Provas & MMR'),
      expect.stringContaining('Ancoragem Solana'),
      expect.stringContaining('Ferramentas')
    ]);
  });

  it('should display a dismissible error banner with working Retry when executeVerification throws', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    const verifier = TestBed.inject(ArkheVerifierService);

    const spy = vi.spyOn(verifier, 'runPreflightVerification').mockRejectedValueOnce(
      new Error('RPC Solana indisponível (HTTP 502)')
    );

    await app.executeVerification();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const banner = el.querySelector('[data-testid="verification-error-banner"]');
    expect(banner).toBeTruthy();
    expect(banner?.getAttribute('role')).toBe('alert');
    expect(banner?.textContent).toContain('RPC Solana indisponível (HTTP 502)');

    // Clicking Retry should re-run verification and clear the error banner when succeeding
    spy.mockRestore();
    const retryBtn = el.querySelector('[data-testid="retry-verification-btn"]') as HTMLButtonElement;
    expect(retryBtn).toBeTruthy();
    retryBtn.click();
    await fixture.whenStable();
    fixture.detectChanges();

    expect(app.verificationError()).toBeNull();
    expect(el.querySelector('[data-testid="verification-error-banner"]')).toBeNull();
  });

  it('should color FAIL rose, PASS emerald, WARN amber, enforce dialog semantics, trap focus, and close on Escape', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;

    const failCheck: PreflightCheck = {
      id: 'I12',
      name: 'Validação de Ancoragem Solana',
      result: 'FAIL',
      detail: 'Transação não encontrada no RPC selecionado. Nenhuma assinatura sintética gerada.',
      severity: 'hard',
      category: 'solana'
    };

    app.openCheckModal(failCheck);
    fixture.detectChanges();

    const modal = el.querySelector('[data-testid="check-details-modal"]') as HTMLElement;
    expect(modal).toBeTruthy();
    expect(modal.getAttribute('role')).toBe('dialog');
    expect(modal.getAttribute('aria-modal')).toBe('true');
    expect(modal.getAttribute('aria-labelledby')).toBe('check-modal-title');
    expect(el.querySelector('#check-modal-title')?.textContent).toContain('I12');
    expect(el.querySelector('[data-testid="modal-version-footer"]')?.textContent).toContain('v23');

    const statusBadge = el.querySelector('[data-testid="modal-check-status"]') as HTMLElement;
    expect(statusBadge.textContent?.trim()).toBe('FAIL');
    expect(statusBadge.className).toContain('text-rose-300');
    expect(statusBadge.className).not.toContain('text-emerald-300');

    // Focus trap: pressing Tab on the last focusable element wraps to the first
    const closeIconBtn = el.querySelector('[data-testid="modal-close-icon-btn"]') as HTMLButtonElement;
    const closeBtn = el.querySelector('[data-testid="modal-close-btn"]') as HTMLButtonElement;
    closeBtn.focus();
    const tabEvent = new KeyboardEvent('keydown', {key: 'Tab', cancelable: true});
    modal.dispatchEvent(tabEvent);
    expect(tabEvent.defaultPrevented).toBe(true);
    expect(document.activeElement).toBe(closeIconBtn);

    // Pressing Escape closes the modal
    document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'}));
    fixture.detectChanges();
    expect(app.selectedCheck()).toBeNull();
    expect(el.querySelector('[data-testid="check-details-modal"]')).toBeNull();

    // PASS check renders emerald
    app.openCheckModal({...failCheck, id: 'I1', result: 'PASS'});
    fixture.detectChanges();
    expect(el.querySelector('[data-testid="modal-check-status"]')?.className).toContain('text-emerald-300');

    // WARN check renders amber
    app.openCheckModal({...failCheck, id: 'I9', result: 'WARN'});
    fixture.detectChanges();
    expect(el.querySelector('[data-testid="modal-check-status"]')?.className).toContain('text-amber-300');
  });

  it('should fail closed on Solana RPC inspection when RPC is unreachable without synthetic pass', async () => {
    const solana = TestBed.inject(SolanaWeb3Service);
    const inspection = await solana.inspectTransaction(
      '5xFakeSignature111111111111111111111111111111111111111111111111111111111111111111111111111',
      'expectedCommitment'
    );

    expect(inspection.found).toBe(false);
    expect(inspection.commitmentMatches).toBe(false);
    expect(inspection.error).toBeTruthy();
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
