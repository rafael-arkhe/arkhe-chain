import { TestBed } from '@angular/core/testing';
import { ArkheLiveAnnouncerService } from '@arkhe/preflight-a11y';
import { vi } from 'vitest';
import { ScriptViewerModal } from './script-viewer-modal';
import { NativeDialogRef } from '../shared/accessible-dialog';

const SAMPLE_PIPELINE_SCRIPT = [
  '# arkhe_melodic_pipeline.py',
  'def fingerprint_acoustid(path):',
  '    return None',
  '',
  'def clap_embed(path):',
  '    return []',
  '',
  'def extract_skyline(midi_path):',
  '    return [60, 62]',
  '',
  'def intervals_from_pitches(pitches):',
  '    return [2]',
  '',
  'def smith_waterman(a, b):',
  '    return 1.0',
  '',
  'def calibrate_threshold(pairs):',
  '    return 0.5',
].join('\n');

describe('ScriptViewerModal', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it('disables function jump buttons while loading and ignores jump calls safely', async () => {
    let resolveFetch!: (value: Response) => void;
    vi.spyOn(globalThis, 'fetch').mockReturnValue(
      new Promise<Response>((resolve) => {
        resolveFetch = resolve;
      }),
    );

    await TestBed.configureTestingModule({
      imports: [ScriptViewerModal],
      providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
    }).compileComponents();

    const fixture = TestBed.createComponent(ScriptViewerModal);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const jumpButtons = Array.from(el.querySelectorAll<HTMLButtonElement>('button')).filter((btn) =>
      btn.textContent?.trim().endsWith('()'),
    );
    expect(jumpButtons.length).toBe(6);
    for (const btn of jumpButtons) {
      expect(btn.disabled).toBe(true);
    }

    expect(() => fixture.componentInstance.jumpToFunction('smith_waterman')).not.toThrow();
    expect(fixture.componentInstance.highlightedLine()).toBeNull();

    resolveFetch(new Response(SAMPLE_PIPELINE_SCRIPT, { status: 200 }));
    await vi.waitFor(() => {
      expect(fixture.componentInstance.scriptLoaded()).toBe(true);
    });
    fixture.detectChanges();

    for (const btn of jumpButtons) {
      expect(btn.disabled).toBe(false);
    }
  });

  it('scrolls to and highlights the matching def line when a jump button is clicked', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(SAMPLE_PIPELINE_SCRIPT, { status: 200 }),
    );

    await TestBed.configureTestingModule({
      imports: [ScriptViewerModal],
      providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
    }).compileComponents();

    const fixture = TestBed.createComponent(ScriptViewerModal);
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.scriptLoaded()).toBe(true);
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const targetLine = el.querySelector<HTMLElement>('[data-line-number="14"]');
    expect(targetLine?.textContent).toContain('def smith_waterman(');

    const scrollSpy = vi.fn();
    targetLine!.scrollIntoView = scrollSpy;

    const smithBtn = Array.from(el.querySelectorAll<HTMLButtonElement>('button')).find(
      (btn) => btn.textContent?.trim() === 'smith_waterman()',
    );
    expect(smithBtn).toBeTruthy();
    smithBtn!.click();
    fixture.detectChanges();

    expect(fixture.componentInstance.highlightedLine()).toBe(14);
    expect(fixture.componentInstance.activeFunction()).toBe('smith_waterman');
    expect(smithBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(targetLine?.classList.contains('bg-amber-500/20')).toBe(true);
    expect(scrollSpy).toHaveBeenCalledWith({ behavior: 'smooth', block: 'center' });
  });

  it('keeps jump buttons and copy button disabled when /api/script fails, never copies error text, and recovers on retry', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockRejectedValueOnce(new Error('network error'))
      .mockResolvedValueOnce(new Response(SAMPLE_PIPELINE_SCRIPT, { status: 200 }));

    await TestBed.configureTestingModule({
      imports: [ScriptViewerModal],
      providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
    }).compileComponents();

    const fixture = TestBed.createComponent(ScriptViewerModal);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const jumpButtons = Array.from(el.querySelectorAll<HTMLButtonElement>('button')).filter((btn) =>
      btn.textContent?.trim().endsWith('()'),
    );
    expect(jumpButtons.length).toBe(6);
    for (const btn of jumpButtons) {
      expect(btn.disabled).toBe(true);
    }

    const copyBtn = el.querySelector<HTMLButtonElement>('[data-testid="copy-script-button"]');
    expect(copyBtn).toBeTruthy();
    expect(copyBtn?.disabled).toBe(true);
    expect(fixture.componentInstance.loadState()).toBe('error');

    await fixture.componentInstance.copyCode();
    expect(writeText).not.toHaveBeenCalled();
    expect(fixture.componentInstance.copied()).toBe(false);

    expect(() => fixture.componentInstance.jumpToFunction('extract_skyline')).not.toThrow();
    expect(fixture.componentInstance.highlightedLine()).toBeNull();

    const errorAlert = el.querySelector<HTMLElement>('[role="alert"]');
    expect(errorAlert).toBeTruthy();
    const retryBtn = Array.from(errorAlert!.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
      b.textContent?.includes('Tentar novamente'),
    );
    expect(retryBtn).toBeTruthy();
    retryBtn!.click();

    await vi.waitFor(() => {
      expect(fixture.componentInstance.loadState()).toBe('ready');
    });
    fixture.detectChanges();

    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(copyBtn?.disabled).toBe(false);

    await fixture.componentInstance.copyCode();
    expect(writeText).toHaveBeenCalledWith(SAMPLE_PIPELINE_SCRIPT);
    expect(fixture.componentInstance.copied()).toBe(true);
  });

  it('disables copy button while loading and shows code skeleton', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    vi.spyOn(globalThis, 'fetch').mockReturnValue(new Promise<Response>(() => undefined));

    await TestBed.configureTestingModule({
      imports: [ScriptViewerModal],
      providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
    }).compileComponents();

    const fixture = TestBed.createComponent(ScriptViewerModal);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const copyBtn = el.querySelector<HTMLButtonElement>('[data-testid="copy-script-button"]');
    expect(copyBtn?.disabled).toBe(true);
    expect(el.querySelector('[data-skeleton-variant="code"]')).toBeTruthy();

    await fixture.componentInstance.copyCode();
    expect(writeText).not.toHaveBeenCalled();
  });

  it('handles clipboard write failures gracefully with an alert banner', async () => {
    const writeText = vi.fn().mockRejectedValue(new Error('clipboard denied'));
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(SAMPLE_PIPELINE_SCRIPT, { status: 200 }),
    );

    await TestBed.configureTestingModule({
      imports: [ScriptViewerModal],
      providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
    }).compileComponents();

    const fixture = TestBed.createComponent(ScriptViewerModal);
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.loadState()).toBe('ready');
    });
    fixture.detectChanges();

    await fixture.componentInstance.copyCode();
    fixture.detectChanges();

    expect(fixture.componentInstance.copied()).toBe(false);
    const el = fixture.nativeElement as HTMLElement;
    const alert = el.querySelector<HTMLElement>('[role="alert"]');
    expect(alert?.textContent).toContain('Não foi possível copiar o script');
  });

  it('disables Copiar Script while loading and on error, guards copyCode(), and recovers via retry button', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockRejectedValueOnce(new Error('network error'))
      .mockResolvedValueOnce(new Response(SAMPLE_PIPELINE_SCRIPT, { status: 200 }));

    await TestBed.configureTestingModule({
      imports: [ScriptViewerModal],
      providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
    }).compileComponents();

    const fixture = TestBed.createComponent(ScriptViewerModal);
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.loadError()).toBeTruthy();
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const copyBtn = Array.from(el.querySelectorAll<HTMLButtonElement>('button')).find((btn) =>
      btn.textContent?.includes('Copiar Script'),
    );
    expect(copyBtn).toBeTruthy();
    expect(copyBtn?.disabled).toBe(true);
    expect(fixture.componentInstance.pythonCode()).toBe('');

    fixture.componentInstance.copyCode();
    expect(writeText).not.toHaveBeenCalled();

    const alertEl = el.querySelector<HTMLElement>('[role="alert"]');
    expect(alertEl).toBeTruthy();
    expect(alertEl?.textContent).toContain('Não foi possível carregar o script');

    const retryBtn = Array.from(el.querySelectorAll<HTMLButtonElement>('button')).find((btn) =>
      btn.textContent?.includes('Tentar novamente'),
    );
    expect(retryBtn).toBeTruthy();
    retryBtn!.click();

    await vi.waitFor(() => {
      expect(fixture.componentInstance.scriptLoaded()).toBe(true);
    });
    fixture.detectChanges();

    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(fixture.componentInstance.loadError()).toBeNull();
    expect(copyBtn?.disabled).toBe(false);

    copyBtn!.click();
    fixture.detectChanges();
    expect(writeText).toHaveBeenCalledWith(SAMPLE_PIPELINE_SCRIPT);
  });

  it('announces clipboard copy and function jump status via ArkheLiveAnnouncerService without moving focus', async () => {
    const writeText = vi
      .fn()
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error('clipboard blocked'));
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(SAMPLE_PIPELINE_SCRIPT, { status: 200 }),
    );

    const announceSpy = vi.fn();

    await TestBed.configureTestingModule({
      imports: [ScriptViewerModal],
      providers: [
        { provide: NativeDialogRef, useValue: { close: vi.fn() } },
        { provide: ArkheLiveAnnouncerService, useValue: { announce: announceSpy, clear: vi.fn() } },
      ],
    }).compileComponents();

    const fixture = TestBed.createComponent(ScriptViewerModal);
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.scriptLoaded()).toBe(true);
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const copyBtn = Array.from(el.querySelectorAll<HTMLButtonElement>('button')).find((btn) =>
      btn.textContent?.includes('Copiar Script'),
    );
    expect(copyBtn).toBeTruthy();

    // Copy success announces politely without moving focus
    copyBtn!.focus();
    expect(document.activeElement).toBe(copyBtn);
    await fixture.componentInstance.copyCode();
    fixture.detectChanges();

    expect(announceSpy).toHaveBeenCalledWith(
      'Script copiado para a área de transferência.',
      'polite',
    );
    expect(fixture.componentInstance.statusMessage()).toBe(
      'Script copiado para a área de transferência.',
    );
    const statusRegion = el.querySelector<HTMLElement>('[role="status"].sr-only');
    expect(statusRegion?.textContent?.trim()).toBe('Script copiado para a área de transferência.');
    expect(document.activeElement).toBe(copyBtn);

    // Function jump announces politely without moving focus
    const smithBtn = Array.from(el.querySelectorAll<HTMLButtonElement>('button')).find(
      (btn) => btn.textContent?.trim() === 'smith_waterman()',
    );
    expect(smithBtn).toBeTruthy();
    smithBtn!.focus();
    expect(document.activeElement).toBe(smithBtn);

    smithBtn!.click();
    fixture.detectChanges();

    expect(announceSpy).toHaveBeenCalledWith(
      'Navegado para a função smith_waterman na linha 14.',
      'polite',
    );
    expect(fixture.componentInstance.statusMessage()).toBe(
      'Navegado para a função smith_waterman na linha 14.',
    );
    expect(statusRegion?.textContent?.trim()).toBe(
      'Navegado para a função smith_waterman na linha 14.',
    );
    expect(document.activeElement).toBe(smithBtn);

    // Clipboard rejection renders role="alert" without moving focus
    copyBtn!.focus();
    await fixture.componentInstance.copyCode();
    fixture.detectChanges();

    expect(fixture.componentInstance.copied()).toBe(false);
    const alert = el.querySelector<HTMLElement>('[role="alert"]');
    expect(alert?.textContent).toContain('Não foi possível copiar o script');
    expect(document.activeElement).toBe(copyBtn);
  });

  it('cancels previous copy timer on consecutive clicks and on subsequent error', async () => {
    const writeText = vi
      .fn()
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error('clipboard blocked'));
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(SAMPLE_PIPELINE_SCRIPT, { status: 200 }),
    );

    await TestBed.configureTestingModule({
      imports: [ScriptViewerModal],
      providers: [
        { provide: NativeDialogRef, useValue: { close: vi.fn() } },
        { provide: ArkheLiveAnnouncerService, useValue: { announce: vi.fn(), clear: vi.fn() } },
      ],
    }).compileComponents();

    const fixture = TestBed.createComponent(ScriptViewerModal);
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.scriptLoaded()).toBe(true);
    });
    fixture.detectChanges();

    vi.useFakeTimers();
    const clearTimeoutSpy = vi.spyOn(globalThis, 'clearTimeout');

    await fixture.componentInstance.copyCode();
    expect(fixture.componentInstance.copied()).toBe(true);

    vi.advanceTimersByTime(1500);
    const clearsBeforeSecondCopy = clearTimeoutSpy.mock.calls.length;
    await fixture.componentInstance.copyCode();
    expect(fixture.componentInstance.copied()).toBe(true);
    expect(clearTimeoutSpy.mock.calls.length).toBeGreaterThan(clearsBeforeSecondCopy);

    vi.advanceTimersByTime(1000);
    expect(fixture.componentInstance.copied()).toBe(true);

    const clearsBeforeError = clearTimeoutSpy.mock.calls.length;
    await fixture.componentInstance.copyCode();
    expect(fixture.componentInstance.copied()).toBe(false);
    expect(fixture.componentInstance.copyError()).toContain('Não foi possível copiar o script');
    expect(clearTimeoutSpy.mock.calls.length).toBeGreaterThan(clearsBeforeError);

    vi.advanceTimersByTime(2000);
    expect(fixture.componentInstance.copied()).toBe(false);
  });

  it('cancels pending copy timer on modal destroy before 2000ms', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(SAMPLE_PIPELINE_SCRIPT, { status: 200 }),
    );

    await TestBed.configureTestingModule({
      imports: [ScriptViewerModal],
      providers: [
        { provide: NativeDialogRef, useValue: { close: vi.fn() } },
        { provide: ArkheLiveAnnouncerService, useValue: { announce: vi.fn(), clear: vi.fn() } },
      ],
    }).compileComponents();

    const fixture = TestBed.createComponent(ScriptViewerModal);
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.scriptLoaded()).toBe(true);
    });
    fixture.detectChanges();

    vi.useFakeTimers();
    const clearTimeoutSpy = vi.spyOn(globalThis, 'clearTimeout');

    await fixture.componentInstance.copyCode();
    expect(fixture.componentInstance.copied()).toBe(true);

    vi.advanceTimersByTime(500);
    const clearsBeforeDestroy = clearTimeoutSpy.mock.calls.length;
    fixture.destroy();
    expect(clearTimeoutSpy.mock.calls.length).toBeGreaterThan(clearsBeforeDestroy);

    vi.advanceTimersByTime(2000);
    expect(fixture.componentInstance.copied()).toBe(true);
  });

  it('guards against missing navigator.clipboard.writeText without leaving active timers', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(SAMPLE_PIPELINE_SCRIPT, { status: 200 }),
    );

    await TestBed.configureTestingModule({
      imports: [ScriptViewerModal],
      providers: [
        { provide: NativeDialogRef, useValue: { close: vi.fn() } },
        { provide: ArkheLiveAnnouncerService, useValue: { announce: vi.fn(), clear: vi.fn() } },
      ],
    }).compileComponents();

    const fixture = TestBed.createComponent(ScriptViewerModal);
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.scriptLoaded()).toBe(true);
    });
    fixture.detectChanges();

    vi.useFakeTimers();
    const setTimeoutSpy = vi.spyOn(globalThis, 'setTimeout');
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: undefined,
    });

    setTimeoutSpy.mockClear();
    await fixture.componentInstance.copyCode();
    expect(fixture.componentInstance.copied()).toBe(false);
    expect(fixture.componentInstance.copyError()).toContain('Não foi possível copiar o script');
    expect(setTimeoutSpy.mock.calls.some(([, delay]) => delay === 2000)).toBe(false);
  });
});
