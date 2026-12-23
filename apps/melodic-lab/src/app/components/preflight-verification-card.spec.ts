import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { provideMelodicLabIcons } from '../icons/melodic-lab-icons';
import { PipelineReport } from '../models/pipeline.model';
import {
  PreflightVerificationCard,
  buildAudioPath,
  sanitizeForFilename,
} from './preflight-verification-card';

function makeReport(overrides?: Partial<PipelineReport>): PipelineReport {
  return {
    generated_at: '2026-01-01T00:00:00Z',
    identity_stage: { status: 'not_run_preset_metadata' },
    target_a: {
      title: 'Taj Mahal',
      artist: 'Jorge Ben Jor',
      year: 1972,
      mbid: null,
      isrcs: [],
      iswcs: [],
      composers: [],
      deezer: null,
      acoustid_gate: false,
      acrcloud: null,
      sha256: '',
    },
    target_b: {
      title: 'Da Ya Think Im Sexy',
      artist: 'Rod Stewart',
      year: 1978,
      mbid: null,
      isrcs: [],
      iswcs: [],
      composers: [],
      deezer: null,
      acoustid_gate: false,
      acrcloud: null,
      sha256: '',
    },
    similarity: {
      clap_cosine: null,
      clap_available: false,
      melodic: {
        status: 'provided_notes_alignment',
        a: { source: 'provided_notes', separation: 'not_run', midi_sha256: '', skyline_length: 8 },
        b: { source: 'provided_notes', separation: 'not_run', midi_sha256: '', skyline_length: 8 },
        similarity: {
          score: 0.9,
          aligned_length: 6,
          skyline_a_length: 8,
          skyline_b_length: 8,
          intervals_a_length: 7,
          intervals_b_length: 7,
        },
        calibration: null,
        decision: 'uncalibrated',
      },
    },
    manifest: {
      generated_at: '2026-01-01T00:00:00Z',
      targets: [],
      config: {},
      versions: {},
      clap_pipeline_version: 'not_run',
    },
    script_sha256: '',
    report_hash: '',
    ...overrides,
  };
}

describe('PreflightVerificationCard', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it('renders unverified state in neutral slate and amber with schedule icon and zero emerald classes', async () => {
    await TestBed.configureTestingModule({
      imports: [PreflightVerificationCard],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();

    const fixture = TestBed.createComponent(PreflightVerificationCard);
    fixture.componentRef.setInput('report', makeReport());
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const card = el.querySelector<HTMLElement>('[data-testid="preflight-verification-card"]');
    expect(card).toBeTruthy();
    expect(card?.classList.contains('border-slate-800')).toBe(true);
    expect(card?.outerHTML).not.toContain('emerald');
    expect(card?.textContent).toContain('VERIFICAÇÃO EXTERNA NÃO EXECUTADA');
    expect(card?.textContent).toContain('Hash do arquivo: não medido');
    expect(card?.textContent).toContain('Hash do relatório: calculado na exportação');
    expect(card?.textContent).toContain('Ancoragem: não executada');
    expect(card?.textContent).toContain('C2PA: não verificado');
    expect(card?.textContent).toContain('Calibração: consultar resultado');
    expect(card?.querySelector('mat-icon')?.getAttribute('svgicon')).toBe('schedule');
  });

  it('switches to VERIFICAÇÃO EXTERNA CONCLUÍDA in emerald when audio hashes, anchor, and valid C2PA exist', async () => {
    await TestBed.configureTestingModule({
      imports: [PreflightVerificationCard],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();

    const base = makeReport();
    const verifiedReport = makeReport({
      target_a: { ...base.target_a, sha256: 'a'.repeat(64) },
      target_b: { ...base.target_b, sha256: 'b'.repeat(64) },
      anchor: {
        network: 'solana-devnet',
        tx_signature: '5xK9mPqR2vL8nT4w',
        mmr_root: '0x8f4e2a1c9b7d6035',
        leaf_index: 0,
        timestamp: '2026-01-01T00:00:00Z',
        explorer_url: 'https://explorer.solana.com/tx/5xK9mPqR2vL8nT4w?cluster=devnet',
      },
      c2pa: {
        manifest_id: 'urn:uuid:test',
        signer_did: 'did:key:z6Mktest',
        algorithm: 'Ed25519',
        claim_generator: 'arkhe-melodic-lab',
        valid: true,
      },
    });

    const fixture = TestBed.createComponent(PreflightVerificationCard);
    fixture.componentRef.setInput('report', verifiedReport);
    fixture.componentRef.setInput('exportHash', 'c'.repeat(64));
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const card = el.querySelector<HTMLElement>('[data-testid="preflight-verification-card"]');
    expect(card?.classList.contains('border-emerald-500/40')).toBe(true);
    expect(card?.textContent).toContain('VERIFICAÇÃO EXTERNA CONCLUÍDA');
    expect(card?.textContent).toContain('Hash do arquivo: verificado');
    expect(card?.textContent).toContain('Hash do relatório: calculado');
    expect(card?.textContent).toContain('Ancoragem: verificada');
    expect(card?.textContent).toContain('C2PA: verificado');
    expect(card?.querySelector('mat-icon')?.getAttribute('svgicon')).toBe('verified');
  });

  it('formats cliPreflightCommand with years when present and omits null years without _null.wav', async () => {
    await TestBed.configureTestingModule({
      imports: [PreflightVerificationCard],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();

    expect(sanitizeForFilename('')).toBe('track');
    expect(buildAudioPath('Tema A', null)).toBe('data/tema_a.wav');
    expect(buildAudioPath('Tema A', 1972)).toBe('data/tema_a_1972.wav');

    const base = makeReport();
    const customReport = makeReport({
      target_a: { ...base.target_a, title: 'Tema A', year: null },
      target_b: { ...base.target_b, title: 'Tema B', year: null },
    });

    const fixture = TestBed.createComponent(PreflightVerificationCard);
    fixture.componentRef.setInput('report', customReport);
    fixture.detectChanges();

    const cmd = fixture.componentInstance.cliPreflightCommand();
    expect(cmd).toContain('--audio-a "data/tema_a.wav"');
    expect(cmd).toContain('--audio-b "data/tema_b.wav"');
    expect(cmd).not.toContain('_null.wav');
  });

  it('copies the preflight CLI command on button click and reports clipboard failure', async () => {
    vi.useFakeTimers();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    await TestBed.configureTestingModule({
      imports: [PreflightVerificationCard],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();

    const fixture = TestBed.createComponent(PreflightVerificationCard);
    fixture.componentRef.setInput('report', makeReport());
    fixture.detectChanges();

    const copyBtn = (fixture.nativeElement as HTMLElement).querySelector<HTMLButtonElement>(
      '[data-testid="copy-preflight-command"]',
    );
    const copyStatus = (fixture.nativeElement as HTMLElement).querySelector<HTMLElement>(
      '[data-testid="preflight-copy-status"][role="status"][aria-live="polite"]',
    );
    expect(copyBtn).toBeTruthy();
    expect(copyBtn?.classList.contains('melodic-control-border')).toBe(true);
    expect(copyBtn?.className).not.toContain('border-slate-700');
    expect(copyStatus).toBeTruthy();

    copyBtn!.click();
    await Promise.resolve();
    fixture.detectChanges();

    expect(writeText).toHaveBeenCalledWith(fixture.componentInstance.cliPreflightCommand());
    expect(fixture.componentInstance.copiedCommand()).toBe(true);
    expect(copyBtn?.textContent).toContain('Copiado!');
    expect(copyStatus?.textContent).toContain('copiado');

    vi.advanceTimersByTime(2000);
    fixture.detectChanges();
    expect(fixture.componentInstance.copiedCommand()).toBe(false);
    expect(copyStatus?.textContent?.trim()).toBe('');

    writeText.mockRejectedValueOnce(new Error('clipboard unavailable'));
    copyBtn!.click();
    await Promise.resolve();
    fixture.detectChanges();
    expect(fixture.componentInstance.copyError()).toBe(true);
    expect(copyBtn?.textContent).toContain('Erro ao copiar');
    expect(copyStatus?.textContent).toContain('Erro ao copiar');
  });

  it('cancels previous timer on consecutive clicks and preserves error status when a subsequent copy fails', async () => {
    vi.useFakeTimers();
    const clearTimeoutSpy = vi.spyOn(globalThis, 'clearTimeout');
    const writeText = vi
      .fn()
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error('clipboard blocked'));
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    await TestBed.configureTestingModule({
      imports: [PreflightVerificationCard],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();

    const fixture = TestBed.createComponent(PreflightVerificationCard);
    fixture.componentRef.setInput('report', makeReport());
    fixture.detectChanges();

    await fixture.componentInstance.copyCommand();
    expect(fixture.componentInstance.copiedCommand()).toBe(true);

    vi.advanceTimersByTime(1500);
    const clearsBeforeSecondCopy = clearTimeoutSpy.mock.calls.length;
    await fixture.componentInstance.copyCommand();
    expect(fixture.componentInstance.copiedCommand()).toBe(true);
    expect(clearTimeoutSpy.mock.calls.length).toBeGreaterThan(clearsBeforeSecondCopy);

    vi.advanceTimersByTime(1000);
    expect(fixture.componentInstance.copiedCommand()).toBe(true);

    const clearsBeforeError = clearTimeoutSpy.mock.calls.length;
    await fixture.componentInstance.copyCommand();
    expect(fixture.componentInstance.copiedCommand()).toBe(false);
    expect(fixture.componentInstance.copyError()).toBe(true);
    expect(fixture.componentInstance.copyStatusMessage()).toBe(
      'Erro ao copiar o comando de auditoria.',
    );
    expect(clearTimeoutSpy.mock.calls.length).toBeGreaterThan(clearsBeforeError);

    vi.advanceTimersByTime(2000);
    expect(fixture.componentInstance.copyStatusMessage()).toBe(
      'Erro ao copiar o comando de auditoria.',
    );
  });

  it('cancels pending copy timer on component destroy before 2000ms', async () => {
    vi.useFakeTimers();
    const clearTimeoutSpy = vi.spyOn(globalThis, 'clearTimeout');
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    await TestBed.configureTestingModule({
      imports: [PreflightVerificationCard],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();

    const fixture = TestBed.createComponent(PreflightVerificationCard);
    fixture.componentRef.setInput('report', makeReport());
    fixture.detectChanges();

    await fixture.componentInstance.copyCommand();
    expect(fixture.componentInstance.copiedCommand()).toBe(true);

    vi.advanceTimersByTime(500);
    const clearsBeforeDestroy = clearTimeoutSpy.mock.calls.length;
    fixture.destroy();
    expect(clearTimeoutSpy.mock.calls.length).toBeGreaterThan(clearsBeforeDestroy);

    vi.advanceTimersByTime(2000);
    expect(fixture.componentInstance.copiedCommand()).toBe(true);
  });

  it('guards against missing navigator.clipboard.writeText and reports error honestly', async () => {
    vi.useFakeTimers();
    const setTimeoutSpy = vi.spyOn(globalThis, 'setTimeout');
    Object.defineProperty(navigator, 'clipboard', {
      value: undefined,
      configurable: true,
    });

    await TestBed.configureTestingModule({
      imports: [PreflightVerificationCard],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();

    const fixture = TestBed.createComponent(PreflightVerificationCard);
    fixture.componentRef.setInput('report', makeReport());
    fixture.detectChanges();

    setTimeoutSpy.mockClear();
    await fixture.componentInstance.copyCommand();
    expect(fixture.componentInstance.copiedCommand()).toBe(false);
    expect(fixture.componentInstance.copyError()).toBe(true);
    expect(fixture.componentInstance.copyStatusMessage()).toBe(
      'Erro ao copiar o comando de auditoria.',
    );
    expect(setTimeoutSpy.mock.calls.some(([, delay]) => delay === 2000)).toBe(false);
  });
});
