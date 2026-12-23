import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { ReportExportView } from './report-export-view';
import { PipelineService } from '../services/pipeline.service';
import { provideMelodicLabIcons } from '../icons/melodic-lab-icons';

describe('ReportExportView', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('interpolates preflight CLI WAV paths for the active preset and updates on preset change', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify([]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    await TestBed.configureTestingModule({
      imports: [ReportExportView],
    }).compileComponents();

    const pipeline = TestBed.inject(PipelineService);
    const fixture = TestBed.createComponent(ReportExportView);
    fixture.detectChanges();
    await fixture.whenStable();

    const getPreflightText = (): string => {
      const pres = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('pre'));
      return pres.find((pre) => pre.textContent?.includes('preflight_check.py'))?.textContent ?? '';
    };

    const initialReport = pipeline.generatedReport();
    const sanitize = (name: string) => fixture.componentInstance.sanitizeForFilename(name);
    const initialPreflight = getPreflightText();
    expect(initialPreflight).toContain(
      `--audio-a "data/${sanitize(initialReport.target_a.title)}_${initialReport.target_a.year}.wav"`,
    );
    expect(initialPreflight).toContain(
      `--audio-b "data/${sanitize(initialReport.target_b.title)}_${initialReport.target_b.year}.wav"`,
    );
    expect(initialPreflight).not.toContain('data/audio/taj_mahal_1972.wav');

    await pipeline.ensureAllPresetsLoaded();
    const secondPreset = pipeline.presets().find((p) => p.id !== pipeline.activePresetId());
    expect(secondPreset).toBeDefined();
    await pipeline.selectPreset(secondPreset!.id);
    fixture.detectChanges();

    const updatedReport = pipeline.generatedReport();
    const updatedPreflight = getPreflightText();
    expect(updatedPreflight).toContain(
      `--audio-a "data/${sanitize(updatedReport.target_a.title)}_${updatedReport.target_a.year}.wav"`,
    );
    expect(updatedPreflight).toContain(
      `--audio-b "data/${sanitize(updatedReport.target_b.title)}_${updatedReport.target_b.year}.wav"`,
    );
    expect(updatedPreflight).not.toContain('taj_mahal_1972.wav');
    expect(updatedPreflight).not.toContain('da_ya_think_1978.wav');
  });

  it('loads saved report history on browser mount via afterNextRender and spaces action buttons', async () => {
    const savedEntries = [
      { id: 'rep-1', title: 'Taj Mahal vs Da Ya Think', generated_at: '2026-01-01T00:00:00Z' },
    ];
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify(savedEntries), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    await TestBed.configureTestingModule({
      imports: [ReportExportView],
    }).compileComponents();

    const fixture = TestBed.createComponent(ReportExportView);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    expect(fetchSpy).toHaveBeenCalledWith('/api/reports');
    await vi.waitFor(() => {
      expect(fixture.componentInstance.history()).toEqual(savedEntries);
    });
    fixture.detectChanges();
    expect(fixture.componentInstance.status()).toBe('Histórico atualizado.');

    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('Taj Mahal vs Da Ya Think');

    const saveBtn = Array.from(el.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Salvar análise no servidor'),
    );
    const refreshBtn = Array.from(el.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Atualizar histórico'),
    );
    expect(saveBtn).toBeTruthy();
    expect(refreshBtn).toBeTruthy();
    expect(saveBtn?.parentElement).toBe(refreshBtn?.parentElement);
    const containerClasses = saveBtn?.parentElement?.classList;
    expect(containerClasses?.contains('flex')).toBe(true);
    expect(containerClasses?.contains('flex-wrap')).toBe(true);
    expect(containerClasses?.contains('items-center')).toBe(true);
    expect(containerClasses?.contains('gap-2')).toBe(true);
  });

  it('handles /api/reports failure on mount with a retryable alert banner and recovers on retry', async () => {
    const recoveredEntries = [
      { id: 'rep-2', title: 'Recuperado do Servidor', generated_at: '2026-02-01T12:00:00Z' },
    ];
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(new Response(null, { status: 500 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify(recoveredEntries), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      );

    await TestBed.configureTestingModule({
      imports: [ReportExportView],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();

    const fixture = TestBed.createComponent(ReportExportView);
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.status()).toBe('Histórico indisponível. Verifique o servidor.');
    });
    fixture.detectChanges();

    expect(fixture.componentInstance.history()).toEqual([]);
    expect(fixture.componentInstance.historyError()).toBe(true);
    expect(fixture.componentInstance.loadingHistory()).toBe(false);

    const el = fixture.nativeElement as HTMLElement;
    const banner = el.querySelector<HTMLElement>('app-async-status-banner');
    expect(banner).toBeTruthy();

    const alertEl = banner?.querySelector<HTMLElement>('[role="alert"]');
    expect(alertEl).toBeTruthy();
    expect(alertEl?.getAttribute('data-status-tone')).toBe('error');
    expect(alertEl?.textContent).toContain('Histórico indisponível. Verifique o servidor.');
    expect(el.querySelector('[data-testid="report-history-empty"]')).toBeNull();

    const retryBtn = Array.from(banner?.querySelectorAll('button') ?? []).find((btn) =>
      btn.textContent?.includes('Tentar novamente'),
    );
    expect(retryBtn).toBeTruthy();
    retryBtn?.click();
    fixture.detectChanges();

    await vi.waitFor(() => {
      expect(fixture.componentInstance.history()).toEqual(recoveredEntries);
    });
    fixture.detectChanges();

    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(fixture.componentInstance.historyError()).toBe(false);
    expect(fixture.componentInstance.loadingHistory()).toBe(false);
    expect(fixture.componentInstance.status()).toBe('Histórico atualizado.');
    expect(el.textContent).toContain('Recuperado do Servidor');
    expect(el.querySelector('[role="alert"]')).toBeNull();
    expect(banner?.querySelector('[role="status"]')?.textContent).toContain('Histórico atualizado.');
  });

  it('renders empty-state guidance when /api/reports returns an empty list without error', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify([]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    await TestBed.configureTestingModule({
      imports: [ReportExportView],
    }).compileComponents();

    const fixture = TestBed.createComponent(ReportExportView);
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.status()).toBe('Nenhuma análise salva.');
    });
    fixture.detectChanges();

    expect(fixture.componentInstance.history()).toEqual([]);
    expect(fixture.componentInstance.historyError()).toBe(false);

    const el = fixture.nativeElement as HTMLElement;
    const emptyState = el.querySelector<HTMLElement>('[data-testid="report-history-empty"]');
    expect(emptyState).toBeTruthy();
    expect(emptyState?.textContent).toContain('Salvar análise no servidor');

    const statusEl = el.querySelector<HTMLElement>('[role="status"]');
    expect(statusEl?.classList.contains('text-rose-400')).toBe(false);
  });

  it('styles the unexecuted preflight verification card in neutral slate and amber with schedule icon and no emerald classes', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify([]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    await TestBed.configureTestingModule({
      imports: [ReportExportView],
    }).compileComponents();

    const fixture = TestBed.createComponent(ReportExportView);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const preflightCard = el.querySelector<HTMLElement>('[data-testid="preflight-verification-card"]');
    expect(preflightCard).toBeTruthy();
    expect(preflightCard?.outerHTML).not.toContain('emerald');
    expect(preflightCard?.classList.contains('border-slate-800')).toBe(true);

    const icon = preflightCard?.querySelector('mat-icon');
    expect(icon?.getAttribute('svgicon')).toBe('schedule');

    const pill = Array.from(preflightCard?.querySelectorAll('span') ?? []).find((span) =>
      span.textContent?.includes('VERIFICAÇÃO EXTERNA NÃO EXECUTADA'),
    );
    expect(pill).toBeTruthy();
    expect(pill?.classList.contains('text-amber-300')).toBe(true);
  });

  it('displays measured midi_sha256 and omits leaked preset years from CLI snippets in custom sessions', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify([]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    await TestBed.configureTestingModule({
      imports: [ReportExportView],
    }).compileComponents();

    const pipeline = TestBed.inject(PipelineService);
    const shaA = '1'.repeat(64);
    const shaB = '2'.repeat(64);
    pipeline.applyCustomTargets(
      pipeline.createCustomTarget({
        id: 'A',
        title: 'Tema A',
        artist: 'Autor A',
        notes: [
          { pitch: 60, pitchName: 'C4', onset: 0, duration: 1 },
          { pitch: 64, pitchName: 'E4', onset: 1, duration: 1 },
        ],
        bpm: 118,
        midiSha256: shaA,
        source: 'uploaded_midi',
      }),
      pipeline.createCustomTarget({
        id: 'B',
        title: 'Tema B',
        artist: 'Autor B',
        notes: [
          { pitch: 62, pitchName: 'D4', onset: 0, duration: 1 },
          { pitch: 66, pitchName: 'F#4', onset: 1, duration: 1 },
        ],
        bpm: 120,
        midiSha256: shaB,
        source: 'uploaded_midi',
      }),
    );

    const fixture = TestBed.createComponent(ReportExportView);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const hashTable = el.querySelector<HTMLElement>('[data-testid="provenance-hash-table"]');
    expect(hashTable).toBeTruthy();
    const tableText = hashTable?.textContent ?? '';
    expect(tableText.split(shaA).length - 1).toBe(1);
    expect(tableText.split(shaB).length - 1).toBe(1);
    expect(el.textContent).toContain(shaA);
    expect(el.textContent).toContain(shaB);

    const pres = Array.from(el.querySelectorAll('pre')).map((pre) => pre.textContent ?? '');
    const pipelineCli = pres.find((txt) => txt.includes('arkhe_melodic_pipeline.py')) ?? '';
    const preflightCli = pres.find((txt) => txt.includes('preflight_check.py')) ?? '';

    expect(pipelineCli).toContain('--audio-a "data/tema_a.wav"');
    expect(pipelineCli).toContain('--audio-b "data/tema_b.wav"');
    expect(pipelineCli).not.toContain('1972');
    expect(pipelineCli).not.toContain('1978');
    expect(pipelineCli).not.toContain('--year-a');
    expect(pipelineCli).not.toContain('--year-b');

    expect(preflightCli).toContain('--audio-a "data/tema_a.wav"');
    expect(preflightCli).toContain('--audio-b "data/tema_b.wav"');
    expect(preflightCli).not.toContain('_null.wav');
    expect(preflightCli).not.toContain('1972');
  });

  it('renders verified preflight badge and emerald check pills when audio hashes, anchor, and valid C2PA are present', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify([]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    await TestBed.configureTestingModule({
      imports: [ReportExportView],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();

    const pipeline = TestBed.inject(PipelineService);
    const baseReport = pipeline.generatedReport();
    const verifiedReport = {
      ...baseReport,
      target_a: { ...baseReport.target_a, sha256: 'a'.repeat(64) },
      target_b: { ...baseReport.target_b, sha256: 'b'.repeat(64) },
      report_hash: 'c'.repeat(64),
      anchor: {
        network: 'solana-devnet' as const,
        tx_signature: '5xK9mPqR7vN2wL8zT4yB1cF6hJ3dG9sA2eU7kM4pQ8rV1nX6wZ',
        mmr_root: '0x9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
        leaf_index: 1,
        timestamp: '2026-01-01T00:00:00Z',
        explorer_url: 'https://explorer.solana.com/tx/5xK9?cluster=devnet',
      },
      c2pa: {
        manifest_id: 'urn:uuid:arkhe-c2pa-verified',
        signer_did: 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
        algorithm: 'Ed25519' as const,
        claim_generator: 'arkhe-melodic-pipeline/11',
        valid: true,
      },
    };
    vi.spyOn(pipeline, 'generatedReport').mockReturnValue(verifiedReport);

    const fixture = TestBed.createComponent(ReportExportView);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const preflightCard = el.querySelector<HTMLElement>('[data-testid="preflight-verification-card"]');
    expect(preflightCard).toBeTruthy();
    expect(preflightCard?.getAttribute('data-preflight-state')).toBe('verified');
    expect(preflightCard?.classList.contains('border-emerald-500/40')).toBe(true);

    const icon = preflightCard?.querySelector('mat-icon');
    expect(icon?.getAttribute('svgicon')).toBe('verified');

    const badge = preflightCard?.querySelector<HTMLElement>('[data-testid="preflight-status-badge"]');
    expect(badge?.textContent?.trim()).toBe('VERIFICAÇÃO EXTERNA CONCLUÍDA');
    expect(badge?.classList.contains('text-emerald-300')).toBe(true);

    const verifiedPills = Array.from(
      preflightCard?.querySelectorAll<HTMLElement>('[data-check-tone="verified"]') ?? [],
    );
    expect(verifiedPills).toHaveLength(4);
    for (const pill of verifiedPills) {
      expect(pill.classList.contains('text-emerald-300')).toBe(true);
    }
    expect(preflightCard?.textContent).toContain('Hash do arquivo: verificado');
    expect(preflightCard?.textContent).toContain('Hash do relatório: calculado');
    expect(preflightCard?.textContent).toContain('Ancoragem: verificada');
    expect(preflightCard?.textContent).toContain('C2PA: verificado');
  });

  it('announces JSON clipboard copy success in polite status region and failure in alert region (SC 4.1.3)', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify([]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    await TestBed.configureTestingModule({
      imports: [ReportExportView],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();

    const fixture = TestBed.createComponent(ReportExportView);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const copyJsonBtn = Array.from(el.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
      b.textContent?.includes('Copiar JSON'),
    );
    expect(copyJsonBtn).toBeTruthy();

    copyJsonBtn!.click();
    await vi.waitFor(() => {
      expect(writeText).toHaveBeenCalledTimes(1);
    });
    fixture.detectChanges();

    const statusBanner = el.querySelector<HTMLElement>('app-async-status-banner [role="status"][aria-live="polite"]');
    expect(statusBanner).toBeTruthy();
    expect(statusBanner?.textContent).toContain('JSON do relatório copiado');

    writeText.mockRejectedValueOnce(new Error('clipboard blocked'));
    copyJsonBtn!.click();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.status()).toContain('Não foi possível copiar');
    });
    fixture.detectChanges();

    const alertBanner = el.querySelector<HTMLElement>('app-async-status-banner [role="alert"]');
    expect(alertBanner).toBeTruthy();
    expect(alertBanner?.textContent).toContain('Não foi possível copiar');
  });

  it('hydrates_full_benchmark_before_export_without_manual_tab_visit', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify([]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    await TestBed.configureTestingModule({
      imports: [ReportExportView],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();

    const pipeline = TestBed.inject(PipelineService);
    expect(pipeline.presetsHydrated()).toBe(false);
    expect(pipeline.calibrationResult().n_negatives).toBe(6);
    expect(pipeline.calibrationResult().calibration_valid).toBe(false);

    const fixture = TestBed.createComponent(ReportExportView);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const copyJsonBtn = Array.from(el.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
      b.textContent?.includes('Copiar JSON'),
    );
    expect(copyJsonBtn).toBeTruthy();

    copyJsonBtn!.click();
    await vi.waitFor(() => {
      expect(writeText).toHaveBeenCalledTimes(1);
    });

    expect(pipeline.presetsHydrated()).toBe(true);
    const exported = JSON.parse(writeText.mock.calls[0][0] as string) as {
      report_hash: string;
      similarity: {
        melodic: {
          decision: string;
          calibration: {
            n_negatives: number;
            calibration_valid: boolean;
            alpha_guaranteed: boolean;
          };
        };
      };
    };

    expect(exported.similarity.melodic.calibration.n_negatives).toBe(40);
    expect(exported.similarity.melodic.calibration.calibration_valid).toBe(true);
    expect(exported.similarity.melodic.calibration.alpha_guaranteed).toBe(true);
    expect(exported.similarity.melodic.decision).toBe('above_threshold');
    expect(exported.report_hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('disables saved report download button while download is in progress', async () => {
    const savedEntries = [
      { id: 'rep-1', title: 'Análise Um', generated_at: '2026-01-01T00:00:00Z' },
      { id: 'rep-2', title: 'Análise Dois', generated_at: '2026-01-02T00:00:00Z' },
    ];
    let resolveDownload!: (value: Response) => void;
    const downloadPromise = new Promise<Response>((resolve) => {
      resolveDownload = resolve;
    });

    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        new Response(JSON.stringify(savedEntries), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockReturnValueOnce(downloadPromise);
    vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:saved-report');
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);

    await TestBed.configureTestingModule({
      imports: [ReportExportView],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();

    const fixture = TestBed.createComponent(ReportExportView);
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.history()).toEqual(savedEntries);
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const getDownloadButtons = (): HTMLButtonElement[] =>
      Array.from(el.querySelectorAll<HTMLButtonElement>('button')).filter((btn) => {
        const text = btn.textContent?.trim() ?? '';
        return text === 'Baixar análise salva' || text === 'Baixando…';
      });

    const [firstBtn, secondBtn] = getDownloadButtons();
    expect(firstBtn).toBeTruthy();
    expect(secondBtn).toBeTruthy();
    expect(firstBtn.disabled).toBe(false);
    expect(firstBtn.classList.contains('disabled:opacity-50')).toBe(true);
    expect(firstBtn.classList.contains('disabled:cursor-not-allowed')).toBe(true);

    firstBtn.click();
    fixture.detectChanges();

    expect(firstBtn.disabled).toBe(true);
    expect(firstBtn.textContent?.trim()).toBe('Baixando…');
    expect(secondBtn.disabled).toBe(false);
    expect(secondBtn.textContent?.trim()).toBe('Baixar análise salva');
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(fetchSpy).toHaveBeenLastCalledWith('/api/reports/rep-1');

    firstBtn.click();
    fixture.detectChanges();
    expect(fetchSpy).toHaveBeenCalledTimes(2);

    resolveDownload(
      new Response(JSON.stringify({ id: 'rep-1' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    await vi.waitFor(() => {
      expect(fixture.componentInstance.store.downloadingId()).toBeNull();
    });
    fixture.detectChanges();

    expect(firstBtn.disabled).toBe(false);
    expect(firstBtn.textContent?.trim()).toBe('Baixar análise salva');
    expect(clickSpy).toHaveBeenCalledTimes(1);
    const statusBanner = el.querySelector<HTMLElement>('app-async-status-banner [role="status"]');
    expect(statusBanner?.textContent).toContain('Análise salva baixada.');
  });
});
