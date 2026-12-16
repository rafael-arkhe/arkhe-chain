import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { ReportExportView } from './report-export-view';
import { PipelineService } from '../services/pipeline.service';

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

    const secondPreset = pipeline.presets().find((p) => p.id !== pipeline.activePresetId());
    expect(secondPreset).toBeDefined();
    pipeline.selectPreset(secondPreset!.id);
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
    }).compileComponents();

    const fixture = TestBed.createComponent(ReportExportView);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    expect(fixture.componentInstance.history()).toEqual([]);
    expect(fixture.componentInstance.status()).toBe('Histórico indisponível. Verifique o servidor.');
    expect(fixture.componentInstance.historyError()).toBe(true);

    const el = fixture.nativeElement as HTMLElement;
    const alertEl = el.querySelector<HTMLElement>('app-async-status-banner [role="alert"]');
    expect(alertEl).toBeTruthy();
    expect(alertEl?.textContent).toContain('Histórico indisponível. Verifique o servidor.');
    expect(el.querySelector('[data-testid="report-history-empty"]')).toBeNull();

    const retryBtn = Array.from(alertEl?.querySelectorAll('button') ?? []).find((b) =>
      b.textContent?.includes('Tentar novamente'),
    );
    expect(retryBtn).toBeTruthy();
    retryBtn!.click();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.history()).toEqual(recoveredEntries);
    });
    fixture.detectChanges();

    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(fixture.componentInstance.historyError()).toBe(false);
    expect(fixture.componentInstance.status()).toBe('Histórico atualizado.');
    expect(el.textContent).toContain('Recuperado do Servidor');
    expect(el.querySelector('app-async-status-banner [role="alert"]')).toBeNull();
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
});
