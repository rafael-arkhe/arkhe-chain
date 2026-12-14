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

  it('handles /api/reports failure on mount with the fallback status message', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(null, { status: 500 }));

    await TestBed.configureTestingModule({
      imports: [ReportExportView],
    }).compileComponents();

    const fixture = TestBed.createComponent(ReportExportView);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    expect(fixture.componentInstance.history()).toEqual([]);
    expect(fixture.componentInstance.status()).toBe('Histórico indisponível. Verifique o servidor.');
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
    expect(preflightCli).not.toContain('1972');
  });
});
