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

    const el = fixture.nativeElement as HTMLElement;
    const alertBanner = el.querySelector<HTMLElement>('[role="alert"]');
    expect(alertBanner).toBeTruthy();
    expect(alertBanner?.textContent).toContain('Histórico indisponível. Verifique o servidor.');

    const retryBtn = Array.from(alertBanner!.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
      b.textContent?.includes('Tentar novamente'),
    );
    expect(retryBtn).toBeTruthy();
    retryBtn!.click();

    await vi.waitFor(() => {
      expect(fixture.componentInstance.history()).toEqual(recoveredEntries);
    });
    fixture.detectChanges();

    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(fixture.componentInstance.statusState()?.tone).toBe('success');
    expect(el.querySelector('[role="alert"]')).toBeNull();
    expect(el.textContent).toContain('Recuperado do Servidor');
  });

  it('displays empty-state guidance when /api/reports returns an empty list', async () => {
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

    const fixture = TestBed.createComponent(ReportExportView);
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.statusState()?.tone).toBe('empty');
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const statusBanner = el.querySelector<HTMLElement>('[role="status"][data-status-tone="empty"]');
    expect(statusBanner).toBeTruthy();
    expect(statusBanner?.textContent).toContain('Nenhuma análise salva.');
    expect(statusBanner?.textContent).toContain('Salvar análise no servidor');
  });

  it('renders unexecuted preflight checks with neutral slate/amber cues and zero emerald styling', async () => {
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

    const fixture = TestBed.createComponent(ReportExportView);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const preflightCard = el.querySelector<HTMLElement>('[data-testid="preflight-verification-card"]');
    expect(preflightCard).toBeTruthy();
    expect(preflightCard?.getAttribute('data-preflight-state')).toBe('unexecuted');
    expect(preflightCard?.innerHTML).not.toContain('emerald');

    const statusBadge = preflightCard?.querySelector<HTMLElement>('[data-testid="preflight-status-badge"]');
    expect(statusBadge?.textContent?.trim()).toBe('VERIFICAÇÃO EXTERNA NÃO EXECUTADA');
    expect(statusBadge?.className).toContain('amber');

    const icon = preflightCard?.querySelector('mat-icon');
    expect(icon?.getAttribute('data-mat-icon-name')).toBe('schedule');

    const checkPills = Array.from(preflightCard!.querySelectorAll<HTMLElement>('[data-preflight-check]'));
    expect(checkPills.length).toBe(5);
    for (const pill of checkPills) {
      expect(pill.getAttribute('data-check-tone')).not.toBe('verified');
      expect(pill.className).not.toContain('emerald');
    }
  });
});
