import { EnvironmentInjector, createEnvironmentInjector } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { PipelineService } from './pipeline.service';
import { ReportExportStore, SavedReportEntry } from './report-export.store';

describe('ReportExportStore', () => {
  let store: ReportExportStore;
  let pipeline: PipelineService;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [ReportExportStore],
    });
    store = TestBed.inject(ReportExportStore);
    pipeline = TestBed.inject(PipelineService);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  it('loads saved history successfully and sets success statusState', async () => {
    const entries: SavedReportEntry[] = [
      { id: 'rep-1', title: 'Taj Mahal vs Da Ya Think', generated_at: '2026-01-01T00:00:00Z' },
    ];
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify(entries), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    await store.loadHistory();

    expect(store.loadingHistory()).toBe(false);
    expect(store.historyError()).toBe(false);
    expect(store.history()).toEqual(entries);
    expect(store.status()).toBe('Histórico atualizado.');
    expect(store.statusState()).toEqual({
      tone: 'success',
      message: 'Histórico atualizado.',
    });
  });

  it('sets empty statusState when /api/reports returns an empty list', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify([]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    await store.loadHistory();

    expect(store.history()).toEqual([]);
    expect(store.historyError()).toBe(false);
    expect(store.status()).toBe('Nenhuma análise salva.');
    expect(store.statusState()).toEqual({
      tone: 'empty',
      message: 'Nenhuma análise salva.',
    });
  });

  it('sets retryable error statusState when /api/reports fails and recovers on retry', async () => {
    const recovered: SavedReportEntry[] = [
      { id: 'rep-2', title: 'Recuperado', generated_at: '2026-02-01T12:00:00Z' },
    ];
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(new Response(null, { status: 500 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify(recovered), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      );

    await store.loadHistory();
    expect(store.loadingHistory()).toBe(false);
    expect(store.historyError()).toBe(true);
    expect(store.status()).toBe('Histórico indisponível. Verifique o servidor.');
    expect(store.statusState()).toEqual({
      tone: 'error',
      message: 'Histórico indisponível. Verifique o servidor.',
      retryable: true,
    });

    await store.loadHistory();
    expect(store.historyError()).toBe(false);
    expect(store.history()).toEqual(recovered);
    expect(store.statusState()?.tone).toBe('success');
  });

  it('computes SHA-256 exportHash on saveReport, reloads history, and clears hash on preset switch', async () => {
    const savedList: SavedReportEntry[] = [
      { id: 'proto-42', title: 'Taj Mahal vs Da Ya Think', generated_at: '2026-01-01T00:00:00Z' },
    ];
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ id: 'proto-42' }), {
          status: 201,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify(savedList), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      );

    await store.saveReport();

    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(fetchSpy.mock.calls[0][0]).toBe('/api/reports');
    expect(fetchSpy.mock.calls[0][1]?.method).toBe('POST');
    expect(store.busy()).toBe(false);
    expect(store.historyError()).toBe(false);
    expect(store.exportHash()).toMatch(/^[0-9a-f]{64}$/);
    expect(store.status()).toBe('Análise salva. Protocolo: proto-42');
    expect(store.statusState()).toEqual({
      tone: 'success',
      message: 'Análise salva. Protocolo: proto-42',
    });

    const otherPreset = pipeline.presetCatalog.find((p) => p.id !== pipeline.activePresetId());
    expect(otherPreset).toBeDefined();
    await pipeline.selectPreset(otherPreset!.id);
    expect(store.exportHash()).toBe('');
  });

  it('sends X-Arkhe-CSRF header from arkhe-csrf-token meta tag on saveReport', async () => {
    const token = 'a'.repeat(64);
    const meta = document.createElement('meta');
    meta.setAttribute('name', 'arkhe-csrf-token');
    meta.setAttribute('content', token);
    document.head.appendChild(meta);

    try {
      const fetchSpy = vi
        .spyOn(globalThis, 'fetch')
        .mockResolvedValueOnce(
          new Response(JSON.stringify({ id: 'proto-csrf' }), {
            status: 201,
            headers: { 'Content-Type': 'application/json' },
          }),
        )
        .mockResolvedValueOnce(
          new Response(JSON.stringify([]), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
        );

      await store.saveReport();

      expect(fetchSpy.mock.calls[0][0]).toBe('/api/reports');
      expect(fetchSpy.mock.calls[0][1]?.credentials).toBe('same-origin');
      expect(fetchSpy.mock.calls[0][1]?.headers).toEqual({
        'Content-Type': 'application/json',
        'X-Arkhe-CSRF': token,
      });
    } finally {
      meta.remove();
    }
  });

  it('ignores concurrent saveReport calls while busy and handles save failure', async () => {
    let resolvePost!: (value: Response) => void;
    const postPromise = new Promise<Response>((resolve) => {
      resolvePost = resolve;
    });
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockReturnValueOnce(postPromise);

    const first = store.saveReport();
    const second = store.saveReport();
    expect(store.busy()).toBe(true);
    await second;
    await vi.waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledTimes(1);
    });

    resolvePost(new Response(null, { status: 503 }));
    await first;

    expect(store.busy()).toBe(false);
    expect(store.historyError()).toBe(true);
    expect(store.status()).toBe('Não foi possível salvar a análise. Tente novamente.');
    expect(store.statusState()).toEqual({
      tone: 'error',
      message: 'Não foi possível salvar a análise. Tente novamente.',
      retryable: true,
    });
  });

  it('copies JSON with computed report_hash and handles clipboard errors', async () => {
    vi.useFakeTimers();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    await store.copyJson();

    expect(writeText).toHaveBeenCalledTimes(1);
    const parsed = JSON.parse(writeText.mock.calls[0][0] as string) as { report_hash: string };
    expect(parsed.report_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(store.exportHash()).toBe(parsed.report_hash);
    expect(store.copied()).toBe(true);

    vi.advanceTimersByTime(2000);
    expect(store.copied()).toBe(false);

    writeText.mockRejectedValueOnce(new Error('denied'));
    await store.copyJson();
    expect(store.historyError()).toBe(true);
    expect(store.status()).toBe('Não foi possível copiar. Use o download.');
    expect(store.statusState()?.tone).toBe('error');
  });

  it('cancels previous copy timer on consecutive clicks and resets copied on subsequent error', async () => {
    vi.useFakeTimers();
    const clearTimeoutSpy = vi.spyOn(globalThis, 'clearTimeout');
    const writeText = vi
      .fn()
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(undefined)
      .mockRejectedValueOnce(new Error('denied'));
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    await store.copyJson();
    expect(store.copied()).toBe(true);

    vi.advanceTimersByTime(1500);
    expect(store.copied()).toBe(true);

    await store.copyJson();
    expect(store.copied()).toBe(true);
    expect(clearTimeoutSpy).toHaveBeenCalledTimes(1);

    vi.advanceTimersByTime(1000);
    expect(store.copied()).toBe(true);

    await store.copyJson();
    expect(store.copied()).toBe(false);
    expect(store.historyError()).toBe(true);
    expect(clearTimeoutSpy).toHaveBeenCalledTimes(2);

    vi.advanceTimersByTime(2000);
    expect(store.copied()).toBe(false);
  });

  it('cancels pending copy timer when DestroyRef triggers onDestroy before 2000ms', async () => {
    vi.useFakeTimers();
    const clearTimeoutSpy = vi.spyOn(globalThis, 'clearTimeout');
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    const childInjector = createEnvironmentInjector(
      [ReportExportStore],
      TestBed.inject(EnvironmentInjector),
    );
    const scopedStore = childInjector.get(ReportExportStore);

    await scopedStore.copyJson();
    expect(scopedStore.copied()).toBe(true);

    vi.advanceTimersByTime(500);
    childInjector.destroy();
    expect(clearTimeoutSpy).toHaveBeenCalledTimes(1);

    vi.advanceTimersByTime(2000);
    expect(scopedStore.copied()).toBe(true);
  });

  it('guards against missing navigator.clipboard.writeText and resets copied to false', async () => {
    vi.useFakeTimers();
    const clearTimeoutSpy = vi.spyOn(globalThis, 'clearTimeout');
    const writeText = vi.fn().mockResolvedValueOnce(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    await store.copyJson();
    expect(store.copied()).toBe(true);

    Object.defineProperty(navigator, 'clipboard', {
      value: undefined,
      configurable: true,
    });

    await store.copyJson();
    expect(store.copied()).toBe(false);
    expect(store.historyError()).toBe(true);
    expect(store.status()).toBe('Não foi possível copiar. Use o download.');
    expect(store.statusState()?.tone).toBe('error');
    expect(clearTimeoutSpy).toHaveBeenCalledTimes(1);
  });

  it('downloads JSON and handles downloadJson failure', async () => {
    const createUrlSpy = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:test-report');
    const revokeUrlSpy = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);

    await store.downloadJson();
    expect(createUrlSpy).toHaveBeenCalledTimes(1);
    expect(clickSpy).toHaveBeenCalledTimes(1);
    expect(store.historyError()).toBe(false);
    expect(store.exportHash()).toMatch(/^[0-9a-f]{64}$/);

    createUrlSpy.mockImplementationOnce(() => {
      throw new Error('blob error');
    });
    await store.downloadJson();
    expect(store.historyError()).toBe(true);
    expect(store.status()).toBe('Não foi possível gerar a exportação.');
    expect(revokeUrlSpy).not.toThrow();
  });

  it('downloads a saved report by ID and handles HTTP errors', async () => {
    vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:saved-report');
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ id: 'rep/1' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(new Response(null, { status: 404 }));

    await store.downloadSaved('rep/1');
    expect(fetchSpy).toHaveBeenCalledWith('/api/reports/rep%2F1');
    expect(clickSpy).toHaveBeenCalledTimes(1);
    expect(store.historyError()).toBe(false);

    await store.downloadSaved('missing');
    expect(store.historyError()).toBe(true);
    expect(store.status()).toBe('Não foi possível recuperar a análise salva.');
    expect(store.statusState()?.tone).toBe('error');
  });

  it('prevents concurrent downloads and validates JSON Content-Type in downloadSaved', async () => {
    vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:saved-report');
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);

    let resolveFetch!: (value: Response) => void;
    const pendingResponse = new Promise<Response>((resolve) => {
      resolveFetch = resolve;
    });
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockReturnValueOnce(pendingResponse)
      .mockResolvedValueOnce(
        new Response('<html>not json</html>', {
          status: 200,
          headers: { 'Content-Type': 'text/html; charset=utf-8' },
        }),
      );

    const first = store.downloadSaved('rep-1');
    const second = store.downloadSaved('rep-1');

    expect(store.downloadingId()).toBe('rep-1');
    expect(store.statusState()).toEqual({
      tone: 'loading',
      message: 'Baixando análise salva…',
    });

    await second;
    expect(fetchSpy).toHaveBeenCalledTimes(1);

    resolveFetch(
      new Response(JSON.stringify({ id: 'rep-1' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json; charset=utf-8' },
      }),
    );
    await first;

    expect(store.downloadingId()).toBeNull();
    expect(clickSpy).toHaveBeenCalledTimes(1);
    expect(store.historyError()).toBe(false);
    expect(store.status()).toBe('Análise salva baixada.');
    expect(store.statusState()).toEqual({
      tone: 'success',
      message: 'Análise salva baixada.',
    });

    await store.downloadSaved('rep-html');
    expect(fetchSpy).toHaveBeenCalledTimes(2);
    expect(clickSpy).toHaveBeenCalledTimes(1);
    expect(store.downloadingId()).toBeNull();
    expect(store.historyError()).toBe(true);
    expect(store.status()).toBe('Não foi possível recuperar a análise salva.');
    expect(store.statusState()).toEqual({
      tone: 'error',
      message: 'Não foi possível recuperar a análise salva.',
    });
  });

  it('computes identical browser SHA-256 exportHash for NFD and NFC report titles (F0.1/F0.2)', async () => {
    const baseReport = pipeline.generatedReport();
    const fixedTimestamp = '2026-04-01T12:00:00.000Z';
    const nfdTitle = 'Canc\u0327a\u0303o de Cafe\u0301';
    const nfcTitle = 'Can\u00e7\u00e3o de Caf\u00e9';
    expect(nfdTitle).not.toBe(nfcTitle);
    expect(nfdTitle.normalize('NFC')).toBe(nfcTitle);

    const nfdReport = {
      ...baseReport,
      generated_at: fixedTimestamp,
      target_a: { ...baseReport.target_a, title: nfdTitle },
    };
    const nfcReport = {
      ...baseReport,
      generated_at: fixedTimestamp,
      target_a: { ...baseReport.target_a, title: nfcTitle },
    };

    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });
    vi.spyOn(pipeline, 'ensureAllPresetsLoaded').mockResolvedValue(undefined);

    const generatedReportSpy = vi.spyOn(pipeline, 'generatedReport');
    generatedReportSpy.mockReturnValue(nfdReport);
    await store.copyJson();
    const nfdHash = store.exportHash();

    generatedReportSpy.mockReturnValue(nfcReport);
    await store.copyJson();
    const nfcHash = store.exportHash();

    expect(nfdHash).toMatch(/^[0-9a-f]{64}$/);
    expect(nfdHash).toBe(nfcHash);
  });
});
