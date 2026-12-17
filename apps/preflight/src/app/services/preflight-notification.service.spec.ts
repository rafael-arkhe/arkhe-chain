import {LiveAnnouncer} from '@angular/cdk/a11y';
import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {PreflightNotificationService} from './preflight-notification.service';

describe('PreflightNotificationService', () => {
  let service: PreflightNotificationService;
  let announceSpy: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    announceSpy = vi.fn().mockResolvedValue(undefined);
    TestBed.configureTestingModule({
      providers: [{provide: LiveAnnouncer, useValue: {announce: announceSpy}}],
    });
    service = TestBed.inject(PreflightNotificationService);
  });

  afterEach(() => {
    service.clear();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('queues an assertive error toast and cancels its auto-dismiss timer on manual dismiss', () => {
    vi.useFakeTimers();
    const clearTimeoutSpy = vi.spyOn(globalThis, 'clearTimeout');

    const id = service.error('Falha ao conectar Phantom Wallet', 6000);

    expect(service.toasts().length).toBe(1);
    expect(service.toasts()[0].severity).toBe('error');
    expect(service.toasts()[0].message).toBe('Falha ao conectar Phantom Wallet');
    expect(announceSpy).toHaveBeenCalledWith('Falha ao conectar Phantom Wallet', 'assertive');

    service.dismiss(id);
    expect(clearTimeoutSpy).toHaveBeenCalledTimes(1);
    expect(service.toasts().length).toBe(0);

    // Advancing past the original timeout should not throw or re-trigger dismissal
    vi.advanceTimersByTime(6500);
    expect(service.toasts().length).toBe(0);
  });

  it('queues polite non-error toasts and auto-dismisses each independently', () => {
    vi.useFakeTimers();

    service.success('Ledger importado', 2000);
    service.warning('Cluster Devnet lento', 4000);

    expect(service.toasts().length).toBe(2);
    expect(announceSpy).toHaveBeenNthCalledWith(1, 'Ledger importado', 'polite');
    expect(announceSpy).toHaveBeenNthCalledWith(2, 'Cluster Devnet lento', 'polite');

    vi.advanceTimersByTime(2000);
    expect(service.toasts().length).toBe(1);
    expect(service.toasts()[0].severity).toBe('warning');

    vi.advanceTimersByTime(2000);
    expect(service.toasts().length).toBe(0);
  });

  it('persists default error toasts until manually dismissed and treats pause/resume as safe no-ops', () => {
    vi.useFakeTimers();

    const id = service.error('Falha crítica no ledger');

    expect(service.toasts().length).toBe(1);
    expect(service.toasts()[0].durationMs).toBe(0);
    expect(announceSpy).toHaveBeenCalledTimes(1);
    expect(announceSpy).toHaveBeenCalledWith('Falha crítica no ledger', 'assertive');

    service.pause(id);
    service.resume(id);
    vi.advanceTimersByTime(60_000);
    expect(service.toasts().length).toBe(1);

    service.dismiss(id);
    expect(service.toasts().length).toBe(0);

    // Resuming an already-dismissed toast is a safe no-op
    expect(() => service.resume(id)).not.toThrow();
    expect(service.toasts().length).toBe(0);
  });

  it('pauses and resumes a timed toast preserving remaining duration', () => {
    vi.useFakeTimers();

    const id = service.info('Exportando relatório', 3000);
    expect(service.toasts().length).toBe(1);

    vi.advanceTimersByTime(1200);
    service.pause(id);

    // Repeated pause is idempotent and keeps toast visible indefinitely while paused
    service.pause(id);
    vi.advanceTimersByTime(10_000);
    expect(service.toasts().length).toBe(1);

    service.resume(id);
    vi.advanceTimersByTime(1799);
    expect(service.toasts().length).toBe(1);

    vi.advanceTimersByTime(1);
    expect(service.toasts().length).toBe(0);
  });

  it('suspends and restores all timed toasts via pauseAll and resumeAll while keeping persistent errors', () => {
    vi.useFakeTimers();

    service.error('Erro persistente');
    service.success('Sucesso rápido', 2000);
    service.warning('Aviso médio', 4000);

    vi.advanceTimersByTime(1000);
    service.pauseAll();

    vi.advanceTimersByTime(10_000);
    expect(service.toasts().length).toBe(3);

    service.resumeAll();
    vi.advanceTimersByTime(1000);
    expect(service.toasts().map(toast => toast.severity)).toEqual(['error', 'warning']);

    vi.advanceTimersByTime(2000);
    expect(service.toasts().map(toast => toast.severity)).toEqual(['error']);
  });

  it('announces rapid back-to-back toasts without debounce coalescing loss', () => {
    service.info('Primeira mensagem');
    service.warning('Segunda mensagem');

    expect(announceSpy).toHaveBeenCalledTimes(2);
    expect(announceSpy).toHaveBeenNthCalledWith(1, 'Primeira mensagem', 'polite');
    expect(announceSpy).toHaveBeenNthCalledWith(2, 'Segunda mensagem', 'polite');
  });
});
