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
});
