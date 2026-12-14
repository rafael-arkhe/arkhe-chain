import {LiveAnnouncer} from '@angular/cdk/a11y';
import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {PreflightStatusAnnouncerService} from './preflight-status-announcer.service';

describe('PreflightStatusAnnouncerService', () => {
  let announceSpy: ReturnType<typeof vi.fn>;
  let service: PreflightStatusAnnouncerService;

  beforeEach(() => {
    announceSpy = vi.fn().mockResolvedValue(undefined);
    TestBed.configureTestingModule({
      providers: [
        PreflightStatusAnnouncerService,
        {
          provide: LiveAnnouncer,
          useValue: {announce: announceSpy},
        },
      ],
    });
    service = TestBed.inject(PreflightStatusAnnouncerService);
  });

  afterEach(() => {
    vi.useRealTimers();
    TestBed.resetTestingModule();
  });

  it('announces polite and assertive messages via Angular CDK LiveAnnouncer', () => {
    service.announcePolite('  Verificação concluída  ');
    expect(announceSpy).toHaveBeenCalledWith('Verificação concluída', 'polite');

    service.announceAssertive('Ancoragem falhou');
    expect(announceSpy).toHaveBeenCalledWith('Ancoragem falhou', 'assertive');

    announceSpy.mockClear();
    service.announcePolite('   ');
    expect(announceSpy).not.toHaveBeenCalled();
  });

  it('debounces rapid announcements by 300ms per key', () => {
    vi.useFakeTimers();

    service.announceDebounced('matrix-filter', 'Exibindo 10 verificações.', 300);
    vi.advanceTimersByTime(150);
    service.announceDebounced('matrix-filter', 'Exibindo 2 verificações.', 300);
    vi.advanceTimersByTime(299);
    expect(announceSpy).not.toHaveBeenCalled();

    vi.advanceTimersByTime(1);
    expect(announceSpy).toHaveBeenCalledTimes(1);
    expect(announceSpy).toHaveBeenCalledWith('Exibindo 2 verificações.', 'polite');
  });
});
