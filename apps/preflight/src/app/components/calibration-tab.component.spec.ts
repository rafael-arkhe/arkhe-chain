import {LiveAnnouncer} from '@angular/cdk/a11y';
import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {CalibrationTabComponent} from './calibration-tab.component';

describe('CalibrationTabComponent', () => {
  let announceSpy: ReturnType<typeof vi.fn>;

  beforeEach(async () => {
    announceSpy = vi.fn().mockResolvedValue(undefined);
    await TestBed.configureTestingModule({
      imports: [CalibrationTabComponent],
      providers: [
        providePreflightIcons(),
        {provide: LiveAnnouncer, useValue: {announce: announceSpy}},
      ],
    }).compileComponents();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('renders Clopper-Pearson upper bound and emits trial/failure updates', () => {
    vi.useFakeTimers();
    const fixture = TestBed.createComponent(CalibrationTabComponent);
    fixture.componentRef.setInput('cpTrials', 100);
    fixture.componentRef.setInput('cpFailures', 1);
    fixture.componentRef.setInput('cpUpperComputed', {
      upper: 0.0465,
      percentage: '4.650',
      passesGate: true,
    });
    fixture.detectChanges();

    const trialsSpy = vi.fn();
    const failuresSpy = vi.fn();
    fixture.componentInstance.trialsChange.subscribe(trialsSpy);
    fixture.componentInstance.failuresChange.subscribe(failuresSpy);

    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('4.650%');
    expect(el.textContent).toContain('Aprova Portão');

    const statusBox = el.querySelector('[role="status"][aria-live="polite"]');
    expect(statusBox).toBeTruthy();
    expect(statusBox?.textContent).toContain('Aprova Portão');

    const trialsInput = el.querySelector('#cp-trials-input') as HTMLInputElement;
    expect(trialsInput.closest('arkhe-form-field')).toBeTruthy();
    expect(trialsInput.classList.contains('arkhe-form-control')).toBe(true);
    expect(trialsInput.type).toBe('number');
    trialsInput.value = '200';
    trialsInput.dispatchEvent(new Event('input'));
    expect(trialsSpy).toHaveBeenCalledWith('200');

    const failuresInput = el.querySelector('#cp-failures-input') as HTMLInputElement;
    expect(failuresInput.closest('arkhe-form-field')).toBeTruthy();
    expect(failuresInput.classList.contains('arkhe-form-control')).toBe(true);
    expect(failuresInput.type).toBe('number');
    failuresInput.value = '3';
    failuresInput.dispatchEvent(new Event('input'));
    expect(failuresSpy).toHaveBeenCalledWith('3');

    const statusRegion = el.querySelector('arkhe-status-region [role="status"]');
    expect(statusRegion?.getAttribute('aria-live')).toBe('polite');
    expect(statusRegion?.textContent).toContain('Aprova Portão');

    fixture.componentRef.setInput('cpFailures', 10);
    fixture.componentRef.setInput('cpUpperComputed', {
      upper: 0.16,
      percentage: '16.000',
      passesGate: false,
    });
    fixture.detectChanges();
    expect(announceSpy).toHaveBeenCalledWith(
      expect.stringContaining('Rejeita Portão'),
      'polite'
    );
  });
});
