import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {CalibrationTabComponent} from './calibration-tab.component';

describe('CalibrationTabComponent', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [CalibrationTabComponent],
      providers: [providePreflightIcons()],
    }).compileComponents();
  });

  it('renders Clopper-Pearson upper bound and emits trial/failure updates', () => {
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

    const trialsInput = el.querySelector('#cp-trials-input') as HTMLInputElement;
    trialsInput.value = '200';
    trialsInput.dispatchEvent(new Event('input'));
    expect(trialsSpy).toHaveBeenCalledWith('200');

    const failuresInput = el.querySelector('#cp-failures-input') as HTMLInputElement;
    failuresInput.value = '3';
    failuresInput.dispatchEvent(new Event('input'));
    expect(failuresSpy).toHaveBeenCalledWith('3');

    expect(trialsInput.className).toContain('border-slate-500');
    expect(failuresInput.className).toContain('border-slate-500');
    const statusBox = el.querySelector('[role="status"][aria-live="polite"]');
    expect(statusBox?.textContent).toContain('4.650%');
  });
});
