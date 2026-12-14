import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {buildSampleScenarios} from '../services/sample-ledgers';
import {MmrTabComponent} from './mmr-tab.component';

describe('MmrTabComponent', () => {
  const scenario = buildSampleScenarios()[0];

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [MmrTabComponent],
      providers: [providePreflightIcons()],
    }).compileComponents();
  });

  it('renders accessible MMR SVG diagram and emits leaf count/index changes', () => {
    const fixture = TestBed.createComponent(MmrTabComponent);
    fixture.componentRef.setInput('calcLeafCount', 7);
    fixture.componentRef.setInput('calcLeafIndex', 2);
    fixture.componentRef.setInput('calcMountainResult', {
      valid: true,
      peakIndex: 0,
      localIdx: 2,
      height: 2,
      directions: ['R', 'L'],
      expHeights: [2, 1, 0],
      error: null,
    });
    fixture.componentRef.setInput('mmrSvgVisual', {
      nodes: [
        {id: 'leaf-2', label: 'L2', x: 80, y: 240, height: 0, isPeak: false, isInPath: true, isTargetLeaf: true},
      ],
      edges: [],
      width: 760,
      height: 320,
    });
    fixture.componentRef.setInput('currentLedger', scenario.ledger);
    fixture.detectChanges();

    const countSpy = vi.fn();
    const indexSpy = vi.fn();
    fixture.componentInstance.leafCountChange.subscribe(countSpy);
    fixture.componentInstance.leafIndexChange.subscribe(indexSpy);

    const el = fixture.nativeElement as HTMLElement;
    const svg = el.querySelector('svg[role="img"]');
    expect(svg).toBeTruthy();
    expect(svg?.getAttribute('aria-labelledby')).toBe('mmr-tree-svg-title');
    expect(el.textContent).toContain('Pico 0');
    expect(el.textContent).toContain('[R, L]');

    const countInput = el.querySelector('#leaf-count-top') as HTMLInputElement;
    expect(countInput.closest('arkhe-form-field')).toBeTruthy();
    expect(countInput.classList.contains('arkhe-form-control')).toBe(true);
    expect(countInput.type).toBe('number');
    expect(countInput.min).toBe('1');
    countInput.value = '11';
    countInput.dispatchEvent(new Event('input'));
    expect(countSpy).toHaveBeenCalledWith('11');

    const indexInput = el.querySelector('#leaf-index-top') as HTMLInputElement;
    expect(indexInput.closest('arkhe-form-field')).toBeTruthy();
    expect(indexInput.classList.contains('arkhe-form-control')).toBe(true);
    expect(indexInput.type).toBe('number');
    expect(indexInput.min).toBe('0');
    indexInput.value = '4';
    indexInput.dispatchEvent(new Event('input'));
    expect(indexSpy).toHaveBeenCalledWith('4');
  });
});
