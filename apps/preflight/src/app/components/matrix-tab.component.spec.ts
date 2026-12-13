import {LiveAnnouncer} from '@angular/cdk/a11y';
import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {PreflightCheck, PreflightVerificationReport} from '../models/arkhe.types';
import {MatrixTabComponent} from './matrix-tab.component';

describe('MatrixTabComponent', () => {
  let announceSpy: ReturnType<typeof vi.fn>;
  const sampleCheck: PreflightCheck = {
    id: 'I5',
    name: 'Validade On-Chain',
    result: 'FAIL',
    detail: 'Transação não encontrada no RPC.',
    severity: 'hard',
    category: 'solana',
  };

  const sampleReport: PreflightVerificationReport = {
    timestamp: '2026-10-11T12:00:00Z',
    mode: 'release',
    trustPolicy: 'signer_trusted',
    overallStatus: 'FAIL',
    isReleaseGrade: false,
    checks: [sampleCheck],
    hardFailures: [sampleCheck],
    releaseIssues: [],
    executionTimeMs: 3.1,
    selftestPassed: true,
  };

  beforeEach(async () => {
    announceSpy = vi.fn().mockResolvedValue(undefined);
    await TestBed.configureTestingModule({
      imports: [MatrixTabComponent],
      providers: [
        providePreflightIcons(),
        {provide: LiveAnnouncer, useValue: {announce: announceSpy}},
      ],
    }).compileComponents();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('renders filter controls, check rows, and reactive check modal metadata', () => {
    const fixture = TestBed.createComponent(MatrixTabComponent);
    fixture.componentRef.setInput('verificationReport', sampleReport);
    fixture.componentRef.setInput('filteredChecks', [sampleCheck]);
    fixture.componentRef.setInput('matrixFilter', 'all');
    fixture.componentRef.setInput('matrixSearchQuery', '');
    fixture.componentRef.setInput('passCount', 0);
    fixture.componentRef.setInput('failCount', 1);
    fixture.componentRef.setInput('warnCount', 0);
    fixture.componentRef.setInput('selectedCheck', sampleCheck);
    fixture.componentRef.setInput('appVersion', '24');
    fixture.componentRef.setInput('releaseDate', '1 nov 2026');
    fixture.detectChanges();

    const filterSpy = vi.fn();
    const searchSpy = vi.fn();
    const closeSpy = vi.fn();
    fixture.componentInstance.matrixFilterChange.subscribe(filterSpy);
    fixture.componentInstance.matrixSearchQueryChange.subscribe(searchSpy);
    fixture.componentInstance.closeCheck.subscribe(closeSpy);

    const el = fixture.nativeElement as HTMLElement;
    const dialog = el.querySelector('[role="dialog"]');
    expect(dialog).toBeTruthy();
    expect(dialog?.textContent).toContain('Especificação Arkhe Preflight v24 (1 nov 2026)');
    expect(dialog?.textContent).toContain('arkhe_preflight_v24.py');

    const searchInput = el.querySelector('#matrix-search-input') as HTMLInputElement;
    expect(searchInput.classList.contains('preflight-input-border')).toBe(true);
    searchInput.value = 'I5';
    searchInput.dispatchEvent(new Event('input'));
    expect(searchSpy).toHaveBeenCalledWith('I5');

    const allButtons = Array.from(el.querySelectorAll('button'));
    const allFilterBtn = allButtons.find(b => b.textContent?.includes('Todos (1)'));
    const failFilterBtn = allButtons.find(b => b.textContent?.includes('Falhas (1)'));
    const passFilterBtn = allButtons.find(b => b.textContent?.includes('Aprovados (0)'));
    const warnFilterBtn = allButtons.find(b => b.textContent?.includes('Avisos (0)'));

    expect(allFilterBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(failFilterBtn?.getAttribute('aria-pressed')).toBe('false');
    expect(passFilterBtn?.getAttribute('aria-pressed')).toBe('false');
    expect(warnFilterBtn?.getAttribute('aria-pressed')).toBe('false');

    // Verify high-contrast classes when pass and warn chips are active
    fixture.componentRef.setInput('matrixFilter', 'pass');
    fixture.detectChanges();
    expect(passFilterBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(passFilterBtn?.classList.contains('bg-emerald-500')).toBe(true);
    expect(passFilterBtn?.classList.contains('text-slate-950')).toBe(true);

    fixture.componentRef.setInput('matrixFilter', 'warn');
    fixture.detectChanges();
    expect(warnFilterBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(warnFilterBtn?.classList.contains('bg-amber-500')).toBe(true);
    expect(warnFilterBtn?.classList.contains('text-slate-950')).toBe(true);

    // Persistent status live region
    const liveStatus = el.querySelector('[data-testid="matrix-filter-status"]');
    expect(liveStatus?.getAttribute('role')).toBe('status');
    expect(liveStatus?.getAttribute('aria-live')).toBe('polite');
    expect(liveStatus?.textContent).toContain('Exibindo 1 de 1 verificações');

    failFilterBtn!.click();
    expect(filterSpy).toHaveBeenCalledWith('fail');

    const closeBtn = dialog?.querySelector('button[aria-label="Fechar detalhes da verificação"]') as HTMLButtonElement;
    closeBtn.click();
    expect(closeSpy).toHaveBeenCalledTimes(1);
  });

  it('announces filtered check count updates with 300ms debounce via LiveAnnouncer', () => {
    vi.useFakeTimers();
    const fixture = TestBed.createComponent(MatrixTabComponent);
    fixture.componentRef.setInput('verificationReport', sampleReport);
    fixture.componentRef.setInput('filteredChecks', [sampleCheck]);
    fixture.componentRef.setInput('matrixFilter', 'all');
    fixture.componentRef.setInput('matrixSearchQuery', '');
    fixture.componentRef.setInput('passCount', 0);
    fixture.componentRef.setInput('failCount', 1);
    fixture.componentRef.setInput('warnCount', 0);
    fixture.componentRef.setInput('selectedCheck', null);
    fixture.componentRef.setInput('appVersion', '24');
    fixture.componentRef.setInput('releaseDate', '1 nov 2026');
    fixture.detectChanges();

    fixture.componentRef.setInput('matrixSearchQuery', 'I5');
    fixture.detectChanges();
    vi.advanceTimersByTime(299);
    expect(announceSpy).not.toHaveBeenCalled();

    vi.advanceTimersByTime(1);
    expect(announceSpy).toHaveBeenCalledWith(
      expect.stringContaining('Exibindo 1 de 1 verificações'),
      'polite'
    );
  });
});
