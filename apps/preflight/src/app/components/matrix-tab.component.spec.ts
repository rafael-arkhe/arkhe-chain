import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {PreflightCheck, PreflightVerificationReport} from '../models/arkhe.types';
import {MatrixTabComponent} from './matrix-tab.component';

describe('MatrixTabComponent', () => {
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
    await TestBed.configureTestingModule({
      imports: [MatrixTabComponent],
      providers: [providePreflightIcons()],
    }).compileComponents();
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
    searchInput.value = 'I5';
    searchInput.dispatchEvent(new Event('input'));
    expect(searchSpy).toHaveBeenCalledWith('I5');

    const failFilterBtn = Array.from(el.querySelectorAll('button')).find(b =>
      b.textContent?.includes('Falhas (1)')
    );
    failFilterBtn!.click();
    expect(filterSpy).toHaveBeenCalledWith('fail');

    const closeBtn = dialog?.querySelector('button[aria-label="Fechar detalhes da verificação"]') as HTMLButtonElement;
    closeBtn.click();
    expect(closeSpy).toHaveBeenCalledTimes(1);

    // Contrast, aria-pressed, and persistent live region checks
    expect(searchInput.className).toContain('border-slate-500');
    const allFilterBtn = Array.from(el.querySelectorAll('button')).find(b => b.textContent?.includes('Todos (1)'));
    expect(allFilterBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(failFilterBtn?.getAttribute('aria-pressed')).toBe('false');

    fixture.componentRef.setInput('matrixFilter', 'pass');
    fixture.detectChanges();
    const passFilterBtn = Array.from(el.querySelectorAll('button')).find(b => b.textContent?.includes('Aprovados (0)'));
    expect(passFilterBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(passFilterBtn?.classList.contains('bg-emerald-500')).toBe(true);
    expect(passFilterBtn?.classList.contains('text-slate-950')).toBe(true);

    fixture.componentRef.setInput('matrixFilter', 'warn');
    fixture.detectChanges();
    const warnFilterBtn = Array.from(el.querySelectorAll('button')).find(b => b.textContent?.includes('Avisos (0)'));
    expect(warnFilterBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(warnFilterBtn?.classList.contains('bg-amber-500')).toBe(true);
    expect(warnFilterBtn?.classList.contains('text-slate-950')).toBe(true);

    const statusRegion = el.querySelector('[role="status"][aria-live="polite"]');
    expect(statusRegion?.textContent).toContain('Exibindo 1 de 1 verificações');
  });
});
