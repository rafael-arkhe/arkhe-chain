import {LiveAnnouncer} from '@angular/cdk/a11y';
import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {PreflightCheck, PreflightVerificationReport} from '../models/arkhe.types';
import {AudioComparativeMetricsView} from '../models/tab-views.types';
import {ReportExportService} from '../services/report-export.service';
import {buildSampleScenarios} from '../services/sample-ledgers';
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
    expect(searchInput.closest('arkhe-form-field')).toBeTruthy();
    expect(searchInput.classList.contains('arkhe-form-control')).toBe(true);
    searchInput.value = 'I5';
    searchInput.dispatchEvent(new Event('input'));
    expect(searchSpy).toHaveBeenCalledWith('I5');

    const allButtons = Array.from(el.querySelectorAll('button'));
    const allFilterBtn = allButtons.find(b => b.textContent?.includes('Todos (1)'));
    const failFilterBtn = allButtons.find(b => b.textContent?.includes('Falhas (1)'));
    const passFilterBtn = allButtons.find(b => b.textContent?.includes('Aprovados (0)'));
    const warnFilterBtn = allButtons.find(b => b.textContent?.includes('Avisos (0)'));

    expect(allFilterBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(allFilterBtn?.classList.contains('arkhe-chip-active-brand')).toBe(true);
    expect(failFilterBtn?.getAttribute('aria-pressed')).toBe('false');
    expect(passFilterBtn?.getAttribute('aria-pressed')).toBe('false');
    expect(warnFilterBtn?.getAttribute('aria-pressed')).toBe('false');

    // Verify high-contrast classes when pass and warn chips are active
    fixture.componentRef.setInput('matrixFilter', 'pass');
    fixture.detectChanges();
    expect(passFilterBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(passFilterBtn?.classList.contains('arkhe-chip-active-pass')).toBe(true);

    fixture.componentRef.setInput('matrixFilter', 'warn');
    fixture.detectChanges();
    expect(warnFilterBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(warnFilterBtn?.classList.contains('arkhe-chip-active-warn')).toBe(true);

    fixture.componentRef.setInput('matrixFilter', 'fail');
    fixture.detectChanges();
    expect(failFilterBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(failFilterBtn?.classList.contains('arkhe-chip-active-fail')).toBe(true);

    const countStatus = el.querySelector('arkhe-status-region [role="status"]');
    expect(countStatus?.getAttribute('aria-live')).toBe('polite');
    expect(countStatus?.textContent).toContain('Exibindo 1 de 1 verificações');

    failFilterBtn!.click();
    expect(filterSpy).toHaveBeenCalledWith('fail');

    const closeBtn = dialog?.querySelector('button[aria-label="Fechar detalhes da verificação"]') as HTMLButtonElement;
    closeBtn.click();
    expect(closeSpy).toHaveBeenCalledTimes(1);
  });

  it('announces filtered check count updates via LiveAnnouncer', () => {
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

    fixture.componentRef.setInput('filteredChecks', []);
    fixture.detectChanges();
    expect(announceSpy).toHaveBeenCalledWith(
      expect.stringContaining('Exibindo 0 de 1 verificações'),
      'polite'
    );
  });

  it('emits JSON, CSV, and Print Report events from matrix header controls and disables them when report is null', () => {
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

    const jsonSpy = vi.fn();
    const csvSpy = vi.fn();
    const printSpy = vi.fn();
    fixture.componentInstance.exportReportJson.subscribe(jsonSpy);
    fixture.componentInstance.exportReportCsv.subscribe(csvSpy);
    fixture.componentInstance.printReport.subscribe(printSpy);

    const el = fixture.nativeElement as HTMLElement;
    const jsonBtn = el.querySelector('[data-testid="matrix-export-report-json-btn"]') as HTMLButtonElement;
    const csvBtn = el.querySelector('[data-testid="matrix-export-report-csv-btn"]') as HTMLButtonElement;
    const printBtn = el.querySelector('[data-testid="matrix-print-report"]') as HTMLButtonElement;
    expect(jsonBtn).toBeTruthy();
    expect(csvBtn).toBeTruthy();
    expect(printBtn).toBeTruthy();
    expect(jsonBtn.textContent?.trim()).toBe('Relatório JSON');
    expect(csvBtn.textContent?.trim()).toBe('Relatório CSV');
    expect(jsonBtn.getAttribute('aria-label')).toBe('Relatório JSON: exportar verificação');
    expect(csvBtn.getAttribute('aria-label')).toBe('Relatório CSV: exportar verificação');
    expect(jsonBtn.getAttribute('aria-label')?.startsWith('Relatório JSON')).toBe(true);
    expect(csvBtn.getAttribute('aria-label')?.startsWith('Relatório CSV')).toBe(true);
    expect(jsonBtn.disabled).toBe(false);
    expect(csvBtn.disabled).toBe(false);
    expect(printBtn.disabled).toBe(false);

    jsonBtn.click();
    csvBtn.click();
    printBtn.click();

    expect(jsonSpy).toHaveBeenCalledTimes(1);
    expect(csvSpy).toHaveBeenCalledTimes(1);
    expect(printSpy).toHaveBeenCalledTimes(1);

    fixture.componentRef.setInput('verificationReport', null);
    fixture.detectChanges();
    expect(jsonBtn.disabled).toBe(true);
    expect(csvBtn.disabled).toBe(true);
    expect(printBtn.disabled).toBe(true);
  });

  it('exports PreflightVerificationReport as JSON, RFC 4180 formula-safe CSV, and printable HTML via ReportExportService', () => {
    const exporter = TestBed.inject(ReportExportService);
    const scenario = buildSampleScenarios()[0];
    const audioMetrics: AudioComparativeMetricsView = {
      source: 'browser_dsp',
      badgeLabel: 'DSP Local (Navegador)',
      methodNote: 'Aproximação PCM local (16 kHz mono).',
      cards: [
        {id: 'rms_energy_distance', label: 'Distância RMS', value: '0.0123', detail: 'PCM local', tone: 'neutral'},
      ],
      errorDetail: null,
    };

    const reportWithFormulas: PreflightVerificationReport = {
      ...sampleReport,
      checks: [
        {
          id: 'I1a',
          name: '=CMD|calc',
          result: 'FAIL',
          detail: '+1+1, "quoted"\nline2',
          severity: 'hard',
          category: 'audio',
        },
        {
          id: 'I1b',
          name: '@SUM(A1:A2)',
          result: 'PASS',
          detail: '-malicious',
          severity: 'hard',
          category: 'audio',
        },
      ],
    };

    const ctx = {
      report: reportWithFormulas,
      ledger: scenario.ledger,
      audioMetrics,
      appVersion: '24',
      audioAName: 'deck_a.wav',
      audioBName: 'deck_b.wav',
    };

    // JSON includes report and active comparative metrics
    const parsedJson = JSON.parse(exporter.serializeJsonReport(ctx)) as {
      schema: string;
      report: PreflightVerificationReport;
      comparativeAudioMetrics: AudioComparativeMetricsView;
    };
    expect(parsedJson.schema).toBe('arkhe-preflight-verification-report/v1');
    expect(parsedJson.report.overallStatus).toBe('FAIL');
    expect(parsedJson.comparativeAudioMetrics.source).toBe('browser_dsp');
    expect(parsedJson.comparativeAudioMetrics.cards[0].value).toBe('0.0123');

    // CSV obeys RFC 4180 and neutralizes formula prefixes (=, +, -, @)
    expect(exporter.escapeCsvCell('=1+1')).toBe("'=1+1");
    expect(exporter.escapeCsvCell('+2+2')).toBe("'+2+2");
    expect(exporter.escapeCsvCell('-3')).toBe("'-3");
    expect(exporter.escapeCsvCell('@evil')).toBe("'@evil");
    expect(exporter.escapeCsvCell('a, "b"\nc')).toBe('"a, ""b""\nc"');

    const csv = exporter.serializeCsvReport(ctx);
    expect(csv).toContain('\r\n');
    expect(csv).toContain("'=CMD|calc");
    expect(csv).toContain('"\'+1+1, ""quoted""\nline2"');
    expect(csv).toContain("'@SUM(A1:A2)");
    expect(csv).toContain("'-malicious");
    expect(csv).toContain('rms_energy_distance');

    // Print report renders escaped HTML container and invokes window.print()
    const printSpy = vi.spyOn(window, 'print').mockImplementation(() => undefined);
    exporter.printReport(ctx);
    expect(printSpy).toHaveBeenCalledTimes(1);
    const printRoot = document.getElementById('arkhe-print-report-root');
    expect(printRoot?.textContent).toContain('Relatório de Verificação Arkhe Preflight');
    expect(printRoot?.textContent).toContain('DSP Local (Navegador)');
    expect(printRoot?.textContent).toContain('0.0123');
    window.dispatchEvent(new Event('afterprint'));
    expect(printRoot?.innerHTML).toBe('');
  });
});
