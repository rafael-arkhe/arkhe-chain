import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {PreflightVerificationReport} from '../models/arkhe.types';
import {ReportExportService} from './report-export.service';

describe('ReportExportService', () => {
  let service: ReportExportService;

  const sampleReport: PreflightVerificationReport = {
    timestamp: '2026-10-11T12:00:00Z',
    mode: 'release',
    trustPolicy: 'signer_trusted',
    isReleaseGrade: true,
    overallStatus: 'PASS',
    contentHash: 'abc123',
    txSignature: 'txSig999',
    checks: [
      {
        id: 'I1a',
        name: 'Integridade SHA-256 Alvo A',
        result: 'PASS',
        detail: 'Hash SHA-256 verificado, 32 bytes "exatos"\nlinha 2',
        severity: 'hard',
        category: 'audio',
      },
      {
        id: 'I2',
        name: '=HYPERLINK("http://evil")',
        result: 'WARN',
        detail: '+cmd|\' /C calc\'!A0',
        severity: 'heuristic',
        category: 'hash',
      },
    ],
    hardFailures: [],
    releaseIssues: [],
    selftestPassed: true,
    executionTimeMs: 4.5,
  };

  beforeEach(() => {
    TestBed.configureTestingModule({});
    service = TestBed.inject(ReportExportService);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('serializes PreflightVerificationReport into valid formatted JSON with every check', () => {
    const json = service.serializeJson(sampleReport);
    const parsed = JSON.parse(json) as PreflightVerificationReport;

    expect(parsed.overallStatus).toBe('PASS');
    expect(parsed.checks).toHaveLength(2);
    expect(parsed.checks[0].id).toBe('I1a');
    expect(parsed.checks[1].id).toBe('I2');
    expect(parsed.contentHash).toBe('abc123');
  });

  it('escapes commas, quotes, newlines per RFC 4180 and neutralizes spreadsheet formula prefixes', () => {
    expect(service.escapeCsvCell('plain')).toBe('plain');
    expect(service.escapeCsvCell('a,b')).toBe('"a,b"');
    expect(service.escapeCsvCell('say "hi"')).toBe('"say ""hi"""');
    expect(service.escapeCsvCell('line1\nline2')).toBe('"line1\nline2"');

    expect(service.escapeCsvCell('=1+1')).toBe("'=1+1");
    expect(service.escapeCsvCell('+SUM(A1:A2)')).toBe("'+SUM(A1:A2)");
    expect(service.escapeCsvCell('-10')).toBe("'-10");
    expect(service.escapeCsvCell('@SUM(1,2)')).toBe('"\'@SUM(1,2)"');
  });

  it('serializes PreflightVerificationReport into RFC 4180 CSV with CRLF endings and neutralized formulas', () => {
    const csv = service.serializeCsv(sampleReport);
    expect(csv).toContain('\r\n');
    expect(csv.startsWith('timestamp,mode,trust_policy,overall_status,')).toBe(true);
    expect(csv).toContain('"Hash SHA-256 verificado, 32 bytes ""exatos""\nlinha 2"');
    expect(csv).toContain('"\'=HYPERLINK(""http://evil"")"');
    expect(csv).toContain("'+cmd|' /C calc'!A0");
  });

  it('creates JSON and CSV blobs with expected MIME types and builds sanitized file names', () => {
    const jsonBlob = service.createJsonBlob(sampleReport);
    const csvBlob = service.createCsvBlob(sampleReport);

    expect(jsonBlob.type).toContain('application/json');
    expect(csvBlob.type).toContain('text/csv');
    expect(service.buildFileName('json', 'Concerto No. 4 "L\'inverno"', '23')).toBe(
      'arkhe_preflight_report_concerto_no_4_l_in_v23.json',
    );
    expect(service.buildFileName('csv', '!!!', '23')).toBe('arkhe_preflight_report_ledger_v23.csv');
  });

  it('triggers anchor download, revokes object URL only after timer, and leaves no orphan <a> elements across repeated calls', () => {
    vi.useFakeTimers();
    try {
      let urlSeq = 0;
      const createUrlSpy = vi
        .spyOn(URL, 'createObjectURL')
        .mockImplementation(() => `blob:mock-report-${++urlSeq}`);
      const revokeUrlSpy = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
      const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
      const initialAnchors = document.body.querySelectorAll('a').length;

      service.downloadReport(sampleReport, 'csv', 'report-1.csv');
      service.downloadReport(sampleReport, 'json', 'report-2.json');

      expect(createUrlSpy).toHaveBeenCalledTimes(2);
      expect(clickSpy).toHaveBeenCalledTimes(2);
      expect(document.body.querySelectorAll('a').length).toBe(initialAnchors);
      expect(revokeUrlSpy).not.toHaveBeenCalled();

      vi.advanceTimersByTime(999);
      expect(revokeUrlSpy).not.toHaveBeenCalled();

      vi.advanceTimersByTime(1);
      expect(revokeUrlSpy).toHaveBeenCalledTimes(2);
      expect(revokeUrlSpy).toHaveBeenNthCalledWith(1, 'blob:mock-report-1');
      expect(revokeUrlSpy).toHaveBeenNthCalledWith(2, 'blob:mock-report-2');

      service.downloadBlob(new Blob(['ok'], {type: 'text/plain'}), 'custom.txt', {revokeDelayMs: 250});
      expect(document.body.querySelectorAll('a').length).toBe(initialAnchors);
      expect(revokeUrlSpy).toHaveBeenCalledTimes(2);
      vi.advanceTimersByTime(249);
      expect(revokeUrlSpy).toHaveBeenCalledTimes(2);
      vi.advanceTimersByTime(1);
      expect(revokeUrlSpy).toHaveBeenCalledTimes(3);
      expect(revokeUrlSpy).toHaveBeenLastCalledWith('blob:mock-report-3');

      service.downloadJson('{"ok":true}', 'ledger.json', {revokeDelayMs: 100});
      const jsonBlobArg = createUrlSpy.mock.calls.at(-1)?.[0] as Blob;
      expect(jsonBlobArg).toBeInstanceOf(Blob);
      expect(jsonBlobArg.type).toContain('application/json');
      expect(document.body.querySelectorAll('a').length).toBe(initialAnchors);
      vi.advanceTimersByTime(99);
      expect(revokeUrlSpy).toHaveBeenCalledTimes(3);
      vi.advanceTimersByTime(1);
      expect(revokeUrlSpy).toHaveBeenCalledTimes(4);
      expect(revokeUrlSpy).toHaveBeenLastCalledWith('blob:mock-report-4');
    } finally {
      vi.useRealTimers();
    }
  });

  it('builds and clears the printable report DOM without assigning innerHTML', () => {
    const existing = document.getElementById('arkhe-print-report-root');
    existing?.remove();

    const container = document.createElement('div');
    container.id = 'arkhe-print-report-root';
    container.setAttribute('aria-hidden', 'true');
    document.body.appendChild(container);

    const innerHtmlSetter = vi.fn(() => {
      throw new Error('innerHTML sink is forbidden in printReport()');
    });
    Object.defineProperty(container, 'innerHTML', {
      configurable: true,
      get: () => container.textContent ?? '',
      set: innerHtmlSetter,
    });

    const printSpy = vi.spyOn(window, 'print').mockImplementation(() => undefined);

    try {
      service.printReport({
        report: {
          ...sampleReport,
          checks: [
            {
              id: 'XSS-1',
              name: '<img src=x onerror=alert(1)>',
              result: 'FAIL',
              detail: '<script>window.__xss=1</script>',
              severity: 'hard',
              category: 'system',
            },
          ],
        },
        ledger: {
          schema: 'arkhe-ledger/v1',
          created_at: '2026-10-11T12:00:00Z',
          target_a: {
            title: '<b>Alvo A</b>',
            artist: 'Artista A',
            year: 2026,
            sha256: 'a'.repeat(64),
          },
          target_b: {
            title: 'Alvo B',
            artist: 'Artista B',
            year: 2026,
            sha256: 'b'.repeat(64),
          },
        } as never,
        audioMetrics: {
          source: 'browser_dsp',
          badgeLabel: 'DSP Local',
          methodNote: 'Comparação determinística',
          cards: [
            {
              id: 'rms',
              label: 'RMS',
              value: '0.0123',
              detail: '<svg onload=alert(1)>',
            },
          ],
        } as never,
        appVersion: '24',
      });

      expect(innerHtmlSetter).not.toHaveBeenCalled();
      expect(printSpy).toHaveBeenCalledTimes(1);
      expect(container.querySelector('article.arkhe-print-report')).not.toBeNull();
      expect(container.querySelector('img')).toBeNull();
      expect(container.querySelector('script')).toBeNull();
      expect(container.querySelector('svg')).toBeNull();
      expect(container.textContent).toContain('<img src=x onerror=alert(1)>');
      expect(container.textContent).toContain('<script>window.__xss=1</script>');

      window.dispatchEvent(new Event('afterprint'));
      expect(innerHtmlSetter).not.toHaveBeenCalled();
      expect(container.childNodes.length).toBe(0);
    } finally {
      container.remove();
    }
  });
});
