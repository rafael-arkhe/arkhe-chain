import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {PreflightVerificationReport} from '../models/arkhe.types';
import {
  C2PA_EPISTEMIC_SCOPE_NOTICE,
  EPISTEMIC_TAU_DESCRIPTORS,
  EpistemicExportMetadata,
} from '../models/epistemic-tau.contract';
import {ReportExportContext, ReportExportService} from './report-export.service';

const TARGET_A_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
const TARGET_B_SHA256 = '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824';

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
            sha256: TARGET_A_SHA256,
          },
          target_b: {
            title: 'Alvo B',
            artist: 'Artista B',
            year: 2026,
            sha256: TARGET_B_SHA256,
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

  const makeExportContext = (report: PreflightVerificationReport): ReportExportContext => ({
    report,
    ledger: {
      schema: 'arkhe-ledger/v1',
      created_at: '2026-10-11T12:00:00Z',
      target_a: {
        title: 'Alvo A',
        artist: 'Artista A',
        year: 2026,
        sha256: TARGET_A_SHA256,
      },
      target_b: {
        title: 'Alvo B',
        artist: 'Artista B',
        year: 2026,
        sha256: TARGET_B_SHA256,
      },
    } as never,
    audioMetrics: {
      source: 'browser_dsp',
      badgeLabel: 'DSP Local',
      methodNote: 'Comparação determinística',
      cards: [],
    } as never,
    appVersion: '24',
  });

  it('includes canonical tau label and C2PA epistemic scope notice in JSON, CSV, and printable exports', () => {
    const verifiedReport: PreflightVerificationReport = {
      ...sampleReport,
      overallStatus: 'PASS',
      isReleaseGrade: true,
      checks: [sampleReport.checks[0]],
      hardFailures: [],
      releaseIssues: [],
    };
    const ctx = makeExportContext(verifiedReport);

    const payload = service.buildJsonReportPayload(ctx) as {
      epistemic?: EpistemicExportMetadata;
    };
    expect(payload.epistemic).toEqual({
      epistemicState: 'VERIFICADO',
      canonicalTauLabel: 'CONFIRMADO',
      shortBadgePtBr: EPISTEMIC_TAU_DESCRIPTORS.VERIFICADO.shortBadgePtBr,
      descriptionPtBr: EPISTEMIC_TAU_DESCRIPTORS.VERIFICADO.descriptionPtBr,
      c2paScopeNotice: C2PA_EPISTEMIC_SCOPE_NOTICE,
    });
    expect(payload.epistemic?.c2paScopeNotice).toContain('origem ≠ veracidade');

    const csv = service.serializeCsvReport(ctx);
    expect(csv).toContain('epistemic_tau');
    expect(csv).toContain(EPISTEMIC_TAU_DESCRIPTORS.VERIFICADO.shortBadgePtBr);
    expect(csv).toContain('CONFIRMADO');
    expect(csv).toContain('c2pa_epistemic_scope');
    expect(csv).toContain('origem ≠ veracidade');
    expect(csv).toContain('origem criptográfica e integridade pós-assinatura, não veracidade factual');

    const fragment = service.buildPrintableReportFragment(ctx);
    const wrapper = document.createElement('div');
    wrapper.appendChild(fragment);
    expect(wrapper.textContent).toContain(EPISTEMIC_TAU_DESCRIPTORS.VERIFICADO.shortBadgePtBr);
    expect(wrapper.textContent).toContain('CONFIRMADO');
    const noticeEl = wrapper.querySelector('[data-testid="print-c2pa-epistemic-scope-notice"]');
    expect(noticeEl).not.toBeNull();
    expect(noticeEl?.textContent).toContain(C2PA_EPISTEMIC_SCOPE_NOTICE);
    expect(noticeEl?.textContent).toContain('origem ≠ veracidade');

    const holdReport: PreflightVerificationReport = {
      ...sampleReport,
      overallStatus: 'FAIL',
      isReleaseGrade: false,
      checks: [
        {
          id: 'I1a',
          name: 'Integridade SHA-256 Alvo A',
          result: 'FAIL',
          detail: 'Hash divergente',
          severity: 'hard',
          category: 'audio',
        },
      ],
      hardFailures: [
        {
          id: 'I1a',
          name: 'Integridade SHA-256 Alvo A',
          result: 'FAIL',
          detail: 'Hash divergente',
          severity: 'hard',
          category: 'audio',
        },
      ],
      releaseIssues: ['Falha impeditiva I1a'],
    };
    const holdPayload = service.buildJsonReportPayload(makeExportContext(holdReport)) as {
      epistemic?: EpistemicExportMetadata;
    };
    expect(holdPayload.epistemic?.epistemicState).toBe('HOLD');
    expect(holdPayload.epistemic?.canonicalTauLabel).toBe('HIPÓTESE');
  });

  it('does not collapse printable header to bare PASS/FAIL without tau qualification', () => {
    // PASS with WARN -> INDETERMINATE (HIPÓTESE), must not collapse to bare "PASS (Aprovado)"
    const partialFragment = service.buildPrintableReportFragment(makeExportContext(sampleReport));
    const partialWrap = document.createElement('div');
    partialWrap.appendChild(partialFragment);
    const partialVerdict = partialWrap.querySelector('.print-verdict');
    expect(partialVerdict).not.toBeNull();
    expect(partialVerdict?.textContent?.trim()).not.toBe('PASS (Aprovado)');
    expect(partialVerdict?.textContent).toContain('PASS');
    expect(partialVerdict?.textContent).toContain(EPISTEMIC_TAU_DESCRIPTORS.INDETERMINATE.shortBadgePtBr);

    // FAIL with hard failure -> HOLD (HIPÓTESE), must not collapse to bare "FAIL (Reprovado)"
    const failReport: PreflightVerificationReport = {
      ...sampleReport,
      overallStatus: 'FAIL',
      isReleaseGrade: false,
      hardFailures: [sampleReport.checks[0]],
      releaseIssues: ['Bloqueio de release'],
    };
    const failFragment = service.buildPrintableReportFragment(makeExportContext(failReport));
    const failWrap = document.createElement('div');
    failWrap.appendChild(failFragment);
    const failVerdict = failWrap.querySelector('.print-verdict');
    expect(failVerdict).not.toBeNull();
    expect(failVerdict?.textContent?.trim()).not.toBe('FAIL (Reprovado)');
    expect(failVerdict?.textContent).toContain('FAIL');
    expect(failVerdict?.textContent).toContain(EPISTEMIC_TAU_DESCRIPTORS.HOLD.shortBadgePtBr);

    // 0 checks -> NAO_DEMONSTRADO (NÃO ENCONTRADO)
    const emptyReport: PreflightVerificationReport = {
      ...sampleReport,
      overallStatus: 'FAIL',
      isReleaseGrade: false,
      checks: [],
      hardFailures: [],
      releaseIssues: [],
    };
    const emptyFragment = service.buildPrintableReportFragment(makeExportContext(emptyReport));
    const emptyWrap = document.createElement('div');
    emptyWrap.appendChild(emptyFragment);
    const emptyVerdict = emptyWrap.querySelector('.print-verdict');
    expect(emptyVerdict?.textContent).toContain(EPISTEMIC_TAU_DESCRIPTORS.NAO_DEMONSTRADO.shortBadgePtBr);
  });
});
