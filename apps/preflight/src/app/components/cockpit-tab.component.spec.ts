import {LiveAnnouncer} from '@angular/cdk/a11y';
import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {C2paInspectionStore} from '../services/c2pa-inspection.store';
import {buildSampleScenarios} from '../services/sample-ledgers';
import {PreflightVerificationReport} from '../models/arkhe.types';
import {CockpitTabComponent} from './cockpit-tab.component';

describe('CockpitTabComponent', () => {
  const scenarios = buildSampleScenarios();
  let announceSpy: ReturnType<typeof vi.fn>;
  const sampleReport: PreflightVerificationReport = {
    timestamp: '2026-10-11T12:00:00Z',
    mode: 'release',
    trustPolicy: 'signer_trusted',
    overallStatus: 'PASS',
    isReleaseGrade: true,
    checks: [],
    hardFailures: [],
    releaseIssues: [],
    executionTimeMs: 4.2,
    selftestPassed: true,
  };

  beforeEach(async () => {
    announceSpy = vi.fn().mockResolvedValue(undefined);
    await TestBed.configureTestingModule({
      imports: [CockpitTabComponent],
      providers: [
        providePreflightIcons(),
        {provide: LiveAnnouncer, useValue: {announce: announceSpy}},
      ],
    }).compileComponents();
  });

  it('renders verification status, scenario buttons, and emits user actions', () => {
    const store = TestBed.inject(C2paInspectionStore);
    store.resetBothToDemo(scenarios[0]);

    const fixture = TestBed.createComponent(CockpitTabComponent);
    fixture.componentRef.setInput('verificationReport', sampleReport);
    fixture.componentRef.setInput('scenarios', scenarios);
    fixture.componentRef.setInput('selectedScenarioId', scenarios[0].id);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('totalChecksCount', 15);
    fixture.componentRef.setInput('passCount', 15);
    fixture.componentRef.setInput('failCount', 0);
    fixture.componentRef.setInput('warnCount', 0);
    fixture.componentRef.setInput('currentLedger', scenarios[0].ledger);
    fixture.componentRef.setInput('audioASizeKb', '128.0');
    fixture.componentRef.setInput('audioBSizeKb', '128.0');
    fixture.componentRef.setInput('audioAComputedSha', 'aaa');
    fixture.componentRef.setInput('audioBComputedSha', 'bbb');
    fixture.detectChanges();

    const selectSpy = vi.fn();
    const openAudioSpy = vi.fn();
    const restoreSpy = vi.fn();
    fixture.componentInstance.selectScenario.subscribe(selectSpy);
    fixture.componentInstance.openAudioTab.subscribe(openAudioSpy);
    fixture.componentInstance.restoreAudio.subscribe(restoreSpy);

    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('Aprovado para Release');
    expect(el.textContent).toContain('defesas criptográficas da v23');
    expect(el.querySelector('[data-testid="cockpit-total-checks"]')?.textContent?.trim()).toBe('15');

    // Dropzone default Portuguese aria-label and border contrast
    const dropzone = el.querySelector('[data-testid="landing-intake-dropzone"]');
    expect(dropzone?.getAttribute('aria-label')).toBe(
      'Área de importação rápida de arquivos de áudio e Ledger JSON'
    );

    // Scenario buttons expose aria-pressed
    const buttons = Array.from(el.querySelectorAll('button'));
    const activeScenarioBtn = buttons.find(b => b.textContent?.includes(scenarios[0].name));
    const scenarioBtn = buttons.find(b => b.textContent?.includes(scenarios[1].name));
    expect(activeScenarioBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(scenarioBtn?.getAttribute('aria-pressed')).toBe('false');
    expect(scenarioBtn).toBeTruthy();
    scenarioBtn!.click();
    expect(selectSpy).toHaveBeenCalledWith(scenarios[1].id);

    // Restore icon-only buttons expose descriptive aria-label and decorative icons
    const restoreABtn = el.querySelector(
      'button[aria-label="Restaurar áudio original do Alvo A"]'
    ) as HTMLButtonElement;
    const restoreBBtn = el.querySelector(
      'button[aria-label="Restaurar áudio original do Alvo B"]'
    ) as HTMLButtonElement;
    expect(restoreABtn).toBeTruthy();
    expect(restoreBBtn).toBeTruthy();
    expect(restoreABtn.querySelector('mat-icon')?.getAttribute('aria-hidden')).toBe('true');
    restoreABtn.click();
    restoreBBtn.click();
    expect(restoreSpy).toHaveBeenNthCalledWith(1, 'A');
    expect(restoreSpy).toHaveBeenNthCalledWith(2, 'B');

    // Persistent live regions and LiveAnnouncer verdict announcement
    expect(el.querySelectorAll('[role="status"][aria-live="polite"]').length).toBeGreaterThanOrEqual(2);
    expect(announceSpy).toHaveBeenCalledWith(
      expect.stringContaining('Aprovado para Release'),
      'polite'
    );

    const audioBtn = buttons.find(b => b.textContent?.includes('Abrir Laboratório Completo'));
    expect(audioBtn).toBeTruthy();
    audioBtn!.click();
    expect(openAudioSpy).toHaveBeenCalledTimes(1);
    // WCAG 2.2 consolidated primitive checks
    const dropzoneSection = el.querySelector('arkhe-file-upload section.arkhe-file-upload-dropzone');
    expect(dropzoneSection).toBeTruthy();
    expect(dropzoneSection?.getAttribute('aria-label')?.trim().length).toBeGreaterThan(0);

    const restoreButtons = Array.from(el.querySelectorAll('arkhe-icon-button button'));
    expect(restoreButtons.length).toBe(2);
    for (const btn of restoreButtons) {
      expect(btn.getAttribute('aria-label')?.trim().length).toBeGreaterThan(0);
    }

    const statusRegions = Array.from(el.querySelectorAll('arkhe-status-region [role="status"]'));
    expect(statusRegions.length).toBeGreaterThanOrEqual(2);
    for (const region of statusRegions) {
      expect(region.getAttribute('aria-live')).toBe('polite');
    }

    // Dynamic track titles instead of hardcoded Vivaldi / Richter labels
    const playABtn = el.querySelector('[data-testid="cockpit-play-A"]') as HTMLButtonElement;
    const playBBtn = el.querySelector('[data-testid="cockpit-play-B"]') as HTMLButtonElement;
    expect(playABtn.textContent).toContain(scenarios[0].ledger.target_a.title);
    expect(playBBtn.textContent).toContain(scenarios[0].ledger.target_b.title);
    expect(playABtn.textContent).not.toContain('Ouvir Vivaldi');
    expect(playBBtn.textContent).not.toContain('Ouvir Richter');

    // Target inspect buttons emit selectInspectorTarget
    const inspectSpy = vi.fn();
    fixture.componentInstance.selectInspectorTarget.subscribe(inspectSpy);
    (el.querySelector('[data-testid="cockpit-inspect-c2pa-A"]') as HTMLButtonElement).click();
    (el.querySelector('[data-testid="cockpit-inspect-c2pa-B"]') as HTMLButtonElement).click();
    expect(inspectSpy).toHaveBeenNthCalledWith(1, 'A');
    expect(inspectSpy).toHaveBeenNthCalledWith(2, 'B');

    // Report export controls emit JSON, CSV, and Print events
    const exportJsonSpy = vi.fn();
    const exportCsvSpy = vi.fn();
    const printSpy = vi.fn();
    fixture.componentInstance.exportReportJson.subscribe(exportJsonSpy);
    fixture.componentInstance.exportReportCsv.subscribe(exportCsvSpy);
    fixture.componentInstance.printReport.subscribe(printSpy);
    (el.querySelector('[data-testid="cockpit-export-report-json-btn"]') as HTMLButtonElement).click();
    (el.querySelector('[data-testid="cockpit-export-report-csv-btn"]') as HTMLButtonElement).click();
    (el.querySelector('[data-testid="cockpit-print-report"]') as HTMLButtonElement).click();
    expect(exportJsonSpy).toHaveBeenCalledTimes(1);
    expect(exportCsvSpy).toHaveBeenCalledTimes(1);
    expect(printSpy).toHaveBeenCalledTimes(1);
  });

  it('displays uploaded file names on playback buttons when localJumbfNotices are present', () => {
    const fixture = TestBed.createComponent(CockpitTabComponent);
    fixture.componentRef.setInput('verificationReport', sampleReport);
    fixture.componentRef.setInput('scenarios', scenarios);
    fixture.componentRef.setInput('selectedScenarioId', scenarios[0].id);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('totalChecksCount', 15);
    fixture.componentRef.setInput('passCount', 15);
    fixture.componentRef.setInput('failCount', 0);
    fixture.componentRef.setInput('warnCount', 0);
    fixture.componentRef.setInput('currentLedger', scenarios[0].ledger);
    fixture.componentRef.setInput('audioASizeKb', '128.0');
    fixture.componentRef.setInput('audioBSizeKb', '128.0');
    fixture.componentRef.setInput('audioAComputedSha', 'aaa');
    fixture.componentRef.setInput('audioBComputedSha', 'bbb');
    fixture.componentRef.setInput('localJumbfNotices', [
      {
        target: 'A',
        fileName: 'uploaded_master.wav',
        scan: {
          detected: false,
          container: 'wav',
          assertionLabels: [],
          boxCount: 0,
          jumbfByteLength: 0,
          structuralOnly: true,
        },
        status: {
          integrity: 'missing_manifest',
          signature: 'missing_manifest',
          hard_binding: 'missing_manifest',
          trust: 'missing_manifest',
        },
      },
    ]);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="cockpit-play-A"]')?.textContent).toContain(
      'Ouvir uploaded_master.wav',
    );
  });

  it('renders single dismissible dropzone and backend remediation banners from C2paAlertBannerComponent without duplicate fallback', () => {
    const store = TestBed.inject(C2paInspectionStore);
    store.dropzoneError.set('Arquivo excede o limite de 25 MB (HTTP 413).');
    store.c2paBackendAvailable.set(false);
    store.c2paBackendMessage.set('Verificador C2PA local indisponível.');
    store.c2paBackendRemediation.set('Execute pip install encypher-c2pa.');
    const probeSpy = vi.spyOn(store, 'probeBackendStatus').mockResolvedValue();

    const fixture = TestBed.createComponent(CockpitTabComponent);
    const customLedger = JSON.parse(JSON.stringify(scenarios[0].ledger));
    customLedger.target_a.title = 'Prelúdio em Dó Menor';
    customLedger.target_b.title = 'Variação Sintética #2';

    fixture.componentRef.setInput('verificationReport', sampleReport);
    fixture.componentRef.setInput('scenarios', scenarios);
    fixture.componentRef.setInput('selectedScenarioId', scenarios[0].id);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('totalChecksCount', 15);
    fixture.componentRef.setInput('passCount', 15);
    fixture.componentRef.setInput('failCount', 0);
    fixture.componentRef.setInput('warnCount', 0);
    fixture.componentRef.setInput('currentLedger', customLedger);
    fixture.componentRef.setInput('c2paAVerified', scenarios[0].c2paAVerified);
    fixture.componentRef.setInput('audioASizeKb', '128.0');
    fixture.componentRef.setInput('audioBSizeKb', '128.0');
    fixture.componentRef.setInput('audioAComputedSha', 'aaa');
    fixture.componentRef.setInput('audioBComputedSha', 'bbb');
    fixture.componentRef.setInput('audioAName', 'master_local.wav');
    fixture.componentRef.setInput('audioBName', 'remix_local.wav');
    fixture.detectChanges();

    const selectInspectorSpy = vi.fn();
    fixture.componentInstance.selectInspectorTarget.subscribe(selectInspectorSpy);

    const el = fixture.nativeElement as HTMLElement;

    // Dynamic audio preview labels (no hardcoded Ouvir Vivaldi / Ouvir Richter)
    const playABtn = el.querySelector('[data-testid="cockpit-play-A"]') as HTMLButtonElement;
    const playBBtn = el.querySelector('[data-testid="cockpit-play-B"]') as HTMLButtonElement;
    expect(playABtn.textContent).toContain('Ouvir Prelúdio em Dó Menor');
    expect(playBBtn.textContent).toContain('Ouvir Variação Sintética #2');
    expect(playABtn.textContent).not.toContain('Ouvir Vivaldi');
    expect(playBBtn.textContent).not.toContain('Ouvir Richter');

    // When local upload flag is true, button reflects uploaded filename
    fixture.componentRef.setInput('audioAIsLocalUpload', true);
    fixture.detectChanges();
    expect(playABtn.textContent).toContain('Ouvir master_local.wav');

    // Zero duplicate inline fallback banners in Cockpit
    expect(el.querySelector('[data-testid="cockpit-dropzone-error"]')).toBeNull();
    expect(el.querySelector('[data-testid="cockpit-c2pa-unavailable-banner"]')).toBeNull();

    // Single canonical dropzone error alert banner + clean dismissal
    const dropzoneBanners = el.querySelectorAll('[data-testid="c2pa-dropzone-error-banner"]');
    expect(dropzoneBanners.length).toBe(1);
    expect(dropzoneBanners[0].getAttribute('role')).toBe('alert');
    expect(dropzoneBanners[0].textContent).toContain('HTTP 413');
    (el.querySelector('[data-testid="dismiss-dropzone-error-btn"]') as HTMLButtonElement).click();
    fixture.detectChanges();
    expect(store.dropzoneError()).toBeNull();
    expect(el.querySelector('[data-testid="c2pa-dropzone-error-banner"]')).toBeNull();
    expect(el.querySelector('[data-testid="cockpit-dropzone-error"]')).toBeNull();

    // Single canonical backend remediation banner with working Verificar novamente and clean dismissal
    const backendBanners = el.querySelectorAll('[data-testid="c2pa-backend-remediation-banner"]');
    expect(backendBanners.length).toBe(1);
    expect(backendBanners[0].getAttribute('role')).toBe('alert');
    expect(backendBanners[0].textContent).toContain('pip install encypher-c2pa');

    const recheckBtn = el.querySelector('[data-testid="recheck-verifier-btn"]') as HTMLButtonElement;
    expect(recheckBtn).toBeTruthy();
    expect(recheckBtn.textContent).toContain('Verificar novamente');
    recheckBtn.click();
    expect(probeSpy).toHaveBeenCalledWith({forceRefresh: true});

    (el.querySelector('[data-testid="dismiss-remediation-btn"]') as HTMLButtonElement).click();
    fixture.detectChanges();
    expect(store.c2paBackendMessage()).toBeNull();
    expect(store.c2paBackendRemediation()).toBeNull();
    expect(el.querySelector('[data-testid="c2pa-backend-remediation-banner"]')).toBeNull();
    expect(el.querySelector('[data-testid="cockpit-c2pa-unavailable-banner"]')).toBeNull();

    // Jump to C2PA inspector buttons
    (el.querySelector('[data-testid="cockpit-inspect-c2pa-A"]') as HTMLButtonElement).click();
    (el.querySelector('[data-testid="cockpit-inspect-c2pa-B"]') as HTMLButtonElement).click();
    expect(selectInspectorSpy).toHaveBeenNthCalledWith(1, 'A');
    expect(selectInspectorSpy).toHaveBeenNthCalledWith(2, 'B');
  });

  it('emits exportReportJson, exportReportCsv, and preserves downloadLedger from the status banner', () => {
    const fixture = TestBed.createComponent(CockpitTabComponent);
    fixture.componentRef.setInput('verificationReport', sampleReport);
    fixture.componentRef.setInput('scenarios', scenarios);
    fixture.componentRef.setInput('selectedScenarioId', scenarios[0].id);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('totalChecksCount', 15);
    fixture.componentRef.setInput('passCount', 15);
    fixture.componentRef.setInput('failCount', 0);
    fixture.componentRef.setInput('warnCount', 0);
    fixture.componentRef.setInput('currentLedger', scenarios[0].ledger);
    fixture.componentRef.setInput('audioASizeKb', '128.0');
    fixture.componentRef.setInput('audioBSizeKb', '128.0');
    fixture.componentRef.setInput('audioAComputedSha', 'aaa');
    fixture.componentRef.setInput('audioBComputedSha', 'bbb');
    fixture.detectChanges();

    const jsonSpy = vi.fn();
    const csvSpy = vi.fn();
    const ledgerSpy = vi.fn();
    fixture.componentInstance.exportReportJson.subscribe(jsonSpy);
    fixture.componentInstance.exportReportCsv.subscribe(csvSpy);
    fixture.componentInstance.downloadLedger.subscribe(ledgerSpy);

    const el = fixture.nativeElement as HTMLElement;
    const reportJsonBtn = el.querySelector('[data-testid="cockpit-export-report-json-btn"]') as HTMLButtonElement;
    const reportCsvBtn = el.querySelector('[data-testid="cockpit-export-report-csv-btn"]') as HTMLButtonElement;
    const ledgerJsonBtn = el.querySelector('[data-testid="cockpit-download-ledger-btn"]') as HTMLButtonElement;

    expect(reportJsonBtn).toBeTruthy();
    expect(reportCsvBtn).toBeTruthy();
    expect(ledgerJsonBtn).toBeTruthy();

    expect(reportJsonBtn.textContent?.trim()).toBe('Relatório JSON');
    expect(reportCsvBtn.textContent?.trim()).toBe('Relatório CSV');
    expect(reportJsonBtn.getAttribute('aria-label')).toBe('Relatório JSON: exportar verificação');
    expect(reportCsvBtn.getAttribute('aria-label')).toBe('Relatório CSV: exportar verificação');
    expect(reportJsonBtn.getAttribute('aria-label')?.startsWith('Relatório JSON')).toBe(true);
    expect(reportCsvBtn.getAttribute('aria-label')?.startsWith('Relatório CSV')).toBe(true);

    reportJsonBtn.click();
    reportCsvBtn.click();
    ledgerJsonBtn.click();

    expect(jsonSpy).toHaveBeenCalledTimes(1);
    expect(csvSpy).toHaveBeenCalledTimes(1);
    expect(ledgerSpy).toHaveBeenCalledTimes(1);
  });

  it('announces intake messages via persistent arkhe-status-region with severity text badges and contextual dismiss labels', () => {
    const store = TestBed.inject(C2paInspectionStore);
    store.clearIntakeMessages();

    const fixture = TestBed.createComponent(CockpitTabComponent);
    fixture.componentRef.setInput('verificationReport', sampleReport);
    fixture.componentRef.setInput('scenarios', scenarios);
    fixture.componentRef.setInput('selectedScenarioId', scenarios[0].id);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('totalChecksCount', 15);
    fixture.componentRef.setInput('passCount', 15);
    fixture.componentRef.setInput('failCount', 0);
    fixture.componentRef.setInput('warnCount', 0);
    fixture.componentRef.setInput('currentLedger', scenarios[0].ledger);
    fixture.componentRef.setInput('audioASizeKb', '128.0');
    fixture.componentRef.setInput('audioBSizeKb', '128.0');
    fixture.componentRef.setInput('audioAComputedSha', 'aaa');
    fixture.componentRef.setInput('audioBComputedSha', 'bbb');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const intakeRegion = el.querySelector(
      'arkhe-status-region[data-testid="cockpit-intake-status-region"]',
    );
    expect(intakeRegion).toBeTruthy();
    expect(intakeRegion?.querySelector('[role="status"][aria-live="polite"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="cockpit-intake-messages"]')).toBeNull();

    announceSpy.mockClear();

    store.addIntakeMessage(
      'warning',
      'Limite de 2 arquivos de áudio excedido',
      'Apenas os dois primeiros arquivos foram carregados nos Decks A e B.',
    );
    fixture.detectChanges();

    expect(announceSpy).toHaveBeenCalledWith(
      expect.stringContaining('Aviso: Limite de 2 arquivos de áudio excedido'),
      'polite',
    );

    store.addIntakeMessage(
      'info',
      'Ledger local importado',
      'Metadados de verificação atualizados com sucesso.',
    );
    fixture.detectChanges();

    expect(announceSpy).toHaveBeenCalledWith(
      expect.stringContaining('Informação: Ledger local importado'),
      'polite',
    );

    store.addIntakeMessage(
      'error',
      'Alvo A: arquivo acima do limite',
      'Arquivo excede 25 MB (HTTP 413).',
    );
    fixture.detectChanges();

    expect(intakeRegion?.querySelector('[role="alert"][aria-live="assertive"]')).toBeTruthy();
    expect(announceSpy).toHaveBeenCalledWith(
      expect.stringContaining('Erro: Alvo A: arquivo acima do limite'),
      'assertive',
    );

    const messagesContainer = intakeRegion?.querySelector('[data-testid="cockpit-intake-messages"]');
    expect(messagesContainer).toBeTruthy();

    const badges = Array.from(
      messagesContainer!.querySelectorAll('[data-testid="intake-severity-badge"]'),
    ).map(node => node.textContent?.trim());
    expect(badges).toEqual(['Aviso', 'Informação', 'Erro']);

    const severityIcons = Array.from(
      messagesContainer!.querySelectorAll('mat-icon'),
    );
    expect(severityIcons.length).toBeGreaterThanOrEqual(6);
    for (const icon of severityIcons) {
      expect(icon.getAttribute('aria-hidden')).toBe('true');
    }

    const dismissButtons = Array.from(
      messagesContainer!.querySelectorAll('arkhe-icon-button button'),
    ) as HTMLButtonElement[];
    expect(dismissButtons.map(btn => btn.getAttribute('aria-label'))).toEqual([
      'Dispensar aviso: Limite de 2 arquivos de áudio excedido',
      'Dispensar aviso: Ledger local importado',
      'Dispensar aviso: Alvo A: arquivo acima do limite',
    ]);

    dismissButtons[0].click();
    fixture.detectChanges();

    expect(store.intakeMessages().length).toBe(2);
    expect(
      messagesContainer?.querySelector(
        'button[aria-label="Dispensar aviso: Limite de 2 arquivos de áudio excedido"]',
      ),
    ).toBeNull();
  });

  it('hides demo artist and hardcoded 44.1kHz on local audio uploads', () => {
    const fixture = TestBed.createComponent(CockpitTabComponent);
    fixture.componentRef.setInput('verificationReport', sampleReport);
    fixture.componentRef.setInput('scenarios', scenarios);
    fixture.componentRef.setInput('selectedScenarioId', scenarios[0].id);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('totalChecksCount', 15);
    fixture.componentRef.setInput('passCount', 15);
    fixture.componentRef.setInput('failCount', 0);
    fixture.componentRef.setInput('warnCount', 0);
    fixture.componentRef.setInput('currentLedger', scenarios[0].ledger);
    fixture.componentRef.setInput('deckA', {
      target: 'A',
      source: 'local',
      isLocalUpload: true,
      isTampered: false,
      title: 'gravacao_estudio.mp3',
      fileName: 'gravacao_estudio.mp3',
      mimeType: 'audio/mpeg',
      formatLabel: 'MP3',
      subtitleLabel: 'Origem do Arquivo',
      subtitle: 'Upload local · MP3',
      sizeKb: '320.5',
      sampleRateHz: 48000,
      sampleRateLabel: '48.000 Hz · Estéreo',
      compactFormatLabel: '48 kHz · MP3',
      durationSec: 5.2,
      durationLabel: '0s - 5.2s',
      channelCount: 2,
      waveformLabel: 'Forma de Onda Decodificada (0s - 5.2s)',
      waveformPoints: [],
      computedSha: '11223344',
      declaredSha: scenarios[0].ledger.target_a.sha256,
    });
    fixture.componentRef.setInput('deckB', {
      target: 'B',
      source: 'local',
      isLocalUpload: true,
      isTampered: false,
      title: 'remix_final.m4a',
      fileName: 'remix_final.m4a',
      mimeType: 'audio/mp4',
      formatLabel: 'M4A',
      subtitleLabel: 'Origem do Arquivo',
      subtitle: 'Upload local · M4A',
      sizeKb: '410.0',
      sampleRateHz: 96000,
      sampleRateLabel: '96.000 Hz · Estéreo',
      compactFormatLabel: '96 kHz · M4A',
      durationSec: 7.1,
      durationLabel: '0s - 7.1s',
      channelCount: 2,
      waveformLabel: 'Forma de Onda Decodificada (0s - 7.1s)',
      waveformPoints: [],
      computedSha: '55667788',
      declaredSha: scenarios[0].ledger.target_b.sha256,
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const deckACard = el.querySelector('[data-testid="cockpit-deck-A-card"]')!;
    const deckBCard = el.querySelector('[data-testid="cockpit-deck-B-card"]')!;

    expect(deckACard.textContent).toContain('gravacao_estudio.mp3');
    expect(deckACard.textContent).toContain('Upload local · MP3');
    expect(deckACard.textContent).toContain('48 kHz · MP3');
    expect(deckACard.textContent).not.toContain('44.1kHz');
    expect(deckACard.textContent).not.toContain(scenarios[0].ledger.target_a.artist);

    expect(deckBCard.textContent).toContain('remix_final.m4a');
    expect(deckBCard.textContent).toContain('Upload local · M4A');
    expect(deckBCard.textContent).toContain('96 kHz · M4A');
    expect(deckBCard.textContent).not.toContain('44.1kHz');
    expect(deckBCard.textContent).not.toContain(scenarios[0].ledger.target_b.artist);
  });

  it('integrates @arkhe/ui/elements AGI Custom Elements via Angular Signals and preserves fail-closed arkhe-submit gating', () => {
    const fixture = TestBed.createComponent(CockpitTabComponent);
    fixture.componentRef.setInput('verificationReport', sampleReport);
    fixture.componentRef.setInput('scenarios', scenarios);
    fixture.componentRef.setInput('selectedScenarioId', scenarios[0].id);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('totalChecksCount', 15);
    fixture.componentRef.setInput('passCount', 15);
    fixture.componentRef.setInput('failCount', 0);
    fixture.componentRef.setInput('warnCount', 0);
    fixture.componentRef.setInput('currentLedger', scenarios[0].ledger);
    fixture.componentRef.setInput('audioASizeKb', '128.0');
    fixture.componentRef.setInput('audioBSizeKb', '128.0');
    fixture.componentRef.setInput('audioAComputedSha', 'aaa');
    fixture.componentRef.setInput('audioBComputedSha', 'bbb');
    fixture.detectChanges();

    const submitSpy = vi.fn();
    fixture.componentInstance.agiActionSubmitted.subscribe(submitSpy);

    const el = fixture.nativeElement as HTMLElement;
    const topBar = el.querySelector('arkhe-agi-top-bar');
    const inspector = el.querySelector('arkhe-agi-evidence-inspector');
    const modal = el.querySelector('arkhe-agi-fail-closed-modal');

    expect(topBar).toBeTruthy();
    expect(inspector).toBeTruthy();
    expect(modal).toBeTruthy();

    expect(topBar?.getAttribute('tau')).toBe('MISSING');
    expect(topBar?.getAttribute('freeze-gate')).toBe('NOT_AUTHORIZED');
    expect(topBar?.getAttribute('bitllm-health')).toBe('UNKNOWN');
    expect(inspector?.getAttribute('jcs-sha256')).toContain('sha256:');

    // Atualiza o signal verificationReport com verificação criptográfica aprovada -> tau reage para VERIFIED
    fixture.componentRef.setInput('verificationReport', {
      ...sampleReport,
      checks: [
        {
          id: 'I01',
          name: 'Integridade SHA-256',
          result: 'PASS',
          detail: 'Digest validado',
          severity: 'hard',
        },
      ],
    });
    fixture.detectChanges();
    expect(topBar?.getAttribute('tau')).toBe('VERIFIED');

    // Abre o modal de despacho AGI e valida bloqueio fail-closed (Freeze Gate: NOT_AUTHORIZED)
    const openDispatchBtn = el.querySelector(
      '[data-testid="agi-open-dispatch-modal-btn"]',
    ) as HTMLButtonElement;
    expect(openDispatchBtn).toBeTruthy();
    openDispatchBtn.click();
    fixture.detectChanges();

    expect(modal?.getAttribute('modal-kind')).toBe('agi-dispatch-action');
    expect(modal?.getAttribute('open')).toBe('true');

    const blockedSubmitBtn = modal?.shadowRoot?.querySelector(
      '[data-testid="agi-modal-submit-btn"]',
    ) as HTMLButtonElement | null;
    expect(blockedSubmitBtn).toBeTruthy();
    blockedSubmitBtn!.click();
    expect(submitSpy).not.toHaveBeenCalled();
    expect(modal?.shadowRoot?.querySelector('[data-testid="agi-modal-alert"]')).toBeTruthy();

    // Libera todas as pré-condições fail-closed no Custom Element e confirma propagação via output()
    modal!.setAttribute('freeze-gate', 'AUTHORIZED');
    modal!.setAttribute('action-scope', 'usf://agi/preflight/verify');
    modal!.setAttribute('consent-scope', 'lgpd:auditoria-preflight');
    modal!.setAttribute('budget-cost', '5');
    modal!.setAttribute('budget-remaining', '20');
    modal!.setAttribute('pii-detected', 'false');
    modal!.setAttribute('safety-veto', 'false');
    modal!.setAttribute('gates-passed', 'G0,G1,G2,G3,G4,G5');

    const allowedSubmitBtn = modal?.shadowRoot?.querySelector(
      '[data-testid="agi-modal-submit-btn"]',
    ) as HTMLButtonElement | null;
    expect(allowedSubmitBtn).toBeTruthy();
    allowedSubmitBtn!.click();

    expect(submitSpy).toHaveBeenCalledTimes(1);
    expect(submitSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        modalKind: 'agi-dispatch-action',
        verdict: 'ALLOWED',
      }),
    );
  });

  it('degrades read-only arkhe-agi-top-bar and arkhe-agi-evidence-inspector to HOLD on hard failure without registering standalone mutating modal tags', () => {
    const verifiedReport: PreflightVerificationReport = {
      ...sampleReport,
      checks: [
        {
          id: 'I1',
          name: 'Integridade SHA-256',
          result: 'PASS',
          detail: 'Digest verificado',
          severity: 'hard',
        },
      ],
    };

    const fixture = TestBed.createComponent(CockpitTabComponent);
    fixture.componentRef.setInput('verificationReport', verifiedReport);
    fixture.componentRef.setInput('scenarios', scenarios);
    fixture.componentRef.setInput('selectedScenarioId', scenarios[0].id);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('totalChecksCount', 15);
    fixture.componentRef.setInput('passCount', 15);
    fixture.componentRef.setInput('failCount', 0);
    fixture.componentRef.setInput('warnCount', 0);
    fixture.componentRef.setInput('currentLedger', scenarios[0].ledger);
    fixture.componentRef.setInput('audioAComputedSha', 'sha256-target-a');
    fixture.componentRef.setInput('audioBComputedSha', 'sha256-target-b');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const topBar = el.querySelector('[data-testid="preflight-agi-top-bar"]') as HTMLElement | null;
    const inspector = el.querySelector(
      '[data-testid="preflight-agi-evidence-inspector"]',
    ) as HTMLElement | null;

    expect(topBar).toBeTruthy();
    expect(inspector).toBeTruthy();

    expect(el.querySelector('arkhe-agi-dispatch-action')).toBeNull();
    expect(el.querySelector('arkhe-agi-containment-control')).toBeNull();
    expect(el.querySelector('arkhe-agi-model-promotion')).toBeNull();
    expect(customElements.get('arkhe-agi-dispatch-action')).toBeUndefined();
    expect(customElements.get('arkhe-agi-containment-control')).toBeUndefined();
    expect(customElements.get('arkhe-agi-model-promotion')).toBeUndefined();

    expect(topBar?.getAttribute('tau')).toBe('VERIFIED');
    expect(topBar?.getAttribute('freeze-gate')).toBe('NOT_AUTHORIZED');
    expect(inspector?.shadowRoot?.querySelector('[data-testid="agi-evidence-payload"]')?.textContent).toContain(
      '"overall_status": "PASS"',
    );

    // Transição reativa fail-closed via Angular Signals quando há falha impeditiva
    fixture.componentRef.setInput('verificationReport', {
      ...verifiedReport,
      overallStatus: 'FAIL',
      isReleaseGrade: false,
      hardFailures: ['I2'],
    });
    fixture.componentRef.setInput('failCount', 1);
    fixture.detectChanges();

    expect(topBar?.getAttribute('tau')).toBe('HOLD');
    expect(inspector?.shadowRoot?.querySelector('[data-testid="agi-evidence-payload"]')?.textContent).toContain(
      '"overall_status": "FAIL"',
    );
    expect(inspector?.shadowRoot?.querySelector('[data-testid="agi-evidence-payload"]')?.textContent).toContain(
      '"tau": "HOLD"',
    );

    // Transição reativa fail-closed quando não há checks verificados (NAO_DEMONSTRADO -> MISSING)
    fixture.componentRef.setInput('verificationReport', sampleReport);
    fixture.detectChanges();
    expect(topBar?.getAttribute('tau')).toBe('MISSING');
  });
});
