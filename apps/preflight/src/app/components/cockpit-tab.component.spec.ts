import {LiveAnnouncer} from '@angular/cdk/a11y';
import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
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
    const fixture = TestBed.createComponent(CockpitTabComponent);
    fixture.componentRef.setInput('verificationReport', sampleReport);
    fixture.componentRef.setInput('scenarios', scenarios);
    fixture.componentRef.setInput('selectedScenarioId', scenarios[0].id);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('filteredChecksCount', 15);
    fixture.componentRef.setInput('passCount', 15);
    fixture.componentRef.setInput('failCount', 0);
    fixture.componentRef.setInput('warnCount', 0);
    fixture.componentRef.setInput('currentLedger', scenarios[0].ledger);
    fixture.componentRef.setInput('c2paAVerified', scenarios[0].c2paAVerified);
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
  });

  it('displays uploaded file names on playback buttons when localJumbfNotices are present', () => {
    const fixture = TestBed.createComponent(CockpitTabComponent);
    fixture.componentRef.setInput('verificationReport', sampleReport);
    fixture.componentRef.setInput('scenarios', scenarios);
    fixture.componentRef.setInput('selectedScenarioId', scenarios[0].id);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('filteredChecksCount', 15);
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

  it('renders dismissible dropzoneError alert and HTTP 503 C2PA remediation banner via ArkheStatusRegionComponent', () => {
    const fixture = TestBed.createComponent(CockpitTabComponent);
    fixture.componentRef.setInput('verificationReport', sampleReport);
    fixture.componentRef.setInput('scenarios', scenarios);
    fixture.componentRef.setInput('selectedScenarioId', scenarios[0].id);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('filteredChecksCount', 15);
    fixture.componentRef.setInput('passCount', 15);
    fixture.componentRef.setInput('failCount', 0);
    fixture.componentRef.setInput('warnCount', 0);
    fixture.componentRef.setInput('currentLedger', scenarios[0].ledger);
    fixture.componentRef.setInput('c2paAVerified', scenarios[0].c2paAVerified);
    fixture.componentRef.setInput('audioASizeKb', '128.0');
    fixture.componentRef.setInput('audioBSizeKb', '128.0');
    fixture.componentRef.setInput('audioAComputedSha', 'aaa');
    fixture.componentRef.setInput('audioBComputedSha', 'bbb');
    fixture.componentRef.setInput('dropzoneError', 'Arquivo excede o limite de 25 MB (HTTP 413).');
    fixture.componentRef.setInput('c2paBackendAvailable', false);
    fixture.componentRef.setInput('c2paBackendMessage', 'Verificador C2PA local indisponível.');
    fixture.componentRef.setInput(
      'c2paBackendRemediation',
      'Instale encypher-c2pa ou c2patool para habilitar validação X.509.'
    );
    fixture.detectChanges();

    const dismissSpy = vi.fn();
    fixture.componentInstance.dismissDropzoneError.subscribe(dismissSpy);

    const el = fixture.nativeElement as HTMLElement;
    const errorBanner = el.querySelector('[data-testid="cockpit-dropzone-error-banner"]');
    expect(errorBanner?.textContent).toContain('Arquivo excede o limite de 25 MB (HTTP 413).');
    expect(errorBanner?.closest('[role="alert"][aria-live="assertive"]')).toBeTruthy();

    const remediationBanner = el.querySelector('[data-testid="cockpit-c2pa-remediation-banner"]');
    expect(remediationBanner?.textContent).toContain('Verificador C2PA local indisponível.');
    expect(remediationBanner?.textContent).toContain('encypher-c2pa');

    (el.querySelector('[data-testid="cockpit-dismiss-dropzone-error-btn"]') as HTMLButtonElement).click();
    expect(dismissSpy).toHaveBeenCalledTimes(1);

    (el.querySelector('[data-testid="cockpit-dismiss-remediation-btn"]') as HTMLButtonElement).click();
    fixture.detectChanges();
    expect(el.querySelector('[data-testid="cockpit-c2pa-remediation-banner"]')).toBeNull();
  });
});
