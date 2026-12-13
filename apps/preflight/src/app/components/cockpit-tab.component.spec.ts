import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {buildSampleScenarios} from '../services/sample-ledgers';
import {PreflightVerificationReport} from '../models/arkhe.types';
import {CockpitTabComponent} from './cockpit-tab.component';

describe('CockpitTabComponent', () => {
  const scenarios = buildSampleScenarios();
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
    await TestBed.configureTestingModule({
      imports: [CockpitTabComponent],
      providers: [providePreflightIcons()],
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
    fixture.componentInstance.selectScenario.subscribe(selectSpy);
    fixture.componentInstance.openAudioTab.subscribe(openAudioSpy);

    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('Aprovado para Release');
    expect(el.textContent).toContain('defesas criptográficas da v23');

    const buttons = Array.from(el.querySelectorAll('button'));
    const scenarioBtn = buttons.find(b => b.textContent?.includes(scenarios[1].name));
    expect(scenarioBtn).toBeTruthy();
    scenarioBtn!.click();
    expect(selectSpy).toHaveBeenCalledWith(scenarios[1].id);

    const audioBtn = buttons.find(b => b.textContent?.includes('Abrir Laboratório Completo'));
    expect(audioBtn).toBeTruthy();
    audioBtn!.click();
    expect(openAudioSpy).toHaveBeenCalledTimes(1);

    // WCAG 2.2 consolidated primitive checks
    const dropzoneSection = el.querySelector('arkhe-file-upload section.arkhe-file-upload-dropzone');
    expect(dropzoneSection).toBeTruthy();
    expect(dropzoneSection?.getAttribute('aria-label')?.trim().length).toBeGreaterThan(0);

    const activeScenarioBtn = buttons.find(b => b.textContent?.includes(scenarios[0].name));
    expect(activeScenarioBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(scenarioBtn?.getAttribute('aria-pressed')).toBe('false');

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
  });
});
