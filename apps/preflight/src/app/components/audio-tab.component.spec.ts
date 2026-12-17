import {LiveAnnouncer} from '@angular/cdk/a11y';
import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {buildSampleScenarios} from '../services/sample-ledgers';
import {AudioComparativeMetricsView} from '../models/tab-views.types';
import {AudioTabComponent} from './audio-tab.component';

describe('AudioTabComponent', () => {
  const scenario = buildSampleScenarios()[0];
  let announceSpy: ReturnType<typeof vi.fn>;

  const ledgerMetrics: AudioComparativeMetricsView = {
    source: 'ledger',
    sourceLabel: 'Fonte: Ledger',
    reason: null,
    clapCosine: '0.8872',
    pitchContourDtw: '0.942',
    harmonicChromaCorrelation: '0.891',
    rhythmOnsetIou: '0.835',
    melodicStatus: 'calibrated_match',
  };

  const unmeasuredMetrics: AudioComparativeMetricsView = {
    source: 'unmeasured',
    sourceLabel: 'Não medido',
    reason: 'Áudio local carregado em Deck A. SHA-256 divergente do ledger em Deck A (I1a).',
    clapCosine: 'Não medido',
    pitchContourDtw: 'Não medido',
    harmonicChromaCorrelation: 'Não medido',
    rhythmOnsetIou: 'Não medido',
    melodicStatus: null,
  };

  beforeEach(async () => {
    announceSpy = vi.fn().mockResolvedValue(undefined);
    await TestBed.configureTestingModule({
      imports: [AudioTabComponent],
      providers: [
        providePreflightIcons(),
        {provide: LiveAnnouncer, useValue: {announce: announceSpy}},
      ],
    }).compileComponents();
  });

  it('renders both waveform decks, live ledger metrics without hardcoded literals, and emits playback/tamper events', () => {
    const fixture = TestBed.createComponent(AudioTabComponent);
    fixture.componentRef.setInput('currentlyPlaying', null);
    fixture.componentRef.setInput('audioPlayProgress', 0);
    fixture.componentRef.setInput('currentLedger', scenario.ledger);
    fixture.componentRef.setInput('audioAComputedSha', scenario.ledger.target_a.sha256);
    fixture.componentRef.setInput('audioBComputedSha', scenario.ledger.target_b.sha256);
    fixture.componentRef.setInput('audioASizeKb', '128.0');
    fixture.componentRef.setInput('audioBSizeKb', '128.0');
    fixture.componentRef.setInput('audioAWaveformPoints', [10, 20, 30]);
    fixture.componentRef.setInput('audioBWaveformPoints', [15, 25, 35]);
    fixture.componentRef.setInput('audioMetrics', ledgerMetrics);
    fixture.detectChanges();

    const playSpy = vi.fn();
    const tamperSpy = vi.fn();
    fixture.componentInstance.playAudio.subscribe(playSpy);
    fixture.componentInstance.tamperAudio.subscribe(tamperSpy);

    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('Match I1a');
    expect(el.textContent).toContain('Match I1b');
    expect(el.querySelector('[data-testid="audio-metrics-source-badge"]')?.textContent?.trim()).toBe(
      'Fonte: Ledger',
    );
    expect(el.querySelector('[data-testid="audio-metrics-unmeasured-banner"]')).toBeNull();
    expect(el.querySelector('[data-testid="metric-clap-cosine"]')?.textContent?.trim()).toBe('0.8872');
    expect(el.querySelector('[data-testid="metric-pitch-contour"]')?.textContent?.trim()).toBe('0.942');
    expect(el.querySelector('[data-testid="metric-harmonic-chroma"]')?.textContent?.trim()).toBe('0.891');
    expect(el.querySelector('[data-testid="metric-rhythm-onset"]')?.textContent?.trim()).toBe('0.835');
    expect(el.textContent).not.toContain('0.042');
    expect(el.textContent).not.toContain('0.912');
    expect(el.textContent).not.toContain('0.884');
    expect(el.textContent).not.toContain('1.275');
    expect(el.querySelectorAll('arkhe-file-upload input[type="file"]').length).toBe(2);
    expect(el.querySelector('arkhe-icon-button button[aria-label="Restaurar áudio padrão do Deck A"]')).toBeTruthy();
    expect(el.querySelector('arkhe-icon-button button[aria-label="Restaurar áudio padrão do Deck B"]')).toBeTruthy();

    const playButtons = Array.from(el.querySelectorAll('button')).filter(b =>
      b.textContent?.includes('Reproduzir Faixa')
    );
    expect(playButtons.length).toBe(2);
    playButtons[0].click();
    playButtons[1].click();
    expect(playSpy).toHaveBeenNthCalledWith(1, 'A');
    expect(playSpy).toHaveBeenNthCalledWith(2, 'B');

    const tamperButtons = Array.from(el.querySelectorAll('button')).filter(b =>
      b.textContent?.includes('Adulterar')
    );
    tamperButtons[0].click();
    expect(tamperSpy).toHaveBeenCalledWith('A');

    const restoreSpy = vi.fn();
    fixture.componentInstance.restoreAudio.subscribe(restoreSpy);
    const restoreDeckA = el.querySelector(
      'button[aria-label="Restaurar áudio padrão do Deck A"]'
    ) as HTMLButtonElement;
    const restoreDeckB = el.querySelector(
      'button[aria-label="Restaurar áudio padrão do Deck B"]'
    ) as HTMLButtonElement;
    expect(restoreDeckA).toBeTruthy();
    expect(restoreDeckB).toBeTruthy();
    expect(restoreDeckA.querySelector('mat-icon')?.getAttribute('aria-hidden')).toBe('true');
    expect(restoreDeckB.querySelector('mat-icon')?.getAttribute('aria-hidden')).toBe('true');
    restoreDeckA.click();
    restoreDeckB.click();
    expect(restoreSpy).toHaveBeenNthCalledWith(1, 'A');
    expect(restoreSpy).toHaveBeenNthCalledWith(2, 'B');
  });

  it('replaces ledger scores with an explicit unmeasured banner when audioMetrics source is unmeasured', () => {
    const fixture = TestBed.createComponent(AudioTabComponent);
    fixture.componentRef.setInput('currentlyPlaying', null);
    fixture.componentRef.setInput('audioPlayProgress', 0);
    fixture.componentRef.setInput('currentLedger', scenario.ledger);
    fixture.componentRef.setInput('audioAComputedSha', scenario.ledger.target_a.sha256);
    fixture.componentRef.setInput('audioBComputedSha', scenario.ledger.target_b.sha256);
    fixture.componentRef.setInput('audioASizeKb', '128.0');
    fixture.componentRef.setInput('audioBSizeKb', '128.0');
    fixture.componentRef.setInput('audioAWaveformPoints', [10, 20, 30]);
    fixture.componentRef.setInput('audioBWaveformPoints', [15, 25, 35]);
    fixture.componentRef.setInput('audioMetrics', ledgerMetrics);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const statusRegion = el.querySelector(
      'arkhe-status-region[data-testid="audio-metrics-status-region"]',
    );
    expect(statusRegion).toBeTruthy();
    expect(statusRegion?.querySelector('[role="status"][aria-live="polite"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="audio-metrics-unmeasured-banner"]')).toBeNull();
    expect(announceSpy).not.toHaveBeenCalled();

    fixture.componentRef.setInput('audioAComputedSha', 'deadbeef');
    fixture.componentRef.setInput('audioMetrics', unmeasuredMetrics);
    fixture.detectChanges();

    const banner = statusRegion?.querySelector('[data-testid="audio-metrics-unmeasured-banner"]');
    expect(banner).toBeTruthy();
    expect(banner?.textContent).toContain('Métricas comparativas não medidas');
    expect(banner?.textContent).toContain('Áudio local carregado em Deck A');
    expect(announceSpy).toHaveBeenCalledWith(
      expect.stringContaining('Métricas comparativas não medidas para o áudio atual'),
      'polite',
    );
    expect(announceSpy).toHaveBeenCalledWith(
      expect.stringContaining('Áudio local carregado em Deck A'),
      'polite',
    );
    expect(el.querySelector('[data-testid="audio-metrics-source-badge"]')?.textContent?.trim()).toBe('Não medido');
    expect(el.querySelector('[data-testid="metric-clap-cosine"]')?.textContent?.trim()).toBe('Não medido');
    expect(el.querySelector('[data-testid="metric-pitch-contour"]')?.textContent?.trim()).toBe('Não medido');
    expect(el.textContent).not.toContain('0.8872');
    expect(el.textContent).not.toContain('0.942');
    expect(el.textContent).not.toContain('0.042');
    expect(el.textContent).not.toContain('0.912');
  });
});
