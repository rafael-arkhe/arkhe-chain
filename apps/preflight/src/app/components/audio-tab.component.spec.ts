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
    badgeLabel: 'Métricas do Ledger',
    sourceLabel: 'Fonte: Ledger',
    methodNote: 'Valores declarados no ledger verificado.',
    reason: null,
    clapCosine: '0.8872',
    pitchContourDtw: '0.942',
    harmonicChromaCorrelation: '0.891',
    rhythmOnsetIou: '0.835',
    melodicStatus: 'calibrated_match',
    cards: [
      {id: 'clap_cosine', valueTestId: 'metric-clap-cosine', label: 'Similaridade Cosseno CLAP', value: '0.8872', detail: 'Embedding neural', tone: 'cyan'},
      {id: 'pitch_contour_dtw', valueTestId: 'metric-pitch-contour', label: 'Contorno Melódico (Pitch DTW)', value: '0.942', detail: 'Correlação F0', tone: 'amber'},
      {id: 'harmonic_chroma_correlation', valueTestId: 'metric-harmonic-chroma', label: 'Correlação Harmônica (Chroma)', value: '0.891', detail: '12 classes', tone: 'purple'},
      {id: 'rhythm_onset_iou', valueTestId: 'metric-rhythm-onset', label: 'Sobreposição Rítmica (Onset IoU)', value: '0.835', detail: 'Ataques rítmicos', tone: 'emerald'},
    ],
    errorDetail: null,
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
      'Métricas do Ledger',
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

  it('binds comparative metrics dynamically without hardcoded literals across ledger, browser_dsp, and unmeasured sources', () => {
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

    const panel = el.querySelector('[data-testid="audio-comparative-metrics-panel"]')!;
    // Fail if any of the 4 legacy hardcoded literals return
    expect(panel.textContent).not.toContain('0.042');
    expect(panel.textContent).not.toContain('0.912');
    expect(panel.textContent).not.toContain('0.884');
    expect(panel.textContent).not.toContain('1.275');

    expect(el.querySelector('[data-testid="audio-metrics-source-badge"]')?.textContent?.trim()).toBe('Métricas do Ledger');
    expect(panel.textContent).toContain('0.8872');
    expect(panel.textContent).toContain('0.942');
    expect(panel.textContent).toContain('0.891');
    expect(panel.textContent).toContain('0.835');

    // Switch to browser_dsp
    fixture.componentRef.setInput('audioMetrics', {
      source: 'browser_dsp',
      badgeLabel: 'DSP Local (Navegador)',
      methodNote: 'Aproximação PCM local calculada no Web Worker (16 kHz mono) — não equivale a embeddings neurais CLAP de servidor.',
      cards: [
        {id: 'rms_energy_distance', label: 'Distância de Energia RMS', value: '0.0150', detail: 'PCM local', tone: 'neutral'},
        {id: 'zero_crossing_delta', label: 'Delta de Cruzamento por Zero', value: '0.0080', detail: 'ZCR local', tone: 'cyan'},
        {id: 'spectral_centroid_cosine', label: 'Cosseno do Centroide Espectral', value: '0.9812', detail: 'Janela Hann', tone: 'amber'},
        {id: 'chroma_correlation', label: 'Correlação Croma (12 bins)', value: '0.9245', detail: 'Chroma PCM local', tone: 'purple'},
      ],
      errorDetail: null,
    });
    fixture.detectChanges();

    expect(el.querySelector('[data-testid="audio-metrics-source-badge"]')?.textContent?.trim()).toBe('DSP Local (Navegador)');
    expect(el.querySelector('[data-testid="audio-metrics-method-note"]')?.textContent).toContain('Aproximação PCM local');
    expect(panel.textContent).toContain('0.0150');
    expect(panel.textContent).toContain('0.9812');

    // Switch to unmeasured error state
    fixture.componentRef.setInput('audioAComputedSha', 'deadbeef');
    fixture.componentRef.setInput('audioMetrics', {
      source: 'unmeasured',
      badgeLabel: 'Não Medido',
      methodNote: 'A análise DSP local PCM não pôde ser concluída.',
      reason: 'Áudio local carregado em Deck A',
      cards: [],
      errorDetail: 'Falha ao decodificar áudio via Web Audio API: formato corrompido.',
    });
    fixture.detectChanges();

    const banner = statusRegion?.querySelector('[data-testid="audio-metrics-unmeasured-banner"]');
    expect(el.querySelector('[data-testid="audio-metrics-source-badge"]')?.textContent?.trim()).toBe('Não Medido');
    expect(banner).toBeTruthy();
    expect(banner?.textContent).toContain('Métricas comparativas não medidas');
    expect(el.querySelector('[data-testid="audio-metrics-unmeasured-error"]')?.textContent).toContain('formato corrompido');
    expect(announceSpy).toHaveBeenCalledWith(
      expect.stringContaining('Métricas comparativas não medidas para o áudio atual'),
      'polite',
    );
    expect(announceSpy).toHaveBeenCalledWith(
      expect.stringContaining('formato corrompido'),
      'polite',
    );
  });

  it('renders local upload identity, real sample rate, and analyzing state without unmeasured warning', () => {
    const fixture = TestBed.createComponent(AudioTabComponent);
    fixture.componentRef.setInput('currentlyPlaying', null);
    fixture.componentRef.setInput('audioPlayProgress', 0);
    fixture.componentRef.setInput('currentLedger', scenario.ledger);
    fixture.componentRef.setInput('audioAName', 'master_session.flac');
    fixture.componentRef.setInput('audioBName', 'remix_take.m4a');
    fixture.componentRef.setInput('audioAIsLocalUpload', true);
    fixture.componentRef.setInput('audioBIsLocalUpload', true);
    fixture.componentRef.setInput('audioAMeta', {
      mimeType: 'audio/flac',
      sampleRate: 96000,
      durationSec: 12.5,
      channels: 2,
    });
    fixture.componentRef.setInput('audioBMeta', {
      mimeType: 'audio/mp4',
      sampleRate: 48000,
      durationSec: 8.4,
      channels: 2,
    });
    fixture.componentRef.setInput('audioAComputedSha', '11'.repeat(32));
    fixture.componentRef.setInput('audioBComputedSha', '22'.repeat(32));
    fixture.componentRef.setInput('audioASizeKb', '1024.0');
    fixture.componentRef.setInput('audioBSizeKb', '512.0');
    fixture.componentRef.setInput('audioAWaveformPoints', [12, 36, 44]);
    fixture.componentRef.setInput('audioBWaveformPoints', [8, 24, 40]);
    fixture.componentRef.setInput('audioMetrics', {
      source: 'analyzing',
      badgeLabel: 'Analisando PCM Local…',
      methodNote: 'Aproximação PCM local em execução no Web Worker.',
      cards: [
        {id: 'rms', label: 'Distância de Energia RMS', value: '…', detail: 'Diferença de amplitude PCM local', tone: 'neutral'},
      ],
      errorDetail: null,
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="audio-deck-a-title"]')?.textContent).toContain('master_session.flac');
    expect(el.querySelector('[data-testid="audio-deck-b-title"]')?.textContent).toContain('remix_take.m4a');
    expect(el.textContent).not.toContain(scenario.ledger.target_a.artist);
    expect(el.textContent).not.toContain(scenario.ledger.target_b.artist);
    expect(el.textContent).not.toContain('44.100 Hz · 16-bit PCM');
    expect(el.textContent).not.toContain('0s - 3.2s');

    expect(el.querySelector('[data-testid="audio-deck-a-sample-rate"]')?.textContent).toContain('96.000 Hz');
    expect(el.querySelector('[data-testid="audio-deck-b-sample-rate"]')?.textContent).toContain('48.000 Hz');
    expect(el.querySelector('[data-testid="audio-deck-a-oscilloscope-label"]')?.textContent).toContain('0s - 12.5s');
    expect(el.querySelector('[data-testid="audio-deck-b-oscilloscope-label"]')?.textContent).toContain('0s - 8.4s');

    expect(el.querySelector('[data-testid="audio-metrics-source-badge"]')?.textContent?.trim()).toBe('Analisando PCM Local…');
    expect(el.querySelector('[data-testid="audio-metrics-unmeasured-banner"]')).toBeNull();
    expect(announceSpy).not.toHaveBeenCalled();

    const downloadSpy = vi.fn();
    fixture.componentInstance.downloadAudio.subscribe(downloadSpy);
    const downloadBtns = Array.from(el.querySelectorAll('button')).filter(b =>
      b.textContent?.includes('Baixar Áudio'),
    );
    expect(downloadBtns.length).toBe(2);
    downloadBtns[0].click();
    downloadBtns[1].click();
    expect(downloadSpy).toHaveBeenNthCalledWith(1, 'A');
    expect(downloadSpy).toHaveBeenNthCalledWith(2, 'B');
  });
});
