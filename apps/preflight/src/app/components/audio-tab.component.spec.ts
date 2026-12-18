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
    fixture.componentRef.setInput('deckA', {
      target: 'A',
      source: 'local',
      isLocalUpload: true,
      isTampered: false,
      title: 'master_48k_stereo.flac',
      fileName: 'master_48k_stereo.flac',
      mimeType: 'audio/flac',
      formatLabel: 'FLAC',
      subtitleLabel: 'Origem do Arquivo',
      subtitle: 'Upload local · FLAC',
      sizeKb: '512.0',
      sampleRateHz: 48000,
      sampleRateLabel: '48.000 Hz · Estéreo',
      compactFormatLabel: '48 kHz · FLAC',
      durationSec: 6.4,
      durationLabel: '0s - 6.4s',
      channelCount: 2,
      waveformLabel: 'Forma de Onda Decodificada (0s - 6.4s)',
      waveformPoints: [4, 24, 48],
      computedSha: 'abcd1234',
      declaredSha: scenario.ledger.target_a.sha256,
    });
    fixture.componentRef.setInput('audioMetrics', {
      source: 'analyzing',
      badgeLabel: 'Analisando PCM Local…',
      methodNote: 'Aproximação PCM local em execução no Web Worker (16 kHz mono, até 30 s).',
      cards: [
        {id: 'rms', label: 'Distância de Energia RMS', value: '…', detail: 'PCM local', tone: 'neutral'},
      ],
      errorDetail: null,
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const deckAEl = el.querySelector('[data-testid="audio-deck-A"]')!;

    expect(el.querySelector('[data-testid="audio-deck-A-title"]')?.textContent).toContain('master_48k_stereo.flac');
    expect(el.querySelector('[data-testid="audio-deck-A-subtitle"]')?.textContent?.trim()).toBe('Upload local · FLAC');
    expect(deckAEl.textContent).not.toContain(scenario.ledger.target_a.artist);
    expect(deckAEl.textContent).not.toContain('44.100 Hz · 16-bit PCM');
    expect(deckAEl.textContent).not.toContain('Osciloscópio PCM (0s - 3.2s)');
    expect(el.querySelector('[data-testid="audio-deck-A-sample-rate"]')?.textContent?.trim()).toBe('48.000 Hz · Estéreo');
    expect(el.querySelector('[data-testid="audio-deck-A-waveform-label"]')?.textContent?.trim()).toBe(
      'Forma de Onda Decodificada (0s - 6.4s)',
    );
    expect(el.querySelector('[data-testid="audio-deck-A-download-btn"]')?.textContent).toContain('Baixar FLAC');

    // Analyzing state shows calm analyzing banner and NEVER renders amber unmeasured warning banner
    expect(el.querySelector('[data-testid="audio-metrics-source-badge"]')?.textContent?.trim()).toBe(
      'Analisando PCM Local…',
    );
    expect(el.querySelector('[data-testid="audio-metrics-analyzing-banner"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="audio-metrics-unmeasured-banner"]')).toBeNull();
  });
});
