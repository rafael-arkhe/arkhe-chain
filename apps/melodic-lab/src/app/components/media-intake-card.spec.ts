import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { provideMelodicLabIcons } from '../icons/melodic-lab-icons';
import {
  IngestedAudioResult,
  MediaIngestionOptions,
  MediaIngestionProgress,
  MediaIngestionService,
} from '../services/media-ingestion.service';
import { MediaIntakeCard } from './media-intake-card';

function makeAudioResult(overrides: Partial<IngestedAudioResult> = {}): IngestedAudioResult {
  return {
    kind: 'audio',
    fileName: 'vocal_take.wav',
    sha256: 'a1b2c3d4'.repeat(8),
    bpm: 120,
    durationSeconds: 8.5,
    voicedFrameRatio: 0.72,
    waveformPeaks: Array.from({ length: 64 }, (_, i) => Math.round(((i % 10) / 10) * 100) / 100),
    notes: [
      { pitch: 65, pitchName: 'F4', onset: 0, duration: 1, velocity: 90 },
      { pitch: 69, pitchName: 'A4', onset: 1, duration: 0.5, velocity: 95 },
      { pitch: 72, pitchName: 'C5', onset: 2, duration: 1.5, velocity: 100 },
    ],
    ...overrides,
  };
}

describe('MediaIntakeCard', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('streams staged progress and renders inline SVG waveform preview with note markers on .wav completion', async () => {
    let resolveIngest!: (value: IngestedAudioResult) => void;
    let capturedOnProgress: ((p: MediaIngestionProgress) => void) | undefined;

    const mockIngestion = {
      ingestFile: vi.fn((_file: File, options?: MediaIngestionOptions) => {
        capturedOnProgress = options?.onProgress;
        return new Promise<IngestedAudioResult>((resolve) => {
          resolveIngest = resolve;
        });
      }),
      estimateMidiDurationSeconds: vi.fn(() => 0),
    };

    await TestBed.configureTestingModule({
      imports: [MediaIntakeCard],
      providers: [
        provideMelodicLabIcons(),
        { provide: MediaIngestionService, useValue: mockIngestion },
      ],
    }).compileComponents();

    const fixture = TestBed.createComponent(MediaIntakeCard);
    fixture.componentRef.setInput('side', 'A');
    fixture.componentRef.setInput('accent', 'amber');
    fixture.componentRef.setInput('defaultTitle', 'Melodia Personalizada A');
    fixture.componentInstance.title.set('Melodia Personalizada A');
    fixture.detectChanges();

    const wavFile = new File([new Uint8Array([1, 2, 3, 4])], 'vocal_take.wav', {
      type: 'audio/wav',
    });
    const pending = fixture.componentInstance.handleFile(wavFile);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="ingestion-progress-panel"]')).toBeTruthy();

    capturedOnProgress?.({ stage: 'decoding', progress: 0.5, label: 'Decodificando áudio localmente…' });
    fixture.detectChanges();
    expect(el.textContent).toContain('Decodificando áudio localmente…');

    capturedOnProgress?.({ stage: 'tracking', progress: 0.6, label: 'Extraindo melodia (YIN)…' });
    fixture.detectChanges();
    const progressBar = el.querySelector('[role="progressbar"]');
    expect(progressBar?.getAttribute('aria-valuenow')).toBe('78');

    resolveIngest(makeAudioResult());
    await pending;
    fixture.detectChanges();

    expect(el.querySelector('[data-testid="ingestion-progress-panel"]')).toBeNull();
    const svg = el.querySelector('[data-testid="waveform-preview-svg"]');
    expect(svg).toBeTruthy();
    expect(el.querySelectorAll('[data-testid="waveform-bar"]').length).toBe(64);
    expect(el.querySelectorAll('[data-testid="waveform-note-marker"]').length).toBe(3);
    expect(el.querySelector('[data-testid="media-sha256-badge"]')?.textContent).toContain('ÁUDIO SHA-256');
    expect(el.querySelector('[data-testid="voiced-confidence-badge"]')?.textContent).toContain('72%');
    expect(el.querySelector('[data-testid="low-voicing-fallback"]')).toBeNull();
    expect(fixture.componentInstance.title()).toBe('vocal take');
  });

  it('cancels in-flight audio ingestion via AbortSignal when Cancelar is clicked', async () => {
    let capturedSignal: AbortSignal | undefined;

    const mockIngestion = {
      ingestFile: vi.fn((_file: File, options?: MediaIngestionOptions) => {
        capturedSignal = options?.signal;
        return new Promise<IngestedAudioResult>((_resolve, reject) => {
          options?.signal?.addEventListener('abort', () => {
            reject(new DOMException('Análise cancelada pelo usuário.', 'AbortError'));
          });
        });
      }),
      estimateMidiDurationSeconds: vi.fn(() => 0),
    };

    await TestBed.configureTestingModule({
      imports: [MediaIntakeCard],
      providers: [
        provideMelodicLabIcons(),
        { provide: MediaIngestionService, useValue: mockIngestion },
      ],
    }).compileComponents();

    const fixture = TestBed.createComponent(MediaIntakeCard);
    fixture.componentRef.setInput('side', 'B');
    fixture.componentRef.setInput('accent', 'rose');
    fixture.detectChanges();

    const wavFile = new File([new Uint8Array([1, 2, 3, 4])], 'dense_mix.wav', {
      type: 'audio/wav',
    });
    const pending = fixture.componentInstance.handleFile(wavFile);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const cancelBtn = el.querySelector<HTMLButtonElement>('[data-testid="cancel-ingestion-btn"]');
    expect(cancelBtn).toBeTruthy();
    cancelBtn?.click();

    await pending;
    fixture.detectChanges();

    expect(capturedSignal?.aborted).toBe(true);
    expect(fixture.componentInstance.isIngesting()).toBe(false);
    expect(fixture.componentInstance.media()).toBeNull();
    expect(el.querySelector('[role="alert"]')).toBeNull();
  });

  it('displays low-voicing fallback banner when voicedFrameRatio < 0.25 with working manual-edit and copy-CLI actions', async () => {
    const writeTextSpy = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextSpy },
      configurable: true,
    });

    const mockIngestion = {
      ingestFile: vi.fn().mockResolvedValue(
        makeAudioResult({
          fileName: 'full_band_mix.mp3',
          voicedFrameRatio: 0.14,
        }),
      ),
      estimateMidiDurationSeconds: vi.fn(() => 0),
    };

    await TestBed.configureTestingModule({
      imports: [MediaIntakeCard],
      providers: [
        provideMelodicLabIcons(),
        { provide: MediaIngestionService, useValue: mockIngestion },
      ],
    }).compileComponents();

    const fixture = TestBed.createComponent(MediaIntakeCard);
    fixture.componentRef.setInput('side', 'A');
    fixture.componentRef.setInput('accent', 'amber');
    fixture.detectChanges();

    const mp3File = new File([new Uint8Array([1, 2, 3, 4])], 'full_band_mix.mp3', {
      type: 'audio/mpeg',
    });
    await fixture.componentInstance.handleFile(mp3File);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const fallback = el.querySelector('[data-testid="low-voicing-fallback"]');
    expect(fallback).toBeTruthy();
    expect(fallback?.textContent).toContain('14%');

    // Action 1: Open manual note editor
    expect(fixture.componentInstance.showManual()).toBe(false);
    const manualBtn = el.querySelector<HTMLButtonElement>('[data-testid="fallback-manual-notes-btn"]');
    manualBtn?.click();
    fixture.detectChanges();
    expect(fixture.componentInstance.showManual()).toBe(true);

    // Action 2: Copy CLI command for Demucs vocal separation
    const copyBtn = el.querySelector<HTMLButtonElement>('[data-testid="fallback-copy-cli-btn"]');
    copyBtn?.click();
    await fixture.whenStable();
    fixture.detectChanges();

    expect(writeTextSpy).toHaveBeenCalledTimes(1);
    expect(writeTextSpy.mock.calls[0][0]).toContain('arkhe_melodic_pipeline.py');
    expect(writeTextSpy.mock.calls[0][0]).toContain('full_band_mix.mp3');
    expect(copyBtn?.textContent).toContain('Comando copiado!');
  });
});
