import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { provideMelodicLabIcons } from '../icons/melodic-lab-icons';
import {
  IngestedAudioResult,
  MediaIngestionOptions,
  MediaIngestionProgress,
  MediaIngestionService,
} from '../services/media-ingestion.service';
import { CLI_COPY_RESET_MS, MediaIntakeCard, escapeCliArg } from './media-intake-card';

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
    vi.useRealTimers();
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

  it('announces discrete stages without percentage ticks, handles repeated CLI copy, and omits conditional role="status"', async () => {
    const writeTextSpy = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextSpy },
      configurable: true,
    });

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
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const liveHost = el.querySelector('arkhe-status-region[data-testid="media-intake-status-live"]');
    expect(liveHost).toBeTruthy();
    const statusNode = liveHost?.querySelector('[role="status"][aria-live="polite"]');
    expect(statusNode).toBeTruthy();

    const wavFile = new File([new Uint8Array([1, 2, 3, 4])], 'low_voice.wav', { type: 'audio/wav' });
    const pending = fixture.componentInstance.handleFile(wavFile);
    fixture.detectChanges();

    const initialAnnouncement = statusNode?.textContent?.trim() ?? '';
    expect(initialAnnouncement.length).toBeGreaterThan(0);
    expect(initialAnnouncement).not.toMatch(/\d+%/);

    // Same-stage numeric progress tick must not inject % into live region
    capturedOnProgress?.({ stage: 'hashing', progress: 0.9, label: 'Calculando hash SHA-256 (90%)…' });
    fixture.detectChanges();
    expect(statusNode?.textContent?.trim()).toBe(initialAnnouncement);

    // Discrete stage transitions update the live region without numeric progress ticks
    capturedOnProgress?.({ stage: 'decoding', progress: 0.5, label: 'Decodificando áudio localmente…' });
    fixture.detectChanges();
    expect(statusNode?.textContent).toContain('Decodificando áudio localmente…');
    expect(statusNode?.textContent).not.toMatch(/\d+%/);

    capturedOnProgress?.({ stage: 'tracking', progress: 0.8, label: 'Extraindo melodia (YIN)…' });
    fixture.detectChanges();
    expect(statusNode?.textContent).toContain('Extraindo melodia (YIN)…');
    expect(statusNode?.textContent).not.toMatch(/\d+%/);

    resolveIngest(makeAudioResult({ fileName: 'low_voice.wav', voicedFrameRatio: 0.14 }));
    await pending;
    fixture.detectChanges();

    // Conditional low-voicing banner must not declare role="status"
    const fallback = el.querySelector('[data-testid="low-voicing-fallback"]');
    expect(fallback).toBeTruthy();
    expect(fallback?.getAttribute('role')).toBeNull();
    expect(statusNode?.textContent).toContain('14%');

    // Repeated CLI copy clears and re-announces the confirmation
    const copyBtn = el.querySelector<HTMLButtonElement>('[data-testid="fallback-copy-cli-btn"]');
    copyBtn?.click();
    await fixture.whenStable();
    fixture.detectChanges();
    const firstCopyText = statusNode?.textContent?.trim() ?? '';
    expect(firstCopyText).toMatch(/copiado/i);

    copyBtn?.click();
    await fixture.whenStable();
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();
    expect(writeTextSpy).toHaveBeenCalledTimes(2);
    expect(statusNode?.textContent?.trim()).toBe(firstCopyText);
  });

  it('restores focus via afterNextRender on openManualEditor, cancelIngestion(true), and clearMedia without stealing focus on restoreFocus=false', async () => {
    const mockIngestion = {
      ingestFile: vi.fn((_file: File, options?: MediaIngestionOptions) => {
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

    const el = fixture.nativeElement as HTMLElement;
    const titleInput = el.querySelector<HTMLInputElement>('#custom-title-b');
    titleInput?.focus();
    expect(document.activeElement?.id).toBe('custom-title-b');

    // Programmatic cancelIngestion() defaults to restoreFocus=false and does not steal focus
    const wavFile = new File([new Uint8Array([1, 2, 3, 4])], 'track_b.wav', { type: 'audio/wav' });
    const pending1 = fixture.componentInstance.handleFile(wavFile);
    fixture.detectChanges();
    fixture.componentInstance.cancelIngestion();
    await pending1;
    fixture.detectChanges();
    await fixture.whenStable();
    expect(document.activeElement?.id).toBe('custom-title-b');

    // User cancel button invokes cancelIngestion(true) and focuses #custom-midi-b after render
    const pending2 = fixture.componentInstance.handleFile(wavFile);
    fixture.detectChanges();
    const cancelBtn = el.querySelector<HTMLButtonElement>('[data-testid="cancel-ingestion-btn"]');
    cancelBtn?.click();
    await pending2;
    fixture.detectChanges();
    await fixture.whenStable();
    expect(document.activeElement?.id).toBe('custom-midi-b');

    // openManualEditor() reveals the hidden panel and focuses #custom-notes-b after render
    fixture.componentInstance.openManualEditor();
    fixture.detectChanges();
    await fixture.whenStable();
    expect(fixture.componentInstance.showManual()).toBe(true);
    expect(document.activeElement?.id).toBe('custom-notes-b');

    // clearMedia() resets media and restores focus to #custom-midi-b after render
    fixture.componentInstance.media.set(makeAudioResult({ fileName: 'loaded_b.wav' }));
    fixture.detectChanges();
    const clearBtn = el.querySelector<HTMLButtonElement>('button[aria-label="Remover arquivo do Alvo B"]');
    clearBtn?.click();
    fixture.detectChanges();
    await fixture.whenStable();
    expect(fixture.componentInstance.media()).toBeNull();
    expect(document.activeElement?.id).toBe('custom-midi-b');
  });

  it('applies WCAG AA contrast tokens to pending pills, progressbar track, waveform bars, and dropzone', async () => {
    let resolveIngest!: (value: IngestedAudioResult) => void;
    const mockIngestion = {
      ingestFile: vi.fn(
        () =>
          new Promise<IngestedAudioResult>((resolve) => {
            resolveIngest = resolve;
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
    fixture.componentRef.setInput('side', 'B');
    fixture.componentRef.setInput('accent', 'rose');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const dropzone = el.querySelector<HTMLLabelElement>('label[for="custom-midi-b"]');
    expect(dropzone?.classList.contains('arkhe-file-upload-dropzone')).toBe(true);
    expect(dropzone?.className).not.toContain('border-slate-700');

    fixture.componentInstance.dragOver.set(true);
    fixture.detectChanges();
    expect(dropzone?.classList.contains('arkhe-file-upload-dragging')).toBe(true);
    fixture.componentInstance.dragOver.set(false);
    fixture.detectChanges();

    const wavFile = new File([new Uint8Array([1, 2, 3, 4])], 'contrast_b.wav', { type: 'audio/wav' });
    const pending = fixture.componentInstance.handleFile(wavFile);
    fixture.detectChanges();

    const progressPanel = el.querySelector('[data-testid="ingestion-progress-panel"]');
    expect(progressPanel?.innerHTML).toContain('text-slate-400');
    expect(progressPanel?.innerHTML).not.toContain('text-slate-500');
    const progressBar = progressPanel?.querySelector('[role="progressbar"]');
    expect(progressBar?.className).toContain('border-slate-500');

    resolveIngest(makeAudioResult({ fileName: 'contrast_b.wav' }));
    await pending;
    fixture.detectChanges();

    const roseBar = el.querySelector('[data-testid="waveform-bar"]');
    expect(roseBar?.getAttribute('fill')).toBe('rgba(251, 113, 133, 0.65)');

    fixture.componentRef.setInput('accent', 'amber');
    fixture.detectChanges();
    const amberBar = el.querySelector('[data-testid="waveform-bar"]');
    expect(amberBar?.getAttribute('fill')).toBe('rgba(251, 191, 36, 0.65)');
  });

  it('fails honestly without setting cliCopied when navigator.clipboard is unavailable', async () => {
    Object.defineProperty(navigator, 'clipboard', {
      value: undefined,
      configurable: true,
    });

    const mockIngestion = {
      ingestFile: vi.fn().mockResolvedValue(
        makeAudioResult({
          fileName: 'dense_mix.mp3',
          voicedFrameRatio: 0.12,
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

    fixture.componentInstance.media.set(
      makeAudioResult({ fileName: 'dense_mix.mp3', voicedFrameRatio: 0.12 }),
    );
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const statusNode = el.querySelector(
      'arkhe-status-region[data-testid="media-intake-status-live"] [role="status"]',
    );
    const copyBtn = el.querySelector<HTMLButtonElement>('[data-testid="fallback-copy-cli-btn"]');
    expect(copyBtn).toBeTruthy();

    copyBtn?.click();
    await fixture.whenStable();
    fixture.detectChanges();

    expect(fixture.componentInstance.cliCopied()).toBe(false);
    expect(fixture.componentInstance.cliCopyState()).toBe('error');
    expect(fixture.componentInstance.cliCopyError()).toMatch(/indisponível/i);
    expect(copyBtn?.textContent).not.toContain('Comando copiado!');
    expect(el.querySelector('[data-testid="fallback-copy-cli-error"]')?.textContent).toMatch(
      /indisponível/i,
    );
    expect(statusNode?.textContent).toMatch(/indisponível/i);
  });

  it('announces clipboard error and keeps cliCopied false when writeText rejects', async () => {
    const writeTextSpy = vi.fn().mockRejectedValue(new DOMException('Permission denied', 'NotAllowedError'));
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextSpy },
      configurable: true,
    });

    const mockIngestion = {
      ingestFile: vi.fn(),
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

    fixture.componentInstance.media.set(
      makeAudioResult({ fileName: 'rejected_mix.wav', voicedFrameRatio: 0.1 }),
    );
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const statusNode = el.querySelector(
      'arkhe-status-region[data-testid="media-intake-status-live"] [role="status"]',
    );
    const copyBtn = el.querySelector<HTMLButtonElement>('[data-testid="fallback-copy-cli-btn"]');

    copyBtn?.click();
    await fixture.whenStable();
    fixture.detectChanges();

    expect(writeTextSpy).toHaveBeenCalledTimes(1);
    expect(fixture.componentInstance.cliCopied()).toBe(false);
    expect(fixture.componentInstance.cliCopyState()).toBe('error');
    expect(fixture.componentInstance.cliCopyError()).toMatch(/não foi possível copiar/i);
    expect(copyBtn?.textContent).not.toContain('Comando copiado!');
    expect(el.querySelector('[data-testid="fallback-copy-cli-error"]')?.textContent).toMatch(
      /não foi possível copiar/i,
    );
    expect(statusNode?.textContent).toMatch(/não foi possível copiar/i);
  });

  it('escapes quotes and shell metacharacters in buildCliCommand()', async () => {
    const mockIngestion = {
      ingestFile: vi.fn(),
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

    const maliciousName = `track "remix" 'live' $(whoami) \`id\` ; rm -rf / \nnext.wav`;
    fixture.componentInstance.media.set(
      makeAudioResult({ fileName: maliciousName, voicedFrameRatio: 0.1 }),
    );
    fixture.detectChanges();

    const cmd = fixture.componentInstance.buildCliCommand();
    const expectedEscaped = escapeCliArg(maliciousName);

    expect(cmd).toContain(`--audio-a ${expectedEscaped}`);
    expect(cmd).not.toContain('\n');
    expect(cmd).not.toContain('\r');
    expect(expectedEscaped.startsWith("'")).toBe(true);
    expect(expectedEscaped.endsWith("'")).toBe(true);
    expect(expectedEscaped).toContain(`'\\''live'\\''`);
  });

  it('resets cliCopied state after 2500ms and clears pending timer on destroy', async () => {
    vi.useFakeTimers();
    const writeTextSpy = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextSpy },
      configurable: true,
    });

    const mockIngestion = {
      ingestFile: vi.fn(),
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

    fixture.componentInstance.media.set(
      makeAudioResult({ fileName: 'timer_test.wav', voicedFrameRatio: 0.1 }),
    );
    fixture.detectChanges();

    await fixture.componentInstance.copyCliCommand();
    fixture.detectChanges();
    expect(fixture.componentInstance.cliCopied()).toBe(true);
    expect(fixture.componentInstance.cliCopyState()).toBe('copied');

    vi.advanceTimersByTime(CLI_COPY_RESET_MS - 1);
    expect(fixture.componentInstance.cliCopied()).toBe(true);

    vi.advanceTimersByTime(1);
    fixture.detectChanges();
    expect(fixture.componentInstance.cliCopied()).toBe(false);
    expect(fixture.componentInstance.cliCopyState()).toBe('idle');

    // Trigger copy again and destroy before timeout to confirm DestroyRef clears the timer
    const clearTimeoutSpy = vi.spyOn(globalThis, 'clearTimeout');
    await fixture.componentInstance.copyCliCommand();
    expect(fixture.componentInstance.cliCopied()).toBe(true);

    fixture.destroy();
    expect(clearTimeoutSpy).toHaveBeenCalled();

    // Advancing timers past CLI_COPY_RESET_MS after destroy must not fire a stale reset callback
    vi.advanceTimersByTime(CLI_COPY_RESET_MS);
    expect(fixture.componentInstance.cliCopyState()).toBe('copied');
  });

  it('ignores in-flight clipboard writeText resolution or rejection after component destruction', async () => {
    vi.useFakeTimers();

    let resolveWrite!: () => void;
    let rejectWrite!: (reason?: unknown) => void;
    const writeTextSpy = vi
      .fn<() => Promise<void>>()
      .mockImplementationOnce(
        () =>
          new Promise<void>((resolve) => {
            resolveWrite = resolve;
          }),
      )
      .mockImplementationOnce(
        () =>
          new Promise<void>((_resolve, reject) => {
            rejectWrite = reject;
          }),
      );

    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextSpy },
      configurable: true,
    });

    const mockIngestion = {
      ingestFile: vi.fn(),
      estimateMidiDurationSeconds: vi.fn(() => 0),
    };

    await TestBed.configureTestingModule({
      imports: [MediaIntakeCard],
      providers: [
        provideMelodicLabIcons(),
        { provide: MediaIngestionService, useValue: mockIngestion },
      ],
    }).compileComponents();

    // Case 1: destroy while writeText is pending, then resolve
    const fixtureResolve = TestBed.createComponent(MediaIntakeCard);
    fixtureResolve.componentRef.setInput('side', 'A');
    fixtureResolve.componentRef.setInput('accent', 'amber');
    fixtureResolve.detectChanges();
    fixtureResolve.componentInstance.media.set(
      makeAudioResult({ fileName: 'inflight_resolve.wav', voicedFrameRatio: 0.1 }),
    );
    fixtureResolve.detectChanges();

    const pendingResolve = fixtureResolve.componentInstance.copyCliCommand();
    fixtureResolve.destroy();
    resolveWrite();
    await pendingResolve;

    expect(fixtureResolve.componentInstance.cliCopyState()).toBe('idle');
    expect(fixtureResolve.componentInstance.cliCopied()).toBe(false);
    expect(fixtureResolve.componentInstance.statusAnnouncement()).toBe('');

    // Case 2: destroy while writeText is pending, then reject
    const fixtureReject = TestBed.createComponent(MediaIntakeCard);
    fixtureReject.componentRef.setInput('side', 'B');
    fixtureReject.componentRef.setInput('accent', 'rose');
    fixtureReject.detectChanges();
    fixtureReject.componentInstance.media.set(
      makeAudioResult({ fileName: 'inflight_reject.wav', voicedFrameRatio: 0.1 }),
    );
    fixtureReject.detectChanges();

    const pendingReject = fixtureReject.componentInstance.copyCliCommand();
    fixtureReject.destroy();
    rejectWrite(new DOMException('Permission denied', 'NotAllowedError'));
    await pendingReject;

    expect(fixtureReject.componentInstance.cliCopyState()).toBe('idle');
    expect(fixtureReject.componentInstance.cliCopyError()).toBe('');
    expect(fixtureReject.componentInstance.statusAnnouncement()).toBe('');
  });

  it('distinguishes unavailable clipboard (missing writeText) from permission error', async () => {
    Object.defineProperty(navigator, 'clipboard', {
      value: {},
      configurable: true,
    });

    const mockIngestion = {
      ingestFile: vi.fn(),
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

    fixture.componentInstance.media.set(
      makeAudioResult({ fileName: 'no_write_text.wav', voicedFrameRatio: 0.1 }),
    );
    fixture.detectChanges();

    await fixture.componentInstance.copyCliCommand();
    fixture.detectChanges();

    expect(fixture.componentInstance.cliCopyState()).toBe('error');
    expect(fixture.componentInstance.cliCopyError()).toMatch(/indisponível/i);
    expect(fixture.componentInstance.cliCopyError()).not.toMatch(/permissões/i);
  });
});
