import { ApplicationRef, Injectable } from '@angular/core';
import { NativeDialogRef, NativeDialogService } from '../shared/accessible-dialog';
import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { provideMelodicLabIcons } from '../icons/melodic-lab-icons';
import {
  CUSTOM_BENCHMARK_DIALOG_TITLE_ID,
  CustomBenchmarkModal,
} from './custom-benchmark-modal';
import { CaseHero } from './case-hero';
import { AudioPlayerBar } from './audio-player-bar';
import { PipelineStepper } from './pipeline-stepper';
import { PipelineService } from '../services/pipeline.service';
import {
  MAX_AUDIO_DURATION_SECONDS,
  MAX_UPLOAD_FILE_BYTES,
  MediaIngestionService,
} from '../services/media-ingestion.service';

@Injectable()
class TestableMediaIngestionService extends MediaIngestionService {
  mockAudioBuffer: AudioBuffer | null = null;

  protected override async decodeAudio(): Promise<AudioBuffer> {
    if (!this.mockAudioBuffer) {
      throw new Error('Mock AudioBuffer não configurado.');
    }
    return this.mockAudioBuffer;
  }

  protected override createPitchWorker(): Worker | null {
    return null;
  }
}

function synthesizeSineAudioBuffer(
  notes: { freq: number; durationSec: number }[],
  sampleRate = 22050,
): AudioBuffer {
  const totalSec = notes.reduce((acc, n) => acc + n.durationSec + 0.04, 0);
  const samples = new Float32Array(Math.ceil(totalSec * sampleRate));
  let cursor = 0;
  for (const note of notes) {
    const count = Math.floor(note.durationSec * sampleRate);
    for (let i = 0; i < count && cursor + i < samples.length; i++) {
      const t = i / sampleRate;
      const env = Math.min(1, i / 200, (count - i) / 200);
      samples[cursor + i] = 0.6 * env * Math.sin(2 * Math.PI * note.freq * t);
    }
    cursor += count + Math.floor(0.04 * sampleRate);
  }
  return makeFakeAudioBuffer(samples, sampleRate);
}

function makeFakeAudioBuffer(
  samples: Float32Array,
  sampleRate: number,
  durationOverride?: number,
): AudioBuffer {
  return {
    sampleRate,
    length: samples.length,
    duration: durationOverride ?? samples.length / sampleRate,
    numberOfChannels: 1,
    getChannelData: () => samples,
    copyFromChannel: () => undefined,
    copyToChannel: () => undefined,
  } as unknown as AudioBuffer;
}

function writeVlq(value: number): number[] {
  const bytes: number[] = [value & 0x7f];
  let v = value >> 7;
  while (v > 0) {
    bytes.unshift((v & 0x7f) | 0x80);
    v >>= 7;
  }
  return bytes;
}

function uint32BE(v: number): number[] {
  return [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
}

function uint16BE(v: number): number[] {
  return [(v >>> 8) & 0xff, v & 0xff];
}

function asciiBytes(str: string): number[] {
  return Array.from(str, (ch) => ch.charCodeAt(0));
}

function buildTrack(events: number[]): number[] {
  const withEot = [...events, 0x00, 0xff, 0x2f, 0x00];
  return [...asciiBytes('MTrk'), ...uint32BE(withEot.length), ...withEot];
}

function buildSampleMidi(bpm: number, trackSpecs: { name: string; notes: [number, number, number][] }[]): Uint8Array {
  const tpq = 480;
  const usPerBeat = Math.round(60_000_000 / bpm);
  const tempoTrack = buildTrack([
    0x00, 0xff, 0x51, 0x03,
    (usPerBeat >> 16) & 0xff,
    (usPerBeat >> 8) & 0xff,
    usPerBeat & 0xff,
  ]);

  const tracks = [tempoTrack];
  for (const spec of trackSpecs) {
    const nameBytes = asciiBytes(spec.name);
    const events: number[] = [0x00, 0xff, 0x03, ...writeVlq(nameBytes.length), ...nameBytes];
    for (const [deltaTicks, pitch, durTicks] of spec.notes) {
      events.push(...writeVlq(deltaTicks), 0x90, pitch, 100);
      events.push(...writeVlq(durTicks), 0x80, pitch, 0);
    }
    tracks.push(buildTrack(events));
  }

  const header = [
    ...asciiBytes('MThd'),
    ...uint32BE(6),
    ...uint16BE(1),
    ...uint16BE(tracks.length),
    ...uint16BE(tpq),
  ];
  return new Uint8Array([...header, ...tracks.flat()]);
}

function createFileFromBytes(bytes: Uint8Array, name: string, type = 'audio/midi'): File {
  const arrayBuf = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
  const file = new File([arrayBuf], name, { type });
  // Ensure arrayBuffer() works consistently in jsdom
  if (typeof file.arrayBuffer !== 'function') {
    Object.defineProperty(file, 'arrayBuffer', {
      value: async () => arrayBuf,
    });
  }
  return file;
}

describe('Custom melody input and MIDI upload', () => {
  const closeSpy = vi.fn();

  beforeEach(async () => {
    closeSpy.mockClear();
    await TestBed.configureTestingModule({
      imports: [CustomBenchmarkModal],
      providers: [
        provideMelodicLabIcons(),
        { provide: NativeDialogRef, useValue: { close: closeSpy } },
        { provide: MediaIngestionService, useClass: TestableMediaIngestionService },
      ],
    }).compileComponents();
  });

  it('preserves flats, rejects malformed/oversized/out-of-range sequences, and isolates preset metadata', () => {
    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    const component = fixture.componentInstance;
    component.notesInputA.set('Bb4 Db4');
    component.notesInputB.set('70 61');
    component.applyCustom();
    expect(component.error()).toBe('');
    expect(closeSpy).toHaveBeenCalledTimes(1);
    expect(component.pipeline.isCustomSession()).toBe(true);
    expect(component.pipeline.activeTargetA().notes.map(note => note.pitch)).toEqual([70, 61]);
    expect(component.pipeline.activeTargetA().year).toBeNull();
    expect(component.pipeline.activeTargetA().recording.mbid).toBe('');
    expect(component.pipeline.activeTargetA().recording.isrcs).toEqual([]);
    expect(component.pipeline.activeTargetA().deezer).toBeNull();

    const previous = component.pipeline.activeTargetA();
    for (const invalid of ['nonsense C4', '128 60', 'C4', Array(129).fill('C4').join(' ')]) {
      component.notesInputA.set(invalid);
      component.applyCustom();
      expect(component.error()).not.toBe('');
      expect(component.pipeline.activeTargetA()).toBe(previous);
    }
  });

  it('exposes linked heading id, labeled close button, and explicit labels for all inputs', () => {
    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;

    const heading = el.querySelector(`#${CUSTOM_BENCHMARK_DIALOG_TITLE_ID}`);
    expect(heading?.textContent).toContain('Comparador Melódico Personalizado');
    // Verify both Target A and Target B render via MediaIntakeCard side by side in max-w-[860px] dialog
    expect(el.querySelectorAll('app-media-intake-card').length).toBe(2);
    expect(el.innerHTML).toContain('max-w-[860px]');
    expect(el.innerHTML).toContain('md:grid-cols-2');

    const closeBtn = el.querySelector<HTMLButtonElement>(
      'button[aria-label="Fechar comparador melódico personalizado"]',
    );
    expect(closeBtn).toBeTruthy();
    closeBtn?.click();
    expect(closeSpy).toHaveBeenCalledTimes(1);

    const inputs = Array.from(el.querySelectorAll<HTMLInputElement>('input'));
    expect(inputs.length).toBe(8);
    for (const input of inputs) {
      expect(input.id).toBeTruthy();
      const label = el.querySelector<HTMLLabelElement>(`label[for="${input.id}"]`);
      expect(label?.textContent?.trim().length).toBeGreaterThan(0);
    }

    const fileInputA = el.querySelector<HTMLInputElement>('#custom-midi-a');
    const fileInputB = el.querySelector<HTMLInputElement>('#custom-midi-b');
    for (const ext of ['.mid', '.midi', '.wav', '.mp3', '.ogg', '.flac']) {
      expect(fileInputA?.accept).toContain(ext);
      expect(fileInputB?.accept).toContain(ext);
    }
  });

  it('uploads multi-track MIDI files for Target A and B, preserves real durations/BPM, computes SHA-256, and isolates report metadata', async () => {
    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    const component = fixture.componentInstance;

    const midiBytesA = buildSampleMidi(118, [
      { name: 'Vocal', notes: [[0, 60, 480], [240, 64, 240], [0, 67, 720]] },
      { name: 'Piano', notes: [[0, 72, 960], [0, 74, 480]] },
    ]);
    const midiBytesB = buildSampleMidi(124, [
      { name: 'Lead', notes: [[0, 62, 480], [240, 66, 240], [0, 69, 720]] },
    ]);

    await component.handleMediaFile('A', createFileFromBytes(midiBytesA, 'melodia_a.mid'));
    await component.handleMediaFile('B', createFileFromBytes(midiBytesB, 'melodia_b.mid'));
    fixture.detectChanges();

    expect(component.error()).toBe('');
    expect(component.midiA()?.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(component.midiB()?.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(component.trackOptionsA()).toHaveLength(2);

    // Switch Target A track to Piano (index 1) and back to Vocal (index 0)
    component.onTrackChange('A', '1');
    expect(component.activeTrackA()?.name).toBe('Piano');
    component.onTrackChange('A', '0');
    expect(component.activeTrackA()?.name).toBe('Vocal');

    component.applyCustom();
    expect(closeSpy).toHaveBeenCalledTimes(1);

    const targetA = component.pipeline.activeTargetA();
    const targetB = component.pipeline.activeTargetB();
    expect(targetA.bpm).toBe(118);
    expect(targetB.bpm).toBe(124);
    expect(targetA.source).toBe('uploaded_midi');
    expect(targetB.source).toBe('uploaded_midi');
    expect(targetA.notes[0].duration).toBe(1);
    expect(targetA.notes[1].onset).toBe(1.5);
    expect(targetA.notes[1].duration).toBe(0.5);

    const report = component.pipeline.generatedReport();
    expect(report.identity_stage.status).toBe('not_run_custom_upload');
    expect(report.target_a.year).toBeNull();
    expect(report.target_b.year).toBeNull();
    expect(report.target_a.mbid).toBeNull();
    expect(report.target_b.mbid).toBeNull();
    expect(report.target_a.isrcs).toBeNull();
    expect(report.target_a.iswcs).toBeNull();
    expect(report.target_a.composers).toBeNull();
    expect(report.target_a.deezer).toBeNull();
    expect(report.similarity.melodic.a.source).toBe('uploaded_midi');
    expect(report.similarity.melodic.b.source).toBe('uploaded_midi');
    expect(report.similarity.melodic.a.midi_sha256).toBe(targetA.midiSha256);
    expect(report.similarity.melodic.b.midi_sha256).toBe(targetB.midiSha256);
  });

  it('ingests .wav audio via MediaIntakeCard, renders SVG waveform preview, and populates PipelineService, CaseHero, and buildReport with browser_audio_yin and verified sha256', async () => {
    const ingestion = TestBed.inject(MediaIngestionService) as TestableMediaIngestionService;
    ingestion.mockAudioBuffer = synthesizeSineAudioBuffer([
      { freq: 440.0, durationSec: 0.25 },
      { freq: 523.25, durationSec: 0.35 },
      { freq: 587.33, durationSec: 0.3 },
    ]);

    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    const component = fixture.componentInstance;
    fixture.detectChanges();

    const wavFileA = createFileFromBytes(
      new Uint8Array(asciiBytes('RIFF0000WAVEfmt_vocal_a')),
      'vocal_a.wav',
      'audio/wav',
    );
    const wavFileB = createFileFromBytes(
      new Uint8Array(asciiBytes('RIFF0000WAVEfmt_vocal_b')),
      'vocal_b.wav',
      'audio/wav',
    );

    await component.handleMediaFile('A', wavFileA);
    await component.handleMediaFile('B', wavFileB);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const svgs = el.querySelectorAll('[data-testid="waveform-preview-svg"]');
    expect(svgs.length).toBe(2);
    expect(el.querySelectorAll('[data-testid="waveform-note-marker"]').length).toBeGreaterThanOrEqual(4);

    component.applyCustom();
    expect(closeSpy).toHaveBeenCalledTimes(1);

    const targetA = component.pipeline.activeTargetA();
    const targetB = component.pipeline.activeTargetB();
    expect(targetA.source).toBe('browser_audio_yin');
    expect(targetB.source).toBe('browser_audio_yin');
    expect(targetA.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(targetB.sha256).toMatch(/^[0-9a-f]{64}$/);

    const report = component.pipeline.generatedReport();
    expect(report.identity_stage.status).toBe('not_run_custom_upload');
    expect(report.target_a.sha256).toBe(targetA.sha256);
    expect(report.target_b.sha256).toBe(targetB.sha256);
    expect(report.similarity.melodic.a.source).toBe('browser_audio_yin');
    expect(report.similarity.melodic.b.source).toBe('browser_audio_yin');

    const heroFixture = TestBed.createComponent(CaseHero);
    heroFixture.detectChanges();
    const heroText = (heroFixture.nativeElement as HTMLElement).textContent ?? '';
    expect(heroText).toContain('ÁUDIO LOCAL (YIN)');
    expect(heroText).toContain('browser_audio_yin');
    expect(heroText).toContain('ÁUDIO SHA-256');
    expect(heroText).toContain(targetA.sha256.slice(0, 8));
    expect(heroText).not.toContain('1972');
    expect(heroText).not.toContain('BRBMG7200042');
  });

  it('aborts in-flight audio ingestion via AbortSignal when cancel is clicked and disables submit while processing', async () => {
    const ingestion = TestBed.inject(MediaIngestionService) as TestableMediaIngestionService;
    let capturedSignal: AbortSignal | undefined;

    vi.spyOn(ingestion, 'ingestFile').mockImplementation(
      (_file, options) =>
        new Promise((_resolve, reject) => {
          capturedSignal = options?.signal;
          options?.signal?.addEventListener(
            'abort',
            () => reject(new DOMException('Análise cancelada pelo usuário.', 'AbortError')),
            { once: true },
          );
        }),
    );

    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    const component = fixture.componentInstance;
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;

    const wavFile = createFileFromBytes(new Uint8Array([1, 2, 3, 4]), 'long_analysis.wav', 'audio/wav');
    const pending = component.handleMediaFile('A', wavFile);
    fixture.detectChanges();

    expect(el.querySelector('[data-testid="ingestion-progress-panel"]')).toBeTruthy();

    const submitBtn = Array.from(el.querySelectorAll<HTMLButtonElement>('button')).find((btn) =>
      btn.textContent?.includes('Aplicar ao Pipeline e Executar S-W'),
    );
    expect(submitBtn?.disabled).toBe(true);

    const cancelBtn = el.querySelector<HTMLButtonElement>('[data-testid="cancel-ingestion-btn"]');
    expect(cancelBtn).toBeTruthy();
    cancelBtn?.click();

    await pending;
    fixture.detectChanges();

    expect(capturedSignal?.aborted).toBe(true);
    expect(component.isBusy()).toBe(false);
    expect(component.mediaA()).toBeNull();
    expect(component.error()).toBe('');
    expect(el.querySelector('[role="alert"]')).toBeNull();
    expect(el.querySelector('label[for="custom-midi-a"]')).toBeTruthy();
    expect(submitBtn?.disabled).toBe(false);
    expect(closeSpy).not.toHaveBeenCalled();
  });

  it('keeps previous valid targets intact and displays role="alert" for invalid formats, oversized files, >120s audio, unvoiced audio, and corrupt MIDI', async () => {
    const ingestion = TestBed.inject(MediaIngestionService) as TestableMediaIngestionService;
    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    const component = fixture.componentInstance;
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;

    // Seed Target A with a valid MIDI file
    const validMidi = buildSampleMidi(120, [
      { name: 'Vocal', notes: [[0, 60, 480], [0, 64, 480]] },
    ]);
    await component.handleMediaFile('A', createFileFromBytes(validMidi, 'valid_a.mid'));
    const previousA = component.mediaA();
    expect(previousA?.kind).toBe('midi');

    // 1. Unsupported format
    const txtFile = createFileFromBytes(new Uint8Array(asciiBytes('hello')), 'notes.txt', 'text/plain');
    await component.handleMediaFile('A', txtFile);
    fixture.detectChanges();
    expect(el.querySelector('[role="alert"]')?.textContent).toMatch(/Formatos aceitos.*25 MB/i);
    expect(component.mediaA()).toBe(previousA);

    // 2. Oversized file (> 25 MB)
    const oversized = {
      name: 'huge.wav',
      size: MAX_UPLOAD_FILE_BYTES + 1,
      arrayBuffer: async () => new ArrayBuffer(0),
    } as unknown as File;
    await component.handleMediaFile('A', oversized);
    fixture.detectChanges();
    expect(el.querySelector('[role="alert"]')?.textContent).toMatch(/25 MB/i);
    expect(component.mediaA()).toBe(previousA);

    // 3. Audio exceeding 120 seconds
    ingestion.mockAudioBuffer = makeFakeAudioBuffer(
      new Float32Array(1024),
      22050,
      MAX_AUDIO_DURATION_SECONDS + 10,
    );
    const longWav = createFileFromBytes(new Uint8Array([1, 2, 3, 4]), 'long_track.wav', 'audio/wav');
    await component.handleMediaFile('A', longWav);
    fixture.detectChanges();
    expect(el.querySelector('[role="alert"]')?.textContent).toMatch(/120 segundos/i);
    expect(component.mediaA()).toBe(previousA);

    // 4. Unvoiced / silent audio
    ingestion.mockAudioBuffer = makeFakeAudioBuffer(new Float32Array(22050), 22050, 1.0);
    const silentWav = createFileFromBytes(new Uint8Array([1, 2, 3, 4]), 'silent.wav', 'audio/wav');
    await component.handleMediaFile('A', silentWav);
    fixture.detectChanges();
    expect(el.querySelector('[role="alert"]')?.textContent).toMatch(/2 notas melódicas/i);
    expect(component.mediaA()).toBe(previousA);

    // 5. Corrupted MIDI
    const corruptFile = createFileFromBytes(new Uint8Array(asciiBytes('INVALID_MIDI_BYTES')), 'corrupt.mid');
    await component.handleMediaFile('B', corruptFile);
    fixture.detectChanges();
    const alerts = Array.from(el.querySelectorAll('[role="alert"]')).map((node) => node.textContent ?? '');
    expect(alerts.some((text) => text.includes('MThd'))).toBe(true);
    expect(closeSpy).not.toHaveBeenCalled();
  });

  it('hides preset years and catalog IDs in CaseHero, AudioPlayerBar, and PipelineStepper during custom sessions', async () => {
    TestBed.resetTestingModule();
    await TestBed.configureTestingModule({
      imports: [CaseHero, AudioPlayerBar, PipelineStepper],
    }).compileComponents();

    const pipeline = TestBed.inject(PipelineService);
    const targetA = pipeline.createCustomTarget({
      id: 'A',
      title: 'Amostra A',
      artist: 'Compositor X',
      notes: [
        { pitch: 60, pitchName: 'C4', onset: 0, duration: 1 },
        { pitch: 64, pitchName: 'E4', onset: 1, duration: 0.5 },
      ],
      bpm: 118,
      midiSha256: 'a'.repeat(64),
      source: 'uploaded_midi',
    });
    const targetB = pipeline.createCustomTarget({
      id: 'B',
      title: 'Amostra B',
      artist: 'Compositor Y',
      notes: [
        { pitch: 62, pitchName: 'D4', onset: 0, duration: 1 },
        { pitch: 66, pitchName: 'F#4', onset: 1, duration: 0.5 },
      ],
      bpm: 124,
      midiSha256: 'b'.repeat(64),
      source: 'uploaded_midi',
    });
    pipeline.applyCustomTargets(targetA, targetB);

    const heroFixture = TestBed.createComponent(CaseHero);
    heroFixture.detectChanges();
    const heroText = (heroFixture.nativeElement as HTMLElement).textContent ?? '';
    expect(heroText).toContain('Amostra A');
    expect(heroText).toContain('118 BPM');
    expect(heroText).not.toContain('1972');
    expect(heroText).not.toContain('1978');
    expect(heroText).not.toContain('BRBMG7200042');
    expect(heroText).not.toContain('7be9baef');

    const audioFixture = TestBed.createComponent(AudioPlayerBar);
    audioFixture.detectChanges();
    const audioText = (audioFixture.nativeElement as HTMLElement).textContent ?? '';
    expect(audioText).toContain('118 BPM');
    expect(audioText).not.toContain('Tê-tê-têtêretê');

    const stepperFixture = TestBed.createComponent(PipelineStepper);
    stepperFixture.componentInstance.selectedStage.set(1);
    stepperFixture.detectChanges();
    const stepperText = (stepperFixture.nativeElement as HTMLElement).textContent ?? '';
    expect(stepperText).toContain('Não consultado (sessão personalizada)');
    expect(stepperText).not.toContain('T-034.524.789-2');
    expect(stepperText).not.toContain('1972-10-15');
  });

  it('exposes visible keyboard focus ring classes on both empty dropzone and populated Trocar MIDI labels', async () => {
    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    const component = fixture.componentInstance;
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;

    // Empty dropzone state
    const emptyLabelA = el.querySelector<HTMLLabelElement>('label[for="custom-midi-a"]');
    const emptyLabelB = el.querySelector<HTMLLabelElement>('label[for="custom-midi-b"]');
    expect(emptyLabelA).toBeTruthy();
    expect(emptyLabelB).toBeTruthy();
    expect(emptyLabelA?.querySelector('input#custom-midi-a.sr-only')).toBeTruthy();
    expect(emptyLabelB?.querySelector('input#custom-midi-b.sr-only')).toBeTruthy();
    expect(emptyLabelA?.className).toContain('focus-within:ring-2');
    expect(emptyLabelA?.className).toContain('focus-within:ring-amber-400');
    expect(emptyLabelA?.className).toContain('focus-within:outline-2');
    expect(emptyLabelA?.className).toContain('focus-within:outline-offset-2');
    expect(emptyLabelB?.className).toContain('focus-within:ring-2');
    expect(emptyLabelB?.className).toContain('focus-within:ring-rose-400');
    expect(emptyLabelB?.className).toContain('focus-within:outline-2');
    expect(emptyLabelB?.className).toContain('focus-within:outline-offset-2');

    // Populated Trocar state
    const midiBytesA = buildSampleMidi(118, [
      { name: 'Vocal', notes: [[0, 60, 480], [240, 64, 240]] },
    ]);
    const midiBytesB = buildSampleMidi(124, [
      { name: 'Lead', notes: [[0, 62, 480], [240, 66, 240]] },
    ]);
    await component.handleMediaFile('A', createFileFromBytes(midiBytesA, 'melodia_a.mid'));
    await component.handleMediaFile('B', createFileFromBytes(midiBytesB, 'melodia_b.mid'));
    fixture.detectChanges();

    const populatedLabelA = el.querySelector<HTMLLabelElement>('label[for="custom-midi-a"]');
    const populatedLabelB = el.querySelector<HTMLLabelElement>('label[for="custom-midi-b"]');
    expect(populatedLabelA?.textContent?.trim()).toBe('Trocar');
    expect(populatedLabelB?.textContent?.trim()).toBe('Trocar');
    expect(populatedLabelA?.querySelector('input#custom-midi-a.sr-only')).toBeTruthy();
    expect(populatedLabelB?.querySelector('input#custom-midi-b.sr-only')).toBeTruthy();
    expect(populatedLabelA?.className).toContain('focus-within:ring-2');
    expect(populatedLabelA?.className).toContain('focus-within:ring-amber-400');
    expect(populatedLabelA?.className).toContain('focus-within:outline-2');
    expect(populatedLabelA?.className).toContain('focus-within:outline-offset-2');
    expect(populatedLabelB?.className).toContain('focus-within:ring-2');
    expect(populatedLabelB?.className).toContain('focus-within:ring-rose-400');
    expect(populatedLabelB?.className).toContain('focus-within:outline-2');
    expect(populatedLabelB?.className).toContain('focus-within:outline-offset-2');
    expect(el.querySelectorAll('input').length).toBe(8);
  });

  it('announces intake status, restores focus on cancel/clear/manual edit, and meets AA contrast in CustomBenchmarkModal', async () => {
    const writeTextSpy = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: writeTextSpy },
      configurable: true,
    });

    const ingestion = TestBed.inject(MediaIngestionService) as TestableMediaIngestionService;
    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    const component = fixture.componentInstance;
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;

    // Persistent visually-hidden live regions mounted upfront on both cards
    const liveRegions = el.querySelectorAll('arkhe-status-region[data-testid="media-intake-status-live"]');
    expect(liveRegions.length).toBe(2);
    const liveRegionA = liveRegions[0].querySelector('[role="status"][aria-live="polite"]');
    const liveRegionB = liveRegions[1].querySelector('[role="status"][aria-live="polite"]');
    expect(liveRegionA).toBeTruthy();
    expect(liveRegionB).toBeTruthy();

    // SC 1.4.11: empty dropzone uses shared .arkhe-file-upload-dropzone without border-slate-700
    const emptyLabelA = el.querySelector<HTMLLabelElement>('label[for="custom-midi-a"]');
    expect(emptyLabelA?.classList.contains('arkhe-file-upload-dropzone')).toBe(true);
    expect(emptyLabelA?.className).not.toContain('border-slate-700');

    // In-flight ingestion: verify contrast tokens, discrete stage announcements, and cancel focus restoration
    let capturedOnProgress: ((p: { stage: 'hashing' | 'decoding' | 'tracking'; progress: number; label: string }) => void) | undefined;
    const cancelSpy = vi.spyOn(ingestion, 'ingestFile').mockImplementation(
      (_file, options) => {
        capturedOnProgress = options?.onProgress;
        return new Promise((_resolve, reject) => {
          options?.signal?.addEventListener(
            'abort',
            () => reject(new DOMException('Análise cancelada pelo usuário.', 'AbortError')),
            { once: true },
          );
        });
      },
    );

    const wavFileA = createFileFromBytes(new Uint8Array([1, 2, 3, 4]), 'cancel_test.wav', 'audio/wav');
    const pendingCancel = component.handleMediaFile('A', wavFileA);
    fixture.detectChanges();

    // SC 1.4.3: pending step pills use text-slate-400 (not text-slate-500)
    const progressPanel = el.querySelector('[data-testid="ingestion-progress-panel"]');
    expect(progressPanel).toBeTruthy();
    expect(progressPanel?.innerHTML).not.toContain('text-slate-500');
    expect(progressPanel?.innerHTML).toContain('text-slate-400');

    // SC 1.4.11: progressbar track has border-slate-500 boundary
    const progressBar = progressPanel?.querySelector('[role="progressbar"]');
    expect(progressBar?.className).toContain('border-slate-500');

    // Discrete stage announcement without numeric % ticks
    capturedOnProgress?.({ stage: 'decoding', progress: 0.4, label: 'Decodificando áudio localmente…' });
    fixture.detectChanges();
    expect(liveRegionA?.textContent).toContain('Decodificando áudio localmente…');
    expect(liveRegionA?.textContent).not.toMatch(/\d+%/);

    // Clicking Cancelar aborts, announces cancellation, and restores focus to #custom-midi-a after render
    const cancelBtn = progressPanel?.querySelector<HTMLButtonElement>('[data-testid="cancel-ingestion-btn"]');
    expect(cancelBtn).toBeTruthy();
    cancelBtn?.click();
    await pendingCancel;
    fixture.detectChanges();
    await fixture.whenStable();

    expect(liveRegionA?.textContent).toMatch(/cancelad/i);
    expect(document.activeElement?.id).toBe('custom-midi-a');

    // Low-voicing completion on Target B: rose waveform bars at 0.65 alpha, no conditional role="status", manual edit focus, copy CLI live announcement, clear focus restoration
    cancelSpy.mockResolvedValueOnce({
      kind: 'audio',
      fileName: 'dense_band_b.wav',
      sha256: 'b'.repeat(64),
      bpm: 120,
      durationSeconds: 6.0,
      voicedFrameRatio: 0.12,
      waveformPeaks: [0.3, 0.7, 0.5, 0.9],
      notes: [
        { pitch: 65, pitchName: 'F4', onset: 0, duration: 1, velocity: 90 },
        { pitch: 69, pitchName: 'A4', onset: 1, duration: 1, velocity: 95 },
      ],
    });

    const wavFileB = createFileFromBytes(new Uint8Array([5, 6, 7, 8]), 'dense_band_b.wav', 'audio/wav');
    await component.handleMediaFile('B', wavFileB);
    fixture.detectChanges();

    // SC 1.4.11: Target B rose SVG bars use 0.65 alpha
    const roseBars = el.querySelectorAll('app-media-intake-card:last-of-type [data-testid="waveform-bar"]');
    expect(roseBars.length).toBeGreaterThan(0);
    expect(roseBars[0].getAttribute('fill')).toBe('rgba(251, 113, 133, 0.65)');

    // SC 4.1.3: low-voicing banner does NOT mount conditional role="status"; persistent live region announces it
    const lowVoicingBanner = el.querySelector('[data-testid="low-voicing-fallback"]');
    expect(lowVoicingBanner).toBeTruthy();
    expect(lowVoicingBanner?.getAttribute('role')).toBeNull();
    expect(liveRegionB?.textContent).toContain('12%');

    // SC 2.4.3: clicking "Editar notas manualmente" reveals panel and moves focus to #custom-notes-b after render
    const manualBtn = lowVoicingBanner?.querySelector<HTMLButtonElement>('[data-testid="fallback-manual-notes-btn"]');
    manualBtn?.click();
    fixture.detectChanges();
    await fixture.whenStable();
    const notesPanelB = el.querySelector('#manual-notes-panel-b');
    expect(notesPanelB?.classList.contains('hidden')).toBe(false);
    expect(document.activeElement?.id).toBe('custom-notes-b');

    // SC 4.1.3: clicking copy CLI announces confirmation in persistent live region
    const copyBtn = lowVoicingBanner?.querySelector<HTMLButtonElement>('[data-testid="fallback-copy-cli-btn"]');
    copyBtn?.click();
    await fixture.whenStable();
    fixture.detectChanges();
    expect(liveRegionB?.textContent).toMatch(/copiado/i);

    // SC 2.4.3 & 4.1.3: clicking remove file announces removal and moves focus to #custom-midi-b after render
    const clearBtnB = el.querySelector<HTMLButtonElement>('button[aria-label="Remover arquivo do Alvo B"]');
    expect(clearBtnB).toBeTruthy();
    clearBtnB?.click();
    fixture.detectChanges();
    await fixture.whenStable();
    expect(liveRegionB?.textContent).toMatch(/removido/i);
    expect(document.activeElement?.id).toBe('custom-midi-b');
    expect(el.querySelectorAll('input').length).toBe(8);
  });

  it('blocks Escape, backdrop click, header close, and cancel button while audio/MIDI ingestion is busy', async () => {
    TestBed.resetTestingModule();
    await TestBed.configureTestingModule({
      providers: [
        provideMelodicLabIcons(),
        { provide: MediaIngestionService, useClass: TestableMediaIngestionService },
      ],
    }).compileComponents();

    const dialogService = TestBed.inject(NativeDialogService);
    const appRef = TestBed.inject(ApplicationRef);
    const ingestion = TestBed.inject(MediaIngestionService) as TestableMediaIngestionService;

    let rejectIngestion: ((err: unknown) => void) | undefined;
    vi.spyOn(ingestion, 'ingestFile').mockImplementation(
      (_file, options) =>
        new Promise((_resolve, reject) => {
          rejectIngestion = reject;
          options?.signal?.addEventListener(
            'abort',
            () => reject(new DOMException('Análise cancelada pelo usuário.', 'AbortError')),
            { once: true },
          );
        }),
    );

    const dialogRef = dialogService.open<CustomBenchmarkModal, unknown, void>(CustomBenchmarkModal, {
      ariaLabelledBy: CUSTOM_BENCHMARK_DIALOG_TITLE_ID,
      maxWidth: '58rem',
    });
    const closedSpy = vi.fn();
    dialogRef.closed.subscribe(closedSpy);

    try {
      const dialog = document.querySelector<HTMLDialogElement>('dialog.melodic-dialog');
      expect(dialog).toBeTruthy();

      const fileInputA = dialog!.querySelector<HTMLInputElement>('#custom-midi-a');
      expect(fileInputA).toBeTruthy();

      const wavFile = createFileFromBytes(new Uint8Array([1, 2, 3, 4]), 'busy_guard.wav', 'audio/wav');
      Object.defineProperty(fileInputA!, 'files', {
        value: [wavFile],
        configurable: true,
      });
      fileInputA!.dispatchEvent(new Event('change'));
      appRef.tick();

      expect(dialog!.querySelector('[data-testid="ingestion-progress-panel"]')).toBeTruthy();

      const headerCloseBtn = dialog!.querySelector<HTMLButtonElement>(
        'button[aria-label="Fechar comparador melódico personalizado"]',
      );
      const footerCancelBtn = Array.from(dialog!.querySelectorAll<HTMLButtonElement>('button')).find(
        (btn) => btn.textContent?.trim() === 'Cancelar' && btn.dataset['testid'] !== 'cancel-ingestion-btn',
      );
      expect(headerCloseBtn).toBeTruthy();
      expect(footerCancelBtn).toBeTruthy();
      expect(headerCloseBtn?.disabled).toBe(true);
      expect(footerCancelBtn?.disabled).toBe(true);

      // All dismissal paths must be blocked while ingestion is busy
      headerCloseBtn?.click();
      footerCancelBtn?.click();
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
      const cancelEvent = new Event('cancel', { cancelable: true });
      dialog!.dispatchEvent(cancelEvent);
      expect(cancelEvent.defaultPrevented).toBe(true);
      dialog!.dispatchEvent(new MouseEvent('click', { bubbles: true }));
      dialogRef.close();
      appRef.tick();

      expect(closedSpy).not.toHaveBeenCalled();
      expect(dialog!.isConnected).toBe(true);

      // Cancel in-flight ingestion so isBusy() returns to false
      const abortBtn = dialog!.querySelector<HTMLButtonElement>('[data-testid="cancel-ingestion-btn"]');
      expect(abortBtn).toBeTruthy();
      abortBtn?.click();
      await Promise.resolve();
      await Promise.resolve();
      appRef.tick();

      expect(headerCloseBtn?.disabled).toBe(false);
      expect(footerCancelBtn?.disabled).toBe(false);

      // Escape closes normally once not busy
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
      expect(closedSpy).toHaveBeenCalledTimes(1);
      expect(dialog!.isConnected).toBe(false);

      // Backdrop click, header close, and footer Cancelar also close normally when idle
      for (const action of ['backdrop', 'header', 'footer'] as const) {
        const nextRef = dialogService.open<CustomBenchmarkModal, unknown, void>(CustomBenchmarkModal, {
          ariaLabelledBy: CUSTOM_BENCHMARK_DIALOG_TITLE_ID,
          maxWidth: '58rem',
        });
        const nextClosed = vi.fn();
        nextRef.closed.subscribe(nextClosed);
        const nextDialog = document.querySelector<HTMLDialogElement>('dialog.melodic-dialog');
        expect(nextDialog).toBeTruthy();

        if (action === 'backdrop') {
          nextDialog!.dispatchEvent(new MouseEvent('click', { bubbles: true }));
        } else if (action === 'header') {
          nextDialog!
            .querySelector<HTMLButtonElement>('button[aria-label="Fechar comparador melódico personalizado"]')
            ?.click();
        } else {
          Array.from(nextDialog!.querySelectorAll<HTMLButtonElement>('button'))
            .find((btn) => btn.textContent?.trim() === 'Cancelar')
            ?.click();
        }

        expect(nextClosed).toHaveBeenCalledTimes(1);
        expect(nextDialog!.isConnected).toBe(false);
      }
    } finally {
      rejectIngestion?.(new DOMException('Cleanup', 'AbortError'));
      dialogService.closeAll({ force: true });
    }
  });
});
