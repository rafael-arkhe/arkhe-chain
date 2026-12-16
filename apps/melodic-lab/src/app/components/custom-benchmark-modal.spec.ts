import { Injectable } from '@angular/core';
import { NativeDialogRef } from '../shared/accessible-dialog';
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

function synthesizeMelodyPcm(freqsHz: number[], noteDurationSec: number, sampleRate = 22050): Float32Array {
  const gapSamples = Math.floor(sampleRate * 0.04);
  const noteSamples = Math.floor(sampleRate * noteDurationSec);
  const totalSamples = freqsHz.length * (noteSamples + gapSamples);
  const samples = new Float32Array(totalSamples);
  let offset = 0;
  for (const freq of freqsHz) {
    for (let i = 0; i < noteSamples; i++) {
      samples[offset + i] = 0.5 * Math.sin((2 * Math.PI * freq * i) / sampleRate);
    }
    offset += noteSamples + gapSamples;
  }
  return samples;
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

    await component.handleMidiFile('A', createFileFromBytes(midiBytesA, 'melodia_a.mid'));
    await component.handleMidiFile('B', createFileFromBytes(midiBytesB, 'melodia_b.mid'));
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
    expect(report.identity_stage.status).toBe('not_run_custom_session');
    expect(report.target_a.year).toBeNull();
    expect(report.target_b.year).toBeNull();
    expect(report.target_a.mbid).toBeNull();
    expect(report.target_b.mbid).toBeNull();
    expect(report.target_a.isrcs).toEqual([]);
    expect(report.target_a.iswcs).toEqual([]);
    expect(report.target_a.composers).toEqual([]);
    expect(report.target_a.deezer).toBeNull();
    expect(report.similarity.melodic.a.source).toBe('uploaded_midi');
    expect(report.similarity.melodic.b.source).toBe('uploaded_midi');
    expect(report.similarity.melodic.a.midi_sha256).toBe(targetA.midiSha256);
    expect(report.similarity.melodic.b.midi_sha256).toBe(targetB.midiSha256);
  });

  it('ingests browser .wav audio via MediaIngestionService, supports mixed audio+MIDI targets, and emits sha256 + browser_audio_yin in report and CaseHero', async () => {
    const ingestion = TestBed.inject(MediaIngestionService) as TestableMediaIngestionService;
    // Synthesize a 3-note melody (C4=261.63 Hz, E4=329.63 Hz, G4=392.00 Hz)
    const pcm = synthesizeMelodyPcm([261.63, 329.63, 392.0], 0.25, 22050);
    ingestion.mockAudioBuffer = makeFakeAudioBuffer(pcm, 22050, 1.2);

    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    const component = fixture.componentInstance;

    const wavFile = createFileFromBytes(
      new Uint8Array(asciiBytes('RIFF0000WAVEfmt_mock_pcm')),
      'vocal_demo.wav',
      'audio/wav',
    );
    const midiBytesB = buildSampleMidi(124, [
      { name: 'Lead', notes: [[0, 60, 480], [0, 64, 480], [0, 67, 480]] },
    ]);

    await component.handleMediaFile('A', wavFile);
    await component.handleMediaFile('B', createFileFromBytes(midiBytesB, 'hook_b.mid'));
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(component.error()).toBe('');
    const loadedA = component.mediaA();
    expect(loadedA?.kind).toBe('audio');
    if (loadedA?.kind === 'audio') {
      expect(loadedA.sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(loadedA.notes.length).toBeGreaterThanOrEqual(2);
      expect(el.textContent).toContain('vocal_demo.wav');
      expect(el.textContent).toContain('1.2 s');
      expect(el.textContent).toContain(`${loadedA.bpm} BPM`);
      expect(el.textContent).toContain(`${loadedA.notes.length} notas`);
      expect(el.textContent).toContain('% voz');
      expect(el.textContent).toContain(`ÁUDIO SHA-256: ${component.shortHash(loadedA.sha256)}`);
    }
    // Audio targets do not render MIDI track selector; MIDI targets still do
    expect(el.querySelector('#custom-track-a')).toBeNull();
    expect(el.querySelector('#custom-track-b')).toBeTruthy();

    component.applyCustom();
    expect(closeSpy).toHaveBeenCalledTimes(1);

    const targetA = component.pipeline.activeTargetA();
    const targetB = component.pipeline.activeTargetB();
    expect(targetA.source).toBe('browser_audio_yin');
    expect(targetA.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(targetB.source).toBe('uploaded_midi');
    expect(targetB.midiSha256).toMatch(/^[0-9a-f]{64}$/);

    const report = component.pipeline.generatedReport();
    expect(report.target_a.sha256).toBe(targetA.sha256);
    expect(report.target_b.sha256).toBe('');
    expect(report.similarity.melodic.a.source).toBe('browser_audio_yin');
    expect(report.similarity.melodic.b.source).toBe('uploaded_midi');
    expect(report.similarity.melodic.b.midi_sha256).toBe(targetB.midiSha256);
    expect(report.target_a.year).toBeNull();
    expect(report.target_a.mbid).toBeNull();
    expect(report.target_a.deezer).toBeNull();

    // Verify CaseHero surfaces browser_audio_yin and audio SHA-256 without preset leakage
    const heroFixture = TestBed.createComponent(CaseHero);
    heroFixture.detectChanges();
    const heroText = (heroFixture.nativeElement as HTMLElement).textContent ?? '';
    expect(heroText).toContain('ÁUDIO LOCAL (YIN)');
    expect(heroText).toContain('browser_audio_yin');
    expect(heroText).toContain('ÁUDIO SHA-256:');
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
    const el = fixture.nativeElement as HTMLElement;

    const wavFile = createFileFromBytes(new Uint8Array([1, 2, 3, 4]), 'long_analysis.wav', 'audio/wav');
    const pending = component.handleMediaFile('A', wavFile);
    fixture.detectChanges();

    const statusEl = el.querySelector<HTMLElement>('[data-testid="processing-target-a"]');
    expect(statusEl).toBeTruthy();
    expect(statusEl?.getAttribute('aria-live')).toBe('polite');
    expect(statusEl?.textContent).toContain('long_analysis.wav');

    const submitBtn = Array.from(el.querySelectorAll<HTMLButtonElement>('button')).find((btn) =>
      btn.textContent?.includes('Aplicar ao Pipeline e Executar S-W'),
    );
    expect(submitBtn?.disabled).toBe(true);

    const cancelBtn = el.querySelector<HTMLButtonElement>('button[aria-label="Cancelar análise do Alvo A"]');
    expect(cancelBtn).toBeTruthy();
    cancelBtn?.click();

    await pending;
    fixture.detectChanges();

    expect(capturedSignal?.aborted).toBe(true);
    expect(component.processingA()).toBeNull();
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
    expect(el.querySelector('[role="alert"]')?.textContent).toContain('MThd');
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
    await component.handleMidiFile('A', createFileFromBytes(midiBytesA, 'melodia_a.mid'));
    await component.handleMidiFile('B', createFileFromBytes(midiBytesB, 'melodia_b.mid'));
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
});
