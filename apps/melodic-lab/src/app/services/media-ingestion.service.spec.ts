import { TestBed } from '@angular/core/testing';
import {
  MAX_AUDIO_DURATION_SECONDS,
  MAX_UPLOAD_FILE_BYTES,
  MAX_WAVEFORM_BUCKETS,
  MediaIngestionProgress,
  MediaIngestionService,
} from './media-ingestion.service';
import { createTestMultiTrackMidiBuffer } from './midi-test-helpers';

class TestableMediaIngestionService extends MediaIngestionService {
  mockAudioBuffer: AudioBuffer | null = null;

  protected override async decodeAudio(): Promise<AudioBuffer> {
    if (!this.mockAudioBuffer) {
      throw new Error('No mock audio buffer configured');
    }
    return this.mockAudioBuffer;
  }

  protected override createPitchWorker(): Worker | null {
    return null; // Execute YIN deterministically in test environment
  }
}

function makeFakeAudioBuffer(samples: Float32Array, sampleRate: number, durationOverride?: number): AudioBuffer {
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

describe('MediaIngestionService', () => {
  let service: TestableMediaIngestionService;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [{ provide: MediaIngestionService, useClass: TestableMediaIngestionService }],
    });
    service = TestBed.inject(MediaIngestionService) as TestableMediaIngestionService;
  });

  it('computes verified 64-character hex SHA-256 digests via Web Crypto', async () => {
    const digest = await service.computeSha256Hex(new TextEncoder().encode('abc').buffer);
    expect(digest).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(digest.length).toBe(64);
  });

  it('ingests a .mid file with verified 64-char SHA-256 and non-uniform durations', async () => {
    const midiBuf = createTestMultiTrackMidiBuffer(124);
    const file = new File([midiBuf], 'hook_b.mid', { type: 'audio/midi' });

    const result = await service.ingestFile(file);
    expect(result.kind).toBe('midi');
    if (result.kind === 'midi') {
      expect(result.sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(result.bpm).toBe(124);
      expect(result.tracks.length).toBe(2);
      expect(result.notes.length).toBe(3);
      expect(result.notes[0].duration).not.toBe(result.notes[1].duration);
    }
  });

  it('rejects unsupported file formats and files exceeding the 25 MB cap', async () => {
    const badExt = new File([new Uint8Array([1, 2, 3])], 'notes.txt', { type: 'text/plain' });
    await expect(service.ingestFile(badExt)).rejects.toThrow(/Formatos aceitos.*25 MB/i);

    const oversized = {
      name: 'huge.wav',
      size: MAX_UPLOAD_FILE_BYTES + 1,
      arrayBuffer: async () => new ArrayBuffer(0),
    } as unknown as File;
    await expect(service.ingestFile(oversized)).rejects.toThrow(/25 MB/i);
  });

  it('rejects decoded audio exceeding the 120-second duration cap', async () => {
    service.mockAudioBuffer = makeFakeAudioBuffer(
      new Float32Array(1024),
      22050,
      MAX_AUDIO_DURATION_SECONDS + 5,
    );
    const file = new File([new Uint8Array([1, 2, 3, 4])], 'long_clip.wav', { type: 'audio/wav' });
    await expect(service.ingestFile(file)).rejects.toThrow(/120 segundos/i);
  });

  it('supports cancellation via AbortSignal', async () => {
    const controller = new AbortController();
    controller.abort();
    const midiBuf = createTestMultiTrackMidiBuffer(120);
    const file = new File([midiBuf], 'cancelled.mid', { type: 'audio/midi' });
    await expect(service.ingestFile(file, { signal: controller.signal })).rejects.toMatchObject({
      name: 'AbortError',
    });
  });

  it('aborts in-flight audio decoding when AbortSignal fires mid-flight', async () => {
    const controller = new AbortController();
    let capturedSignal: AbortSignal | undefined;

    class DeferredDecodeService extends MediaIngestionService {
      protected override decodeAudio(_buffer: ArrayBuffer, signal?: AbortSignal): Promise<AudioBuffer> {
        capturedSignal = signal;
        return new Promise<AudioBuffer>((_resolve, reject) => {
          signal?.addEventListener(
            'abort',
            () => reject(new DOMException('Análise cancelada pelo usuário.', 'AbortError')),
            { once: true },
          );
        });
      }

      protected override createPitchWorker(): Worker | null {
        return null;
      }
    }

    const deferredService = new DeferredDecodeService();
    const file = new File([new Uint8Array([82, 73, 70, 70])], 'inflight.wav', { type: 'audio/wav' });
    const pending = deferredService.ingestFile(file, { signal: controller.signal });

    // Wait for hashing to finish and reach decodeAudio
    await new Promise((resolve) => setTimeout(resolve, 10));
    controller.abort();

    await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
    expect(capturedSignal).toBe(controller.signal);
    expect(capturedSignal?.aborted).toBe(true);
  });

  it('streams hashing, decoding, and tracking progress and returns <= 96 normalized waveformPeaks for audio files', async () => {
    const sampleRate = 22050;
    const notes = [
      { freq: 440, dur: 0.25 },
      { freq: 523.25, dur: 0.35 },
      { freq: 587.33, dur: 0.3 },
    ];
    const samples = new Float32Array(Math.ceil(1.2 * sampleRate));
    let cursor = 0;
    for (const n of notes) {
      const count = Math.floor(n.dur * sampleRate);
      for (let i = 0; i < count && cursor + i < samples.length; i++) {
        samples[cursor + i] = 0.6 * Math.sin((2 * Math.PI * n.freq * i) / sampleRate);
      }
      cursor += count + Math.floor(0.04 * sampleRate);
    }

    service.mockAudioBuffer = makeFakeAudioBuffer(samples, sampleRate);
    const file = new File([new Uint8Array([82, 73, 70, 70])], 'melody.wav', { type: 'audio/wav' });
    const stages: MediaIngestionProgress['stage'][] = [];

    const result = await service.ingestFile(file, {
      onProgress: (p) => stages.push(p.stage),
    });

    expect(stages).toContain('hashing');
    expect(stages).toContain('decoding');
    expect(stages).toContain('tracking');
    expect(result.kind).toBe('audio');
    if (result.kind === 'audio') {
      expect(result.sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(result.waveformPeaks.length).toBeGreaterThan(0);
      expect(result.waveformPeaks.length).toBeLessThanOrEqual(MAX_WAVEFORM_BUCKETS);
      expect(Math.max(...result.waveformPeaks)).toBeLessThanOrEqual(1);
      expect(Math.min(...result.waveformPeaks)).toBeGreaterThanOrEqual(0);
      expect(result.notes.length).toBeGreaterThanOrEqual(2);
      expect(result.voicedFrameRatio).toBeGreaterThan(0.25);
    }
  });
});
