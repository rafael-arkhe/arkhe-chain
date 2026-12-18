import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {
  AudioDeckStore,
  MAX_LOCAL_AUDIO_BYTES,
  WAVEFORM_BAR_COUNT,
} from './audio-deck.store';
import {C2paInspectionStore} from './c2pa-inspection.store';
import {buildSampleScenarios} from './sample-ledgers';

function makeMockAudioBuffer(options: {
  sampleRate: number;
  duration: number;
  numberOfChannels: number;
  amplitudeFn?: (index: number, total: number) => number;
}): AudioBuffer {
  const length = Math.max(1, Math.round(options.sampleRate * options.duration));
  const data = new Float32Array(length);
  for (let i = 0; i < length; i++) {
    data[i] = options.amplitudeFn ? options.amplitudeFn(i, length) : 0.5;
  }
  return {
    sampleRate: options.sampleRate,
    duration: options.duration,
    length,
    numberOfChannels: options.numberOfChannels,
    getChannelData: () => data,
  } as unknown as AudioBuffer;
}

describe('AudioDeckStore', () => {
  const scenarios = buildSampleScenarios();
  let originalAudioContext: unknown;

  beforeEach(() => {
    originalAudioContext = (window as unknown as {AudioContext?: unknown}).AudioContext;
    TestBed.configureTestingModule({});
  });

  afterEach(() => {
    (window as unknown as {AudioContext?: unknown}).AudioContext = originalAudioContext;
    TestBed.resetTestingModule();
    vi.restoreAllMocks();
  });

  it('rejects files over 25 MB before reading bytes, decoding audio, or calling C2paInspectionStore.inspectLocalAudio', async () => {
    const store = TestBed.inject(AudioDeckStore);
    const c2paStore = TestBed.inject(C2paInspectionStore);
    store.loadDemoScenario(scenarios[0]);

    const inspectSpy = vi.spyOn(c2paStore, 'inspectLocalAudio').mockResolvedValue();
    const decodeSpy = vi.fn();
    (window as unknown as {AudioContext?: unknown}).AudioContext = function MockAudioContext() {
      return {state: 'running', decodeAudioData: decodeSpy};
    };

    const arrayBufferSpy = vi.fn(async () => new ArrayBuffer(16));
    const oversizedFile = {
      name: 'oversized_master.flac',
      type: 'audio/flac',
      size: MAX_LOCAL_AUDIO_BYTES + 1,
      arrayBuffer: arrayBufferSpy,
    } as unknown as File;

    const result = await store.loadLocalFile('A', oversizedFile, 'signer_trusted');
    expect(result.accepted).toBe(false);
    if (!result.accepted) {
      expect(result.error).toContain('25 MB');
      expect(result.error).toContain('oversized_master.flac');
    }

    expect(arrayBufferSpy).not.toHaveBeenCalled();
    expect(decodeSpy).not.toHaveBeenCalled();
    expect(inspectSpy).not.toHaveBeenCalled();
    expect(store.audioASource()).toBe('demo');
    expect(store.intakeAudioTarget()).toBe('A');
    expect(c2paStore.dropzoneError()).toContain('25 MB');
    expect(c2paStore.intakeMessages().some(m => m.level === 'error' && m.detail.includes('25 MB'))).toBe(true);
  });

  it('decodes compressed MP3, FLAC, and M4A uploads once via Web Audio API for metadata, PCM waveform, and DSP mono PCM', async () => {
    const store = TestBed.inject(AudioDeckStore);
    const c2paStore = TestBed.inject(C2paInspectionStore);
    store.loadDemoScenario(scenarios[0]);
    vi.spyOn(c2paStore, 'inspectLocalAudio').mockResolvedValue();

    // First half silent (0.0), second half full-scale (1.0) so decoded PCM waveform clearly differs from raw bytes
    const decodeAudioData = vi.fn(async () =>
      makeMockAudioBuffer({
        sampleRate: 48000,
        duration: 4.5,
        numberOfChannels: 2,
        amplitudeFn: (i, total) => (i < total / 2 ? 0.0 : 1.0),
      }),
    );

    (window as unknown as {AudioContext?: unknown}).AudioContext = function MockAudioContext() {
      return {state: 'running', decodeAudioData};
    };

    // Raw compressed bytes filled with 0xFF (offset-44 Int16 parser would produce flat max/noise bars across all 64 bars)
    const compressedBytes = new Uint8Array(512).fill(0xff);
    const mp3File = {
      name: 'session_master.mp3',
      type: 'audio/mpeg',
      size: compressedBytes.byteLength,
      arrayBuffer: async () => compressedBytes.buffer.slice(0),
    } as unknown as File;

    const loadRes = await store.loadLocalFile('A', mp3File, 'signer_trusted');
    expect(loadRes.accepted).toBe(true);

    // Requesting DSP mono PCM must reuse the single Web Audio decode (no second decodeAudioData call)
    const monoPcm = await store.getDownsampledMonoPcm('A');
    expect(decodeAudioData).toHaveBeenCalledTimes(1);
    expect(monoPcm.length).toBeGreaterThan(0);

    expect(store.audioASampleRateHz()).toBe(48000);
    expect(store.audioADurationSec()).toBeCloseTo(4.5, 2);
    expect(store.audioAChannelCount()).toBe(2);

    const waveform = store.audioAWaveformPoints();
    expect(waveform.length).toBe(WAVEFORM_BAR_COUNT);
    // First half bars are quiet (min height 4), second half bars are full scale (48)
    expect(waveform[0]).toBe(4);
    expect(waveform[10]).toBe(4);
    expect(waveform[WAVEFORM_BAR_COUNT - 1]).toBe(48);

    const viewA = store.buildDeckView('A', scenarios[0].ledger);
    expect(viewA.isLocalUpload).toBe(true);
    expect(viewA.title).toBe('session_master.mp3');
    expect(viewA.subtitle).toBe('Upload local · MP3');
    expect(viewA.sampleRateLabel).toBe('48.000 Hz · Estéreo');
    expect(viewA.compactFormatLabel).toBe('48 kHz · MP3');
    expect(viewA.waveformLabel).toBe('Forma de Onda Decodificada (0s - 4.5s)');
    expect(viewA.formatLabel).toBe('MP3');

    const downloadPayload = store.getDownloadPayload('A');
    expect(downloadPayload?.mimeType).toBe('audio/mpeg');
    expect(downloadPayload?.fileName).toBe('session_master.mp3');

    // Also verify FLAC and M4A MIME & format preservation
    const flacBytes = new Uint8Array([0x66, 0x4c, 0x61, 0x43, 0x00, 0x00, 0x00, 0x22]);
    const flacFile = {
      name: 'archive_take.flac',
      type: 'audio/flac',
      size: flacBytes.byteLength,
      arrayBuffer: async () => flacBytes.buffer.slice(0),
    } as unknown as File;
    await store.loadLocalFile('B', flacFile, 'signer_trusted');
    expect(store.getDownloadPayload('B')).toMatchObject({
      fileName: 'archive_take.flac',
      mimeType: 'audio/flac',
    });

    const m4aBytes = new Uint8Array([0x00, 0x00, 0x00, 0x20, 0x66, 0x74, 0x79, 0x70]);
    const m4aFile = {
      name: 'voice_memo.m4a',
      type: '',
      size: m4aBytes.byteLength,
      arrayBuffer: async () => m4aBytes.buffer.slice(0),
    } as unknown as File;
    await store.loadLocalFile('B', m4aFile, 'signer_trusted');
    expect(store.getDownloadPayload('B')).toMatchObject({
      fileName: 'voice_memo.m4a',
      mimeType: 'audio/mp4',
    });
  });

  it('guards decoded metadata against out-of-order async decodeAudioData completions using monotonic sequences', async () => {
    const store = TestBed.inject(AudioDeckStore);
    const c2paStore = TestBed.inject(C2paInspectionStore);
    store.loadDemoScenario(scenarios[0]);
    vi.spyOn(c2paStore, 'inspectLocalAudio').mockResolvedValue();

    let resolveFirst!: (buf: AudioBuffer) => void;
    let resolveSecond!: (buf: AudioBuffer) => void;
    let callCount = 0;

    (window as unknown as {AudioContext?: unknown}).AudioContext = function MockAudioContext() {
      return {
        state: 'running',
        decodeAudioData: vi.fn(
          () =>
            new Promise<AudioBuffer>(resolve => {
              callCount++;
              if (callCount === 1) resolveFirst = resolve;
              else resolveSecond = resolve;
            }),
        ),
      };
    };

    const bytes = new Uint8Array(64).fill(1);
    const firstFile = {
      name: 'first.mp3',
      type: 'audio/mpeg',
      size: bytes.byteLength,
      arrayBuffer: async () => bytes.buffer.slice(0),
    } as unknown as File;
    const secondFile = {
      name: 'second.flac',
      type: 'audio/flac',
      size: bytes.byteLength,
      arrayBuffer: async () => bytes.buffer.slice(0),
    } as unknown as File;

    await store.loadLocalFile('A', firstFile, 'signer_trusted');
    await store.loadLocalFile('A', secondFile, 'signer_trusted');

    resolveSecond(makeMockAudioBuffer({sampleRate: 96000, duration: 2.0, numberOfChannels: 2}));
    await vi.waitFor(() => {
      expect(store.audioASampleRateHz()).toBe(96000);
    });

    // Stale first decode resolves later and must be ignored
    resolveFirst(makeMockAudioBuffer({sampleRate: 22050, duration: 10.0, numberOfChannels: 1}));
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(store.audioASampleRateHz()).toBe(96000);
    expect(store.audioADurationSec()).toBeCloseTo(2.0, 2);
  });

  it('advances intakeAudioTarget from A to B on first local upload and resets to A on demo restore', async () => {
    const store = TestBed.inject(AudioDeckStore);
    const c2paStore = TestBed.inject(C2paInspectionStore);
    store.loadDemoScenario(scenarios[0]);
    vi.spyOn(c2paStore, 'inspectLocalAudio').mockResolvedValue();

    expect(store.intakeAudioTarget()).toBe('A');

    const bytes = new Uint8Array(64).fill(2);
    const fileA = {
      name: 'drop_a.mp3',
      type: 'audio/mpeg',
      size: bytes.byteLength,
      arrayBuffer: async () => bytes.buffer.slice(0),
    } as unknown as File;

    await store.loadLocalFile(store.intakeAudioTarget(), fileA, 'signer_trusted');
    expect(store.audioAName()).toBe('drop_a.mp3');
    expect(store.intakeAudioTarget()).toBe('B');

    const fileB = {
      name: 'drop_b.m4a',
      type: 'audio/mp4',
      size: bytes.byteLength,
      arrayBuffer: async () => bytes.buffer.slice(0),
    } as unknown as File;

    await store.loadLocalFile(store.intakeAudioTarget(), fileB, 'signer_trusted');
    expect(store.audioAName()).toBe('drop_a.mp3');
    expect(store.audioBName()).toBe('drop_b.m4a');

    // Restoring demo scenario resets routing back to A
    store.loadDemoScenario(scenarios[0]);
    expect(store.intakeAudioTarget()).toBe('A');
    expect(store.audioASource()).toBe('demo');
    expect(store.audioBSource()).toBe('demo');
    // Demo WAV header fallback extracts 44.1 kHz / 3.2s even without Web Audio API
    expect(store.audioASampleRateHz()).toBe(44100);
    expect(store.audioADurationSec()).toBeCloseTo(3.2, 1);
  });
});
