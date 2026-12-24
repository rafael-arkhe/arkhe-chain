import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {App} from './app';
import {
  ArkheVerifierService,
  PREFLIGHT_WORKER_FACTORY,
  PreflightWorkerLike
} from './services/arkhe-verifier.service';
import {createPreflightWorkerHandler} from './services/preflight-worker.handler';
import {PreflightWorkerRequest, PreflightWorkerResponse} from './services/preflight-worker.protocol';
import {sha256Sync} from './services/crypto-utils';

class TransferringMockWorker implements PreflightWorkerLike {
  onmessage: ((event: MessageEvent<PreflightWorkerResponse>) => void) | null = null;
  onerror: ((event: ErrorEvent) => void) | null = null;
  readonly requests: PreflightWorkerRequest[] = [];
  terminated = false;

  private readonly handler = createPreflightWorkerHandler(response => {
    if (this.terminated) return;
    queueMicrotask(() => {
      if (!this.terminated) {
        this.onmessage?.({data: response} as MessageEvent<PreflightWorkerResponse>);
      }
    });
  });

  postMessage(message: PreflightWorkerRequest, transfer?: Transferable[]): void {
    const cloned = structuredClone(message, transfer ? {transfer} : undefined);
    this.requests.push(cloned);
    void this.handler.handleMessage(cloned);
  }

  terminate(): void {
    this.terminated = true;
  }
}

describe('App (Web Worker Offload & Debounce)', () => {
  afterEach(() => {
    TestBed.resetTestingModule();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('keeps audioABytes and audioBBytes intact for playAudio, downloadAudio, and tamperAudio after worker registration', async () => {
    const mockWorker = new TransferringMockWorker();
    await TestBed.configureTestingModule({
      imports: [App],
      providers: [{provide: PREFLIGHT_WORKER_FACTORY, useValue: () => mockWorker}]
    }).compileComponents();

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await fixture.whenStable();
    await vi.waitFor(() => {
      expect(app.audioAComputedSha()).not.toBe('–');
      expect(app.audioBComputedSha()).not.toBe('–');
    });

    const audioABefore = app.audioABytes()!;
    const audioBBefore = app.audioBBytes()!;
    expect(audioABefore.byteLength).toBeGreaterThan(44);
    expect(audioBBefore.byteLength).toBeGreaterThan(44);

    // Signals populated asynchronously from REGISTER_AUDIO
    expect(app.audioAComputedSha()).toBe(sha256Sync(audioABefore));
    expect(app.audioBComputedSha()).toBe(sha256Sync(audioBBefore));

    // downloadAudio reads intact buffer, produces non-empty Blob, and revokes URL asynchronously
    const createObjectURLSpy = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:mock-wav');
    const revokeObjectURLSpy = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);

    vi.useFakeTimers();
    try {
      app.downloadAudio('A');
      expect(createObjectURLSpy).toHaveBeenCalledTimes(1);
      const blobArg = createObjectURLSpy.mock.calls[0][0] as Blob;
      expect(blobArg.size).toBe(audioABefore.byteLength);
      expect(clickSpy).toHaveBeenCalledTimes(1);
      expect(revokeObjectURLSpy).not.toHaveBeenCalled();

      vi.advanceTimersByTime(999);
      expect(revokeObjectURLSpy).not.toHaveBeenCalled();

      vi.advanceTimersByTime(1);
      expect(revokeObjectURLSpy).toHaveBeenCalledTimes(1);
      expect(revokeObjectURLSpy).toHaveBeenCalledWith('blob:mock-wav');
    } finally {
      vi.useRealTimers();
    }

    // playAudio reads intact buffer and passes copied ArrayBuffer to AudioContext.decodeAudioData
    let decodedByteLength = 0;
    const decodeAudioData = vi.fn(async (buf: ArrayBuffer) => {
      decodedByteLength = buf.byteLength;
      return {duration: 1} as AudioBuffer;
    });
    const fakeAudioCtx = {
      state: 'running',
      currentTime: 0,
      destination: {},
      resume: vi.fn(async () => undefined),
      decodeAudioData,
      createBufferSource: vi.fn(() => ({
        buffer: null,
        connect: vi.fn(),
        start: vi.fn(),
        stop: vi.fn(),
        onended: null
      }))
    };
    const originalAudioContext = (window as unknown as {AudioContext?: unknown}).AudioContext;
    (window as unknown as {AudioContext?: unknown}).AudioContext = function MockAudioContext() {
      return fakeAudioCtx;
    };

    try {
      await app.playAudio('A');
      expect(decodeAudioData).toHaveBeenCalledTimes(1);
      expect(decodedByteLength).toBe(audioABefore.byteLength);
      app.stopAudio();
    } finally {
      (window as unknown as {AudioContext?: unknown}).AudioContext = originalAudioContext;
    }

    // tamperAudio appends 4 bytes to intact buffer and re-registers in worker
    const originalLen = audioABefore.byteLength;
    app.tamperAudio('A');
    await new Promise(resolve => setTimeout(resolve, 10));

    const tampered = app.audioABytes()!;
    expect(tampered.byteLength).toBe(originalLen + 4);
    expect(Array.from(tampered.slice(-4))).toEqual([0xde, 0xad, 0xbe, 0xef]);
    expect(app.audioAComputedSha()).toBe(sha256Sync(tampered));

    fixture.destroy();
  });

  it('debounces rapid onJsonEditorChange calls at 250 ms into a single worker verification request', async () => {
    const mockWorker = new TransferringMockWorker();
    await TestBed.configureTestingModule({
      imports: [App],
      providers: [{provide: PREFLIGHT_WORKER_FACTORY, useValue: () => mockWorker}]
    }).compileComponents();

    const verifier = TestBed.inject(ArkheVerifierService);
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await fixture.whenStable();
    await new Promise(resolve => setTimeout(resolve, 10));

    const verifySpy = vi.spyOn(verifier, 'runPreflightVerification');
    verifySpy.mockClear();

    vi.useFakeTimers();

    const baseLedger = app.currentLedger();
    for (let i = 0; i < 10; i++) {
      const edited = {...baseLedger, generated_at: `2026-10-11T00:00:0${i}Z`};
      app.onJsonEditorChange(JSON.stringify(edited, null, 2));
      vi.advanceTimersByTime(50);
    }

    // No verification fired yet because each edit arrived within 250 ms
    expect(verifySpy).not.toHaveBeenCalled();

    // Advance past 250 ms debounce window
    await vi.advanceTimersByTimeAsync(250);

    expect(verifySpy).toHaveBeenCalledTimes(1);
    expect(app.currentLedger().generated_at).toBe('2026-10-11T00:00:09Z');

    // Verify timer cleanup on DestroyRef: another edit followed by destroy does not fire
    verifySpy.mockClear();
    app.onJsonEditorChange(JSON.stringify({...baseLedger, generated_at: '2026-10-11T00:01:00Z'}));
    fixture.destroy();
    await vi.advanceTimersByTimeAsync(300);
    expect(verifySpy).not.toHaveBeenCalled();
  });

  it('shows exact ledger metrics by default, offloads COMPUTE_AUDIO_METRICS to worker on tamper/upload, and falls back to unmeasured on decode failure', async () => {
    const mockWorker = new TransferringMockWorker();
    await TestBed.configureTestingModule({
      imports: [App],
      providers: [{provide: PREFLIGHT_WORKER_FACTORY, useValue: () => mockWorker}]
    }).compileComponents();

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await fixture.whenStable();
    await new Promise(resolve => setTimeout(resolve, 10));

    // Default demo scenario exposes exact ledger similarity metrics
    const ledgerMetrics = app.audioComparativeMetrics();
    expect(ledgerMetrics.source).toBe('ledger');
    expect(ledgerMetrics.cards.map(c => c.value)).toEqual(['0.8872', '0.942', '0.891', '0.835']);

    // Mock AudioContext returning deterministic sine wave PCM buffers
    const makeSinePcm = (freq: number, len: number, sr: number) => {
      const out = new Float32Array(len);
      for (let i = 0; i < len; i++) {
        out[i] = Math.sin((2 * Math.PI * freq * i) / sr) * 0.5;
      }
      return out;
    };

    let decodeCallCount = 0;
    const decodeAudioData = vi.fn(async () => {
      decodeCallCount++;
      const sr = 16000;
      const samples = makeSinePcm(decodeCallCount % 2 === 1 ? 440 : 440, 4096, sr);
      return {
        duration: samples.length / sr,
        sampleRate: sr,
        length: samples.length,
        numberOfChannels: 1,
        getChannelData: () => samples,
      } as unknown as AudioBuffer;
    });

    const originalAudioContext = (window as unknown as {AudioContext?: unknown}).AudioContext;
    (window as unknown as {AudioContext?: unknown}).AudioContext = function MockAudioContext() {
      return {
        state: 'running',
        decodeAudioData,
      };
    };

    try {
      // Tampering Deck A must dispatch COMPUTE_AUDIO_METRICS to the Web Worker
      app.tamperAudio('A');
      await new Promise(resolve => setTimeout(resolve, 25));

      const dspRequests = mockWorker.requests.filter(r => r.type === 'COMPUTE_AUDIO_METRICS');
      expect(dspRequests.length).toBeGreaterThanOrEqual(1);
      const latestReq = dspRequests[dspRequests.length - 1];
      if (latestReq.type === 'COMPUTE_AUDIO_METRICS') {
        expect(latestReq.sampleRate).toBe(16000);
        expect(ArrayBuffer.isView(latestReq.pcmA)).toBe(true);
        expect(latestReq.pcmA.BYTES_PER_ELEMENT).toBe(4);
        expect(latestReq.pcmA.length).toBe(4096);
        expect(ArrayBuffer.isView(latestReq.pcmB)).toBe(true);
        expect(latestReq.pcmB.BYTES_PER_ELEMENT).toBe(4);
        expect(latestReq.pcmB.length).toBe(4096);
      }

      const dspMetrics = app.audioComparativeMetrics();
      expect(dspMetrics.source).toBe('browser_dsp');
      expect(dspMetrics.badgeLabel).toBe('DSP Local (Navegador)');
      expect(dspMetrics.cards.length).toBe(4);
      // Identical sine waves produce ~0 RMS distance, ~0 ZCR delta, ~1 spectral centroid cosine, ~1 chroma correlation
      expect(Number(dspMetrics.cards[0].value)).toBeCloseTo(0, 3);
      expect(Number(dspMetrics.cards[1].value)).toBeCloseTo(0, 3);
      expect(Number(dspMetrics.cards[2].value)).toBeCloseTo(1, 3);
      expect(Number(dspMetrics.cards[3].value)).toBeCloseTo(1, 3);

      // Decode failure must fall back cleanly to source: 'unmeasured'
      decodeAudioData.mockRejectedValueOnce(new Error('Unsupported codec'));
      await app.computeLocalAudioMetrics();
      const unmeasured = app.audioComparativeMetrics();
      expect(unmeasured.source).toBe('unmeasured');
      expect(unmeasured.errorDetail).toContain('Unsupported codec');
    } finally {
      (window as unknown as {AudioContext?: unknown}).AudioContext = originalAudioContext;
    }

    fixture.destroy();
  });

  it('warns via toast and intakeMessages naming every ignored file when more than two audio files are dropped', async () => {
    const mockWorker = new TransferringMockWorker();
    await TestBed.configureTestingModule({
      imports: [App],
      providers: [{provide: PREFLIGHT_WORKER_FACTORY, useValue: () => mockWorker}]
    }).compileComponents();

    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();
    await fixture.whenStable();

    const makeWavFile = (name: string) => {
      const bytes = new Uint8Array([0x52, 0x49, 0x46, 0x46, 0x24, 0x00, 0x00, 0x00]);
      const file = new File([bytes], name, {type: 'audio/wav'});
      Object.defineProperty(file, 'arrayBuffer', {
        value: async () => bytes.buffer.slice(0),
      });
      return file;
    };

    const files = [
      makeWavFile('track_a.wav'),
      makeWavFile('track_b.wav'),
      makeWavFile('extra_one.mp3'),
      makeWavFile('extra_two.flac'),
    ];

    await app.handleIntakeFiles(files);

    expect(app.audioAName()).toBe('track_a.wav');
    expect(app.audioBName()).toBe('track_b.wav');
    const warningToast = app.notifications.toasts().find(t => t.severity === 'warning');
    expect(warningToast?.message).toContain('extra_one.mp3');
    expect(warningToast?.message).toContain('extra_two.flac');

    const warnings = app.intakeMessages().filter(m => m.level === 'warning');
    expect(warnings.length).toBeGreaterThanOrEqual(1);
    const ignoredWarning = warnings.find(
      m => m.detail.includes('extra_one.mp3') && m.detail.includes('extra_two.flac')
    );
    expect(ignoredWarning).toBeTruthy();

    fixture.destroy();
  });
});
