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

  it('keeps audioABytes and audioBBytes intact for playAudio, downloadWav, and tamperAudio after worker registration', async () => {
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

    const audioABefore = app.audioABytes()!;
    const audioBBefore = app.audioBBytes()!;
    expect(audioABefore.byteLength).toBeGreaterThan(44);
    expect(audioBBefore.byteLength).toBeGreaterThan(44);

    // Signals populated asynchronously from REGISTER_AUDIO
    expect(app.audioAComputedSha()).toBe(sha256Sync(audioABefore));
    expect(app.audioBComputedSha()).toBe(sha256Sync(audioBBefore));

    // downloadWav reads intact buffer and produces non-empty Blob
    const createObjectURLSpy = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:mock-wav');
    const revokeObjectURLSpy = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);

    app.downloadWav('A');
    expect(createObjectURLSpy).toHaveBeenCalledTimes(1);
    const blobArg = createObjectURLSpy.mock.calls[0][0] as Blob;
    expect(blobArg.size).toBe(audioABefore.byteLength);
    expect(revokeObjectURLSpy).toHaveBeenCalledWith('blob:mock-wav');
    expect(clickSpy).toHaveBeenCalledTimes(1);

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
});
