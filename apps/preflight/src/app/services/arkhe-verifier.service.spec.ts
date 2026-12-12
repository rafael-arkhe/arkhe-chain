import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {
  ArkheVerifierService,
  PREFLIGHT_WORKER_FACTORY,
  PreflightWorkerLike
} from './arkhe-verifier.service';
import {createPreflightWorkerHandler} from './preflight-worker.handler';
import {PreflightWorkerRequest, PreflightWorkerResponse} from './preflight-worker.protocol';
import {runPreflightVerificationCore} from './preflight-verifier-core';
import {buildSampleScenarios} from './sample-ledgers';
import {sha256Sync} from './crypto-utils';

class MockPreflightWorker implements PreflightWorkerLike {
  onmessage: ((event: MessageEvent<PreflightWorkerResponse>) => void) | null = null;
  onerror: ((event: ErrorEvent) => void) | null = null;

  readonly postedMessages: {message: PreflightWorkerRequest; transfer?: Transferable[]}[] = [];
  terminated = false;
  manualMode = false;
  readonly queuedResponses: PreflightWorkerResponse[] = [];

  readonly handler = createPreflightWorkerHandler(response => {
    if (this.terminated) return;
    if (this.manualMode) {
      this.queuedResponses.push(response);
      return;
    }
    queueMicrotask(() => {
      if (!this.terminated) {
        this.onmessage?.({data: response} as MessageEvent<PreflightWorkerResponse>);
      }
    });
  });

  postMessage(message: PreflightWorkerRequest, transfer?: Transferable[]): void {
    // Simulate real structuredClone transfer semantics so transferred ArrayBuffers detach
    const cloned = structuredClone(message, transfer ? {transfer} : undefined);
    this.postedMessages.push({message: cloned, transfer});
    void this.handler.handleMessage(cloned);
  }

  emitQueuedResponse(predicate: (r: PreflightWorkerResponse) => boolean): boolean {
    const idx = this.queuedResponses.findIndex(predicate);
    if (idx === -1) return false;
    const [response] = this.queuedResponses.splice(idx, 1);
    this.onmessage?.({data: response} as MessageEvent<PreflightWorkerResponse>);
    return true;
  }

  triggerError(message: string): void {
    this.onerror?.({message} as ErrorEvent);
  }

  terminate(): void {
    this.terminated = true;
  }
}

describe('ArkheVerifierService (Worker Bridge & Fallback)', () => {
  afterEach(() => {
    TestBed.resetTestingModule();
    vi.restoreAllMocks();
  });

  it('registers audio with a transferred copy, hashes once, and reuses cached digests across RUN_VERIFICATION calls', async () => {
    const workers: MockPreflightWorker[] = [];
    TestBed.configureTestingModule({
      providers: [
        {
          provide: PREFLIGHT_WORKER_FACTORY,
          useValue: () => {
            const w = new MockPreflightWorker();
            workers.push(w);
            return w;
          }
        }
      ]
    });

    const service = TestBed.inject(ArkheVerifierService);
    const scenario = buildSampleScenarios()[0];
    const audioACopyBefore = new Uint8Array(scenario.audioABytes);
    const audioBCopyBefore = new Uint8Array(scenario.audioBBytes);

    const regA = await service.registerAudio(scenario.audioABytes);
    const regB = await service.registerAudio(scenario.audioBBytes);

    expect(workers.length).toBe(1);
    const worker = workers[0];

    // Digests match expected SHA-256
    expect(regA.sha256).toBe(sha256Sync(audioACopyBefore));
    expect(regB.sha256).toBe(sha256Sync(audioBCopyBefore));

    // Main-thread buffers remain completely intact (not detached by transfer)
    expect(scenario.audioABytes.byteLength).toBe(audioACopyBefore.byteLength);
    expect(scenario.audioBBytes.byteLength).toBe(audioBCopyBefore.byteLength);
    expect(scenario.audioABytes[0]).toBe(audioACopyBefore[0]);
    expect(scenario.audioBBytes[0]).toBe(audioBCopyBefore[0]);

    // REGISTER_AUDIO transferred a standalone ArrayBuffer
    const registerMsgs = worker.postedMessages.filter(m => m.message.type === 'REGISTER_AUDIO');
    expect(registerMsgs.length).toBe(2);
    expect(registerMsgs[0].transfer?.length).toBe(1);
    expect(registerMsgs[1].transfer?.length).toBe(1);

    // Run verification 3 times referencing audioAId & audioBId
    for (let i = 0; i < 3; i++) {
      const report = await service.runPreflightVerification({
        ledger: scenario.ledger,
        mode: 'release',
        trustPolicy: scenario.ledger.trust_policy,
        audioAId: regA.audioId,
        audioBId: regB.audioId,
        c2paAVerified: scenario.c2paAVerified,
        c2paBVerified: scenario.c2paBVerified,
        online: false
      });
      expect(report.checks.find(c => c.id === 'I1a')?.result).toBe('PASS');
      expect(report.checks.find(c => c.id === 'I1b')?.result).toBe('PASS');
    }

    // No additional REGISTER_AUDIO messages were sent, and RUN_VERIFICATION payloads carry IDs only
    expect(worker.postedMessages.filter(m => m.message.type === 'REGISTER_AUDIO').length).toBe(2);
    const verifyMsgs = worker.postedMessages.filter(m => m.message.type === 'RUN_VERIFICATION');
    expect(verifyMsgs.length).toBe(3);
    for (const vm of verifyMsgs) {
      if (vm.message.type === 'RUN_VERIFICATION') {
        expect(vm.message.payload.audioAId).toBe(regA.audioId);
        expect(vm.message.payload.audioBId).toBe(regB.audioId);
        expect('audioABytes' in vm.message.payload).toBe(false);
        expect('audioBBytes' in vm.message.payload).toBe(false);
      }
    }

    // RELEASE_AUDIO evicts cached digest in worker
    service.releaseAudio(regA.audioId);
    await Promise.resolve();
    expect(worker.handler.getCachedDigest(regA.audioId)).toBeUndefined();
    expect(worker.handler.getCachedDigest(regB.audioId)).toBe(regB.sha256);

    service.dispose();
    expect(worker.terminated).toBe(true);
  });

  it('drops superseded RUN_VERIFICATION responses when a newer requestId is in flight', async () => {
    const worker = new MockPreflightWorker();
    TestBed.configureTestingModule({
      providers: [{provide: PREFLIGHT_WORKER_FACTORY, useValue: () => worker}]
    });

    const service = TestBed.inject(ArkheVerifierService);
    const scenario = buildSampleScenarios()[0];

    const regA = await service.registerAudio(scenario.audioABytes);
    const regB = await service.registerAudio(scenario.audioBBytes);

    worker.manualMode = true;

    let firstResolved = false;
    const firstPromise = service.runPreflightVerification({
      ledger: scenario.ledger,
      mode: 'sanity',
      trustPolicy: scenario.ledger.trust_policy,
      audioAId: regA.audioId,
      audioBId: regB.audioId,
      c2paAVerified: scenario.c2paAVerified,
      c2paBVerified: scenario.c2paBVerified,
      online: false
    }).then(() => {
      firstResolved = true;
    });

    const secondPromise = service.runPreflightVerification({
      ledger: scenario.ledger,
      mode: 'release',
      trustPolicy: scenario.ledger.trust_policy,
      audioAId: regA.audioId,
      audioBId: regB.audioId,
      c2paAVerified: scenario.c2paAVerified,
      c2paBVerified: scenario.c2paBVerified,
      online: false
    });

    // Wait for async worker handler to enqueue responses
    await new Promise(resolve => setTimeout(resolve, 10));

    // Deliver stale response (first request) first, then latest response
    const verifyReqs = worker.postedMessages
      .filter(m => m.message.type === 'RUN_VERIFICATION')
      .map(m => m.message.requestId);
    expect(verifyReqs.length).toBe(2);
    const [firstId, secondId] = verifyReqs;

    // Manually push a synthetic stale response to test client-side drop even if worker emits it
    worker.onmessage?.({
      data: {
        type: 'VERIFICATION_RESULT',
        requestId: firstId,
        report: await runPreflightVerificationCore({
          ledger: scenario.ledger,
          mode: 'sanity',
          trustPolicy: scenario.ledger.trust_policy,
          audioASha256: regA.sha256,
          audioBSha256: regB.sha256,
          c2paAVerified: scenario.c2paAVerified,
          c2paBVerified: scenario.c2paBVerified,
          online: false
        })
      }
    } as MessageEvent<PreflightWorkerResponse>);

    // Emit the latest response
    expect(worker.emitQueuedResponse(r => r.requestId === secondId)).toBe(true);
    const secondReport = await secondPromise;

    // Allow microtasks to flush and confirm firstPromise never resolved with stale data
    await Promise.resolve();
    expect(firstResolved).toBe(false);
    expect(secondReport.mode).toBe('release');
    void firstPromise;
  });

  it('restarts the worker after an unhandled onerror event and preserves cached digests', async () => {
    const workers: MockPreflightWorker[] = [];
    TestBed.configureTestingModule({
      providers: [
        {
          provide: PREFLIGHT_WORKER_FACTORY,
          useValue: () => {
            const w = new MockPreflightWorker();
            workers.push(w);
            return w;
          }
        }
      ]
    });

    const service = TestBed.inject(ArkheVerifierService);
    const scenario = buildSampleScenarios()[0];

    const regA = await service.registerAudio(scenario.audioABytes);
    const regB = await service.registerAudio(scenario.audioBBytes);
    expect(workers.length).toBe(1);

    // Pause first worker, queue a request, then crash it
    workers[0].manualMode = true;
    const failedRun = service.runPreflightVerification({
      ledger: scenario.ledger,
      mode: 'release',
      trustPolicy: scenario.ledger.trust_policy,
      audioAId: regA.audioId,
      audioBId: regB.audioId,
      c2paAVerified: scenario.c2paAVerified,
      c2paBVerified: scenario.c2paBVerified,
      online: false
    });

    workers[0].triggerError('Simulated worker crash');
    await expect(failedRun).rejects.toThrow('Simulated worker crash');
    expect(workers[0].terminated).toBe(true);
    expect(workers.length).toBe(2);

    // Subsequent verification succeeds on the restarted worker using cached digests
    const recoveredReport = await service.runPreflightVerification({
      ledger: scenario.ledger,
      mode: 'release',
      trustPolicy: scenario.ledger.trust_policy,
      audioAId: regA.audioId,
      audioBId: regB.audioId,
      c2paAVerified: scenario.c2paAVerified,
      c2paBVerified: scenario.c2paBVerified,
      online: false
    });

    expect(recoveredReport.checks.find(c => c.id === 'I1a')?.result).toBe('PASS');
    expect(recoveredReport.checks.find(c => c.id === 'I1b')?.result).toBe('PASS');
  });

  it('falls back transparently to preflight-verifier-core when Worker is undefined (SSR/test)', async () => {
    const originalWorker = (globalThis as unknown as {Worker?: unknown}).Worker;
    Object.defineProperty(globalThis, 'Worker', {
      value: undefined,
      configurable: true
    });

    try {
      TestBed.configureTestingModule({});
      const service = TestBed.inject(ArkheVerifierService);
      const scenario = buildSampleScenarios()[0];

      const regA = await service.registerAudio(scenario.audioABytes);
      const regB = await service.registerAudio(scenario.audioBBytes);

      const report = await service.runPreflightVerification({
        ledger: scenario.ledger,
        mode: 'release',
        trustPolicy: scenario.ledger.trust_policy,
        audioAId: regA.audioId,
        audioBId: regB.audioId,
        c2paAVerified: scenario.c2paAVerified,
        c2paBVerified: scenario.c2paBVerified,
        online: false
      });

      const directCore = await runPreflightVerificationCore({
        ledger: scenario.ledger,
        mode: 'release',
        trustPolicy: scenario.ledger.trust_policy,
        audioABytes: scenario.audioABytes,
        audioBBytes: scenario.audioBBytes,
        c2paAVerified: scenario.c2paAVerified,
        c2paBVerified: scenario.c2paBVerified,
        online: false
      });

      expect(report.overallStatus).toBe(directCore.overallStatus);
      expect(report.checks).toEqual(directCore.checks);
    } finally {
      Object.defineProperty(globalThis, 'Worker', {
        value: originalWorker,
        configurable: true
      });
    }
  });
});
