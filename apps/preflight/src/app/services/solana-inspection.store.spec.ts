import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {SolanaTxInspection} from '../models/solana.types';
import {base58Encode} from './crypto-utils';
import {SolanaInspectionStore} from './solana-inspection.store';
import {SolanaWeb3Service} from './solana-web3.service';

describe('SolanaInspectionStore', () => {
  let store: SolanaInspectionStore;
  let solanaService: SolanaWeb3Service;

  const validSignature = base58Encode(new Uint8Array(64).fill(7));

  beforeEach(() => {
    TestBed.configureTestingModule({});
    solanaService = TestBed.inject(SolanaWeb3Service);
    store = TestBed.inject(SolanaInspectionStore);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('fails Rule I4 synchronously on invalid base58 with zero RPC calls and keeps I5–I7 PENDING', async () => {
    const rpcSpy = vi.spyOn(solanaService, 'inspectTransaction');
    const callRpcSpy = vi.spyOn(solanaService, 'callRpc');

    const result = await store.inspect('invalid-00Il-sig');

    expect(rpcSpy).not.toHaveBeenCalled();
    expect(callRpcSpy).not.toHaveBeenCalled();
    expect(store.phase()).toBe('resolved');
    expect(result.signatureValid).toBe(false);
    expect(result.signatureByteLength).toBeNull();
    expect(result.signatureError).toContain('64 bytes base58');

    const rules = store.ruleChecks();
    expect(rules.map(r => [r.id, r.status])).toEqual([
      ['I4', 'FAIL'],
      ['I5', 'PENDING'],
      ['I6', 'PENDING'],
      ['I7', 'PENDING'],
    ]);
    expect(store.phaseSummary()).toContain('1 falha de formato');
  });

  it('fails Rule I4 synchronously when base58 decodes to non-64 bytes with zero RPC calls', async () => {
    const rpcSpy = vi.spyOn(solanaService, 'inspectTransaction');
    const shortSig = base58Encode(new Uint8Array(32).fill(5));

    const result = await store.inspect(shortSig);

    expect(rpcSpy).not.toHaveBeenCalled();
    expect(result.signatureValid).toBe(false);
    expect(result.signatureByteLength).toBe(32);
    expect(result.signatureError).toContain('32 bytes');
    expect(store.ruleChecks()[0].status).toBe('FAIL');
    expect(store.ruleChecks().slice(1).every(r => r.status === 'PENDING')).toBe(true);
  });

  it('emits PASS for Rule I4 and PENDING for Rules I5–I7 while RPC fetch is in flight, then resolves', async () => {
    let resolveRpc!: (value: SolanaTxInspection) => void;
    const rpcPromise = new Promise<SolanaTxInspection>(resolve => {
      resolveRpc = resolve;
    });
    const inspectSpy = vi.spyOn(solanaService, 'inspectTransaction').mockReturnValueOnce(rpcPromise);

    const pending = store.inspect(validSignature, 'expectedCommitment', '2026-10-11T12:00:00Z');

    expect(inspectSpy).toHaveBeenCalledTimes(1);
    expect(store.phase()).toBe('fetching');
    expect(store.isInspecting()).toBe(true);
    expect(store.ruleChecks().map(r => [r.id, r.status])).toEqual([
      ['I4', 'PASS'],
      ['I5', 'PENDING'],
      ['I6', 'PENDING'],
      ['I7', 'PENDING'],
    ]);

    resolveRpc({
      signature: validSignature,
      cluster: 'devnet',
      signatureValid: true,
      signatureByteLength: 64,
      signatureError: null,
      found: true,
      fetching: false,
      error: null,
      slot: 123456,
      blockTime: 1791720100,
      blockTimeIso: '2026-10-11T12:01:40.000Z',
      confirmationStatus: 'finalized',
      feeLamports: 5000,
      feeSol: 0.000005,
      err: null,
      extractedMemos: ['ARKHE:v1:expectedCommitment'],
      matchedArkheMemo: 'ARKHE:v1:expectedCommitment',
      extractedCommitment: 'expectedCommitment',
      expectedCommitment: 'expectedCommitment',
      commitmentMatches: true,
      blockTimeCompliesWithGeneratedAt: true,
      driftSeconds: 100,
      driftFormatted: '+1m 40s',
      programLogs: [],
      rawResult: {},
    });

    await pending;

    expect(store.phase()).toBe('resolved');
    expect(store.isInspecting()).toBe(false);
    expect(store.ruleChecks().map(r => [r.id, r.status])).toEqual([
      ['I4', 'PASS'],
      ['I5', 'PASS'],
      ['I6', 'PASS'],
      ['I7', 'PASS'],
    ]);
  });

  it('recovers and dismisses wallet errors through retryWalletBalance and dismissWalletError', async () => {
    solanaService.walletState.update(s => ({
      ...s,
      connected: true,
      publicKey: base58Encode(new Uint8Array(32).fill(9)),
      error: 'Saldo indisponível · timeout RPC',
    }));

    expect(store.walletError()).toBe('Saldo indisponível · timeout RPC');
    store.dismissWalletError();
    expect(store.walletError()).toBeNull();

    solanaService.walletState.update(s => ({...s, error: 'Erro temporário'}));
    const refreshSpy = vi.spyOn(solanaService, 'refreshBalance').mockResolvedValueOnce(undefined);

    await store.retryWalletBalance();
    expect(refreshSpy).toHaveBeenCalledTimes(1);
    expect(store.walletError()).toBeNull();
  });
});
