import { describe, it, expect, vi, afterEach } from 'vitest';
import { webcrypto } from 'node:crypto';
import { SolanaProxyError, SolanaWeb3Service } from './solana-web3.service';
import { base58Decode, base58Encode } from './crypto-utils';
import { memoMessage, signedMemoTransaction } from './solana-transaction';

afterEach(() => { vi.unstubAllGlobals(); sessionStorage.clear(); });

describe('Solana: real signatures and no synthetic success', () => {
  it('creates an Ed25519 payer and sends a verifiable signed Memo only once', async () => {
    vi.stubGlobal('crypto', webcrypto);
    sessionStorage.clear();
    const service = new SolanaWeb3Service();
    let submitted = 0;
    let signedBytes = new Uint8Array();
    let commitment = '';
    vi.spyOn(service, 'callRpc').mockImplementation(async (method, params) => {
      if (method === 'getBalance') return { value: 0 } as never;
      if (method === 'getLatestBlockhash') return { value: { blockhash: base58Encode(new Uint8Array(32).fill(4)) } } as never;
      if (method === 'sendTransaction') {
        submitted++;
        signedBytes = Uint8Array.from(atob(params![0] as string), character => character.charCodeAt(0));
        const payer = await crypto.subtle.importKey('raw', new Uint8Array(base58Decode(service.walletState().publicKey!)), 'Ed25519', false, ['verify']);
        expect(await crypto.subtle.verify('Ed25519', payer, signedBytes.slice(1, 65), signedBytes.slice(65))).toBe(true);
        const memo = new TextDecoder().decode(signedBytes.slice(-52));
        expect(new TextDecoder().decode(signedBytes)).toContain('ARKHE:v1:');
        expect(memo.length).toBeGreaterThan(0);
        return base58Encode(signedBytes.slice(1, 65)) as never;
      }
      if (method === 'getSignatureStatuses') return { value: [{ err: null, confirmationStatus: 'finalized' }] } as never;
      if (method === 'getTransaction') return { slot: 10, blockTime: 100, meta: { err: null, fee: 5000 }, transaction: { message: { instructions: [{ programId: 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr', parsed: 'ARKHE:v1:' + commitment }] } } } as never;
      throw new Error('Unexpected method ' + method);
    });
    await service.generateNewEphemeralWallet();
    expect(service.walletState().balanceSol).toBe(0);
    commitment = service.computeAnchorCommitment('a'.repeat(64), 'b'.repeat(64)).commitmentBase58;
    const result = await service.anchorToSolana('a'.repeat(64), 'b'.repeat(64));
    expect(result.slot).toBe(10);
    expect(submitted).toBe(1);
    expect(service.anchorProgress().step).toBe('completed');
  });

  it('reports missing transactions and failed airdrops without fabricated balances', async () => {
    sessionStorage.clear();
    const service = new SolanaWeb3Service();
    vi.spyOn(service, 'callRpc').mockResolvedValue(null as never);
    const report = await service.inspectTransaction(base58Encode(new Uint8Array(64).fill(2)), 'expected');
    expect(report.found).toBe(false);
    expect(report.commitmentMatches).toBe(false);
    expect(report.error).toBeTruthy();
    service.walletState.update(state => ({ ...state, connected: true, publicKey: base58Encode(new Uint8Array(32).fill(1)) }));
    vi.spyOn(service, 'callRpc').mockRejectedValue(new Error('offline'));
    await expect(service.requestAirdrop()).rejects.toThrow('offline');
    expect(service.walletState().balanceLamports).toBe(0);
    expect(() => memoMessage('invalid', 'invalid', 'test')).toThrow();
  });

  it('preserves the signed transaction ID after an ambiguous submission without retry', async () => {
    vi.stubGlobal('crypto', webcrypto);
    sessionStorage.clear();
    const service = new SolanaWeb3Service();
    let submissions = 0;
    vi.spyOn(service, 'callRpc').mockImplementation(async method => {
      if (method === 'getBalance') return { value: 0 } as never;
      if (method === 'getLatestBlockhash') return { value: { blockhash: base58Encode(new Uint8Array(32).fill(3)) } } as never;
      if (method === 'sendTransaction') { submissions++; throw new Error('response lost'); }
      throw new Error('Unexpected RPC call after lost response');
    });
    await service.generateNewEphemeralWallet();
    await expect(service.anchorToSolana('a'.repeat(64), 'b'.repeat(64))).rejects.toThrow('response lost');
    expect(submissions).toBe(1);
    expect(service.anchorProgress().step).toBe('error');
    expect(base58Decode(service.anchorProgress().txSignature!).length).toBe(64);
  });

  it('emits pt-BR error messages for invalid Solana keys, oversized memos, signatures, and digests', () => {
    const service = new SolanaWeb3Service();
    const validKey = base58Encode(new Uint8Array(32).fill(1));
    const validBlockhash = base58Encode(new Uint8Array(32).fill(2));

    expect(() => service.computeAnchorCommitment('short', 'b'.repeat(64))).toThrow(
      'O content_hash e a raiz MMR devem ser resumos hexadecimais de 32 bytes.'
    );
    expect(() => memoMessage(base58Encode(new Uint8Array(16).fill(1)), validBlockhash, 'ok')).toThrow(
      'Chave pública Solana ou blockhash inválido.'
    );
    expect(() => memoMessage(validKey, validBlockhash, 'x'.repeat(567))).toThrow(
      'O memo excede o limite máximo da transação.'
    );
    expect(() => signedMemoTransaction(new Uint8Array([1, 2, 3]), new Uint8Array(32))).toThrow(
      'Assinatura Ed25519 inválida.'
    );
  });

  it('callRpc surfaces structured HTTP error when mutation proxy returns 502 HTML', async () => {
    const service = new SolanaWeb3Service();
    const fetchMock = vi.fn().mockResolvedValue(
      new Response('<html><body><h1>502 Bad Gateway</h1><p>nginx</p></body></html>', {
        status: 502,
        statusText: 'Bad Gateway',
        headers: { 'Content-Type': 'text/html; charset=utf-8' }
      })
    );
    vi.stubGlobal('fetch', fetchMock);

    let caught: unknown;
    try {
      await service.callRpc('sendTransaction', ['AQ==']);
    } catch (error) {
      caught = error;
    }

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith('/api/solana-proxy', expect.objectContaining({ method: 'POST' }));
    expect(caught).toBeInstanceOf(SolanaProxyError);
    const proxyError = caught as SolanaProxyError;
    expect(proxyError.status).toBe(502);
    expect(proxyError.statusText).toBe('Bad Gateway');
    expect(proxyError.kind).toBe('non_json');
    expect(proxyError.message).toContain('HTTP 502');
    expect(proxyError.message).toContain('não-JSON');
    expect(proxyError.message).not.toContain('<html>');
    expect(proxyError.message).not.toContain('<h1>');
    expect(proxyError.message).not.toContain('SyntaxError');
    expect(proxyError.message).not.toContain('Unexpected token');
  });

  it('callRpc surfaces structured pt-BR errors for non-JSON and malformed JSON proxy fallback responses', async () => {
    const service = new SolanaWeb3Service();
    const fetchMock = vi
      .fn()
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValueOnce(
        new Response('{"jsonrpc":"2.0","result":', {
          status: 200,
          statusText: 'OK',
          headers: { 'Content-Type': 'application/json' }
        })
      );
    vi.stubGlobal('fetch', fetchMock);

    let caught: unknown;
    try {
      await service.callRpc('getSlot', []);
    } catch (error) {
      caught = error;
    }

    expect(caught).toBeInstanceOf(SolanaProxyError);
    const proxyError = caught as SolanaProxyError;
    expect(proxyError.status).toBe(200);
    expect(proxyError.kind).toBe('invalid_json');
    expect(proxyError.message).toContain('HTTP 200');
    expect(proxyError.message).toContain('JSON malformada');
    expect(proxyError.message).not.toContain('SyntaxError');
  });
});
