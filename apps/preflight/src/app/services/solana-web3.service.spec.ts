import { describe, it, expect, vi, afterEach } from 'vitest';
import { webcrypto } from 'node:crypto';
import {
  clearEphemeralWalletStorage,
  formatWalletInitError,
  SolanaProxyError,
  SolanaWeb3Service
} from './solana-web3.service';
import { base58Decode, base58Encode } from './crypto-utils';
import { memoMessage, signedMemoTransaction } from './solana-transaction';

const VALID_CONTENT_HASH = 'dbc1b4c900ffe48d575b5da5c638040125f65db0fe3e24494b76ea986457d986';
const VALID_MMR_ROOT = '4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a';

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
    commitment = service.computeAnchorCommitment(VALID_CONTENT_HASH, VALID_MMR_ROOT).commitmentBase58;
    const result = await service.anchorToSolana(VALID_CONTENT_HASH, VALID_MMR_ROOT);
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
    await expect(service.anchorToSolana(VALID_CONTENT_HASH, VALID_MMR_ROOT)).rejects.toThrow('response lost');
    expect(submissions).toBe(1);
    expect(service.anchorProgress().step).toBe('error');
    expect(base58Decode(service.anchorProgress().txSignature!).length).toBe(64);
  });

  it('emits pt-BR error messages for invalid Solana keys, oversized memos, signatures, and digests', () => {
    const service = new SolanaWeb3Service();
    const validKey = base58Encode(new Uint8Array(32).fill(1));
    const validBlockhash = base58Encode(new Uint8Array(32).fill(2));

    expect(() => service.computeAnchorCommitment('short', VALID_MMR_ROOT)).toThrow(
      'O content_hash e a raiz MMR devem ser resumos hexadecimais de 32 bytes.'
    );
    expect(() => service.computeAnchorCommitment('0'.repeat(64), VALID_MMR_ROOT)).toThrow(
      'O content_hash e a raiz MMR devem ser resumos hexadecimais de 32 bytes.'
    );
    expect(() => service.computeAnchorCommitment(VALID_CONTENT_HASH, '0'.repeat(64))).toThrow(
      'O content_hash e a raiz MMR devem ser resumos hexadecimais de 32 bytes.'
    );
    expect(() => service.computeAnchorCommitment('a'.repeat(64), 'b'.repeat(64))).toThrow(
      'O content_hash e a raiz MMR devem ser resumos hexadecimais de 32 bytes.'
    );
    expect(() => service.computeAnchorCommitment('A'.repeat(64), 'B'.repeat(64))).toThrow(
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
    const htmlBody = '<!DOCTYPE html><html><head><title>502 Bad Gateway</title></head><body><h1>502 Bad Gateway</h1></body></html>';
    const fetchSpy = vi.fn().mockResolvedValue(
      new Response(htmlBody, {
        status: 502,
        statusText: 'Bad Gateway',
        headers: { 'Content-Type': 'text/html; charset=utf-8' }
      })
    );
    vi.stubGlobal('fetch', fetchSpy);

    const service = new SolanaWeb3Service();
    let caught: unknown = null;
    try {
      await service.callRpc('sendTransaction', ['AQID']);
    } catch (error) {
      caught = error;
    }

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(caught).toBeInstanceOf(SolanaProxyError);
    expect(caught).not.toBeInstanceOf(SyntaxError);

    const proxyErr = caught as SolanaProxyError;
    expect(proxyErr.code).toBe('HTTP_ERROR');
    expect(proxyErr.status).toBe(502);
    expect(proxyErr.message).toContain('HTTP 502');
    expect(proxyErr.message).toContain('resposta HTML inesperada do gateway');
    expect(proxyErr.message).not.toContain('<html>');
    expect(proxyErr.message).not.toContain('<h1>');
    expect(proxyErr.message).not.toContain('SyntaxError');
  });

  it('preserves structured JSON error detail on non-OK proxy mutation', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ error: 'RPC indisponível (HTTP 503).' }), {
        status: 502,
        statusText: 'Bad Gateway',
        headers: { 'Content-Type': 'application/json' }
      })
    );
    vi.stubGlobal('fetch', fetchMock);
    const service = new SolanaWeb3Service();

    let caught: unknown = null;
    try {
      await service.callRpc('requestAirdrop', ['pubkey', 1000]);
    } catch (error) {
      caught = error;
    }

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(caught).toBeInstanceOf(SolanaProxyError);
    expect((caught as SolanaProxyError).code).toBe('HTTP_ERROR');
    expect((caught as SolanaProxyError).status).toBe(502);
    expect((caught as Error).message).toContain('RPC indisponível (HTTP 503).');
  });

  it('rejects non-JSON HTML proxy read response without SyntaxError', async () => {
    const fetchMock = vi
      .fn()
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValueOnce(
        new Response('<!doctype html><html><body>Gateway Fallback</body></html>', {
          status: 200,
          statusText: 'OK',
          headers: { 'Content-Type': 'text/html' }
        })
      );
    vi.stubGlobal('fetch', fetchMock);
    const service = new SolanaWeb3Service();

    let caught: unknown = null;
    try {
      await service.callRpc('getSlot', []);
    } catch (error) {
      caught = error;
    }

    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(caught).toBeInstanceOf(SolanaProxyError);
    expect(caught).not.toBeInstanceOf(SyntaxError);
    expect((caught as SolanaProxyError).code).toBe('NON_JSON_RESPONSE');
    expect((caught as SolanaProxyError).status).toBe(200);
    expect((caught as Error).message).toContain('resposta não-JSON');
  });

  it('tracks walletState().airdropping during requestAirdrop, blocks duplicate calls, and resets on error', async () => {
    sessionStorage.clear();
    const service = new SolanaWeb3Service();
    const pubkey = base58Encode(new Uint8Array(32).fill(7));
    const sig = base58Encode(new Uint8Array(64).fill(9));
    service.walletState.update(s => ({ ...s, connected: true, publicKey: pubkey }));

    expect(service.walletState().airdropping).toBe(false);

    let resolveAirdrop!: (value: string) => void;
    const airdropPending = new Promise<string>(resolve => {
      resolveAirdrop = resolve;
    });

    vi.spyOn(service, 'callRpc').mockImplementation(async method => {
      if (method === 'requestAirdrop') return airdropPending as never;
      if (method === 'getSignatureStatuses') {
        return { value: [{ err: null, confirmationStatus: 'finalized' }] } as never;
      }
      if (method === 'getBalance') return { value: 1_000_000_000 } as never;
      throw new Error('Unexpected method ' + method);
    });

    const firstCall = service.requestAirdrop();
    expect(service.walletState().airdropping).toBe(true);

    // Concurrent duplicate airdrop must be rejected while in progress
    await expect(service.requestAirdrop()).rejects.toThrow('Airdrop já está em andamento.');

    resolveAirdrop(sig);
    expect(await firstCall).toBe(sig);
    expect(service.walletState().airdropping).toBe(false);
    expect(service.walletState().balanceLamports).toBe(1_000_000_000);

    // Error path must also reset airdropping to false
    vi.spyOn(service, 'callRpc').mockRejectedValueOnce(new Error('faucet rate limit'));
    await expect(service.requestAirdrop()).rejects.toThrow('faucet rate limit');
    expect(service.walletState().airdropping).toBe(false);
  });

  it('clearEphemeralWalletStorage e formatWalletInitError seguem contrato seguro em pt-BR', () => {
    const removedKeys: string[] = [];
    clearEphemeralWalletStorage({
      removeItem: (key: string) => {
        removedKeys.push(key);
      }
    });
    expect(removedKeys).toEqual(['arkhe_ephemeral_v2', 'arkhe_ephemeral_v2_pubkey']);

    expect(() => clearEphemeralWalletStorage(null)).not.toThrow();
    expect(() =>
      clearEphemeralWalletStorage({
        removeItem: () => {
          throw new DOMException('Access denied', 'SecurityError');
        }
      })
    ).not.toThrow();

    const secMessage = formatWalletInitError(new DOMException('Access denied', 'SecurityError'));
    expect(secMessage).toBe(
      'Armazenamento de sessão indisponível no navegador. A carteira efêmera permanecerá apenas em memória.'
    );
    expect(secMessage).not.toContain('SecurityError');
    expect(secMessage).not.toContain('Access denied');

    const genericMessage = formatWalletInitError(new Error('raw internal failure'));
    expect(genericMessage).toBe('Não foi possível restaurar a carteira efêmera armazenada.');
    expect(genericMessage).not.toContain('raw internal failure');

    const objectMessage = formatWalletInitError({ raw: true });
    expect(objectMessage).toBe('Não foi possível restaurar a carteira efêmera armazenada.');
    expect(objectMessage).not.toContain('[object Object]');
  });

  it('disconnectWallet e initStoredEphemeralWallet degradam sem erro quando sessionStorage lança SecurityError', async () => {
    vi.stubGlobal('crypto', webcrypto);
    const securityError = new DOMException('Access denied', 'SecurityError');
    const blockedStorage = {
      getItem: vi.fn(() => {
        throw securityError;
      }),
      setItem: vi.fn(() => {
        throw securityError;
      }),
      removeItem: vi.fn(() => {
        throw securityError;
      }),
      clear: vi.fn(() => {
        throw securityError;
      }),
      key: vi.fn(() => null),
      length: 0
    };
    vi.stubGlobal('sessionStorage', blockedStorage);

    const service = new SolanaWeb3Service();
    await new Promise(resolve => setTimeout(resolve, 0));

    expect(service.walletState().connected).toBe(false);
    expect(service.walletState().error).toBeNull();

    vi.spyOn(service, 'callRpc').mockResolvedValue({ value: 500_000_000 } as never);
    await service.generateNewEphemeralWallet();
    expect(service.walletState().connected).toBe(true);
    expect(service.walletState().publicKey).toBeTruthy();
    expect(service.walletState().error).toBeNull();

    expect(() => service.disconnectWallet()).not.toThrow();
    expect(service.walletState().connected).toBe(false);
    expect(service.walletState().publicKey).toBeNull();
    expect(service.walletState().balanceLamports).toBe(0);
    expect(service.walletState().balanceSol).toBe(0);
    expect(service.walletState().error).toBeNull();
  });
});
