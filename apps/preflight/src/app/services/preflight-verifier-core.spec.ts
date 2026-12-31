import {vi} from 'vitest';
import {buildSampleScenarios} from './sample-ledgers';
import {
  base58Decode,
  canonicalJsonString,
  hexToBytes,
  sha256Sync
} from './crypto-utils';
import {
  computeContentHash,
  formatJsonError,
  isHex64,
  isPlaceholderSha256Hex,
  MAX_LEDGER_JSON_BYTES,
  parseJsonRejectingDuplicates,
  PreflightVerificationCoreParams,
  runGoldenVectors,
  runPreflightVerificationCore,
  validateJsonByteLength,
  validateJsonSize
} from './preflight-verifier-core';
import {ArkheLedger, PreflightVerificationReport} from '../models/arkhe.types';

function stripVolatileFields(report: PreflightVerificationReport) {
  const clone = {...report};
  delete (clone as Partial<PreflightVerificationReport>).timestamp;
  delete (clone as Partial<PreflightVerificationReport>).executionTimeMs;
  return clone;
}

describe('preflight-verifier-core', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('produces identical reports across all built-in scenarios using bytes vs cached SHA-256 digests', async () => {
    const scenarios = buildSampleScenarios();
    expect(scenarios.length).toBeGreaterThan(0);

    for (const scenario of scenarios) {
      const shaA = sha256Sync(scenario.audioABytes);
      const shaB = sha256Sync(scenario.audioBBytes);

      for (const mode of ['release', 'sanity'] as const) {
        const baseParams: Omit<PreflightVerificationCoreParams, 'audioABytes' | 'audioBBytes' | 'audioASha256' | 'audioBSha256'> = {
          ledger: scenario.ledger,
          mode,
          trustPolicy: scenario.ledger.trust_policy,
          requireTrustPolicy: null,
          c2paAVerified: scenario.c2paAVerified,
          c2paBVerified: scenario.c2paBVerified,
          online: false
        };

        const reportFromBytes = await runPreflightVerificationCore({
          ...baseParams,
          audioABytes: scenario.audioABytes,
          audioBBytes: scenario.audioBBytes
        });

        const reportFromDigests = await runPreflightVerificationCore({
          ...baseParams,
          audioASha256: shaA,
          audioBSha256: shaB
        });

        expect(stripVolatileFields(reportFromDigests)).toEqual(stripVolatileFields(reportFromBytes));

        // Verify expected core check IDs are present
        const checkIds = new Set(reportFromDigests.checks.map(c => c.id));
        expect(checkIds.has('P0a')).toBe(true);
        expect(checkIds.has('P0b')).toBe(true);
        expect(checkIds.has('I1a')).toBe(true);
        expect(checkIds.has('I1b')).toBe(true);
        expect(checkIds.has('I2')).toBe(true);
        expect(checkIds.has('I3')).toBe(true);
        expect(checkIds.has('I13')).toBe(true);
        expect(checkIds.has('I14')).toBe(true);
        expect(checkIds.has('H1')).toBe(true);
      }
    }
  });

  it('produces identical reports when crypto.subtle is unavailable (plain HTTP fallback)', async () => {
    const scenario = buildSampleScenarios()[0];

    const withSubtle = await runPreflightVerificationCore({
      ledger: scenario.ledger,
      mode: 'release',
      trustPolicy: scenario.ledger.trust_policy,
      audioABytes: scenario.audioABytes,
      audioBBytes: scenario.audioBBytes,
      c2paAVerified: scenario.c2paAVerified,
      c2paBVerified: scenario.c2paBVerified,
      online: false
    });

    const originalCrypto = globalThis.crypto;
    Object.defineProperty(globalThis, 'crypto', {
      value: {subtle: undefined},
      configurable: true
    });

    try {
      const withoutSubtle = await runPreflightVerificationCore({
        ledger: scenario.ledger,
        mode: 'release',
        trustPolicy: scenario.ledger.trust_policy,
        audioABytes: scenario.audioABytes,
        audioBBytes: scenario.audioBBytes,
        c2paAVerified: scenario.c2paAVerified,
        c2paBVerified: scenario.c2paBVerified,
        online: false
      });

      expect(stripVolatileFields(withoutSubtle)).toEqual(stripVolatileFields(withSubtle));
      expect(withoutSubtle.checks.find(c => c.id === 'I1a')?.result).toBe('PASS');
      expect(withoutSubtle.checks.find(c => c.id === 'I1b')?.result).toBe('PASS');
    } finally {
      Object.defineProperty(globalThis, 'crypto', {
        value: originalCrypto,
        configurable: true
      });
    }
  });

  it('emits pt-BR runtime errors for content hashing, duplicate JSON keys, and crypto primitives', () => {
    expect(() => computeContentHash({schema_version: '9.9'} as unknown as ArkheLedger)).toThrow(
      'Versão de schema não suportada: 9.9.'
    );

    expect(() => computeContentHash({schema_version: '1.1'} as unknown as ArkheLedger)).toThrow(
      'Campo obrigatório ausente no conteúdo: generated_at.'
    );

    const dup = parseJsonRejectingDuplicates('{"a":1,"a":2}');
    expect(dup.parsed).toBeNull();
    expect(dup.error).toBe('Chave JSON duplicada: "a".');

    const syntaxRes = parseJsonRejectingDuplicates('{invalid');
    expect(syntaxRes.parsed).toBeNull();
    expect(syntaxRes.error).toMatch(/^JSON inválido:/);
    expect(syntaxRes.error).not.toMatch(/SyntaxError|Expected property name|Unexpected token/i);

    expect(formatJsonError(new SyntaxError('Unexpected end of JSON input'))).toBe(
      'JSON inválido: fim inesperado do conteúdo.'
    );
    expect(formatJsonError(new Error('Chave JSON duplicada: "x".'))).toBe('Chave JSON duplicada: "x".');
    expect(formatJsonError(null, 'Falha padrão.')).toBe('Falha padrão.');

    expect(validateJsonByteLength(MAX_LEDGER_JSON_BYTES)).toBeNull();
    expect(validateJsonByteLength(MAX_LEDGER_JSON_BYTES + 1)).toContain('excede o limite máximo');
    expect(validateJsonSize('{"ok":true}')).toBeNull();

    expect(() => base58Decode('0invalid')).toThrow('Caractere Base58 inválido: "0".');
    expect(() => hexToBytes('abc')).toThrow('A string hexadecimal deve ter comprimento par.');
    expect(() => canonicalJsonString(Number.NaN)).toThrow('RFC 8785 não permite NaN nem Infinity.');
    expect(() => canonicalJsonString(Infinity)).toThrow('RFC 8785 não permite NaN nem Infinity.');
    expect(() => canonicalJsonString(undefined)).toThrow('Tipo não suportado para RFC 8785: undefined.');
  });

  it('returns 16 passing golden vectors with pt-BR detail messages', () => {
    const vectors = runGoldenVectors();
    expect(vectors).toHaveLength(16);
    for (const vector of vectors) {
      expect(vector.status).toBe('PASS');
      expect(vector.detail.length).toBeGreaterThan(0);
      expect(vector.detail).not.toMatch(/Peak & bag|Mountain height|peaks bagged|Balanced tree|Bagging applies|Direction order|Canonical ordering|Different policies|Rejected duplicate|emits PASS|diverges from artifact|Release gate strictly|Indeterminate version|Rejects basis|Rejects snapshot|Context difference/);
    }
  });

  it('runPreflightVerificationCore reports structured pt-BR error in check I5 when Solana proxy returns 200 OK HTML or 502 Bad Gateway', async () => {
    const scenario = buildSampleScenarios()[0];

    // 1) Proxy returns 200 OK with HTML gateway fallback
    const html200Fetch = vi
      .fn()
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValueOnce(
        new Response('<!doctype html><html><body>Gateway Fallback</body></html>', {
          status: 200,
          statusText: 'OK',
          headers: {'Content-Type': 'text/html; charset=utf-8'}
        })
      );
    vi.stubGlobal('fetch', html200Fetch);

    const report200Html = await runPreflightVerificationCore({
      ledger: scenario.ledger,
      mode: 'release',
      trustPolicy: scenario.ledger.trust_policy,
      audioABytes: scenario.audioABytes,
      audioBBytes: scenario.audioBBytes,
      c2paAVerified: scenario.c2paAVerified,
      c2paBVerified: scenario.c2paBVerified,
      online: true
    });

    const checkI5Html200 = report200Html.checks.find(c => c.id === 'I5');
    expect(html200Fetch).toHaveBeenCalledTimes(2);
    expect(checkI5Html200).toBeDefined();
    expect(checkI5Html200?.result).toBe('FAIL');
    expect(checkI5Html200?.detail).toContain('Proxy Solana retornou HTTP 200');
    expect(checkI5Html200?.detail).toContain('resposta não-JSON');
    expect(checkI5Html200?.detail).toContain('resposta HTML inesperada do gateway');
    expect(checkI5Html200?.detail).not.toMatch(/^Error:/);
    expect(checkI5Html200?.detail).not.toContain('SyntaxError');
    expect(checkI5Html200?.detail).not.toContain('<html>');

    // 2) Proxy returns 502 Bad Gateway with HTML error page
    const html502Fetch = vi
      .fn()
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValueOnce(
        new Response('<!DOCTYPE html><html><head><title>502 Bad Gateway</title></head><body><h1>502 Bad Gateway</h1></body></html>', {
          status: 502,
          statusText: 'Bad Gateway',
          headers: {'Content-Type': 'text/html; charset=utf-8'}
        })
      );
    vi.stubGlobal('fetch', html502Fetch);

    const report502 = await runPreflightVerificationCore({
      ledger: scenario.ledger,
      mode: 'release',
      trustPolicy: scenario.ledger.trust_policy,
      audioABytes: scenario.audioABytes,
      audioBBytes: scenario.audioBBytes,
      c2paAVerified: scenario.c2paAVerified,
      c2paBVerified: scenario.c2paBVerified,
      online: true
    });

    const checkI5Html502 = report502.checks.find(c => c.id === 'I5');
    expect(html502Fetch).toHaveBeenCalledTimes(2);
    expect(checkI5Html502).toBeDefined();
    expect(checkI5Html502?.result).toBe('FAIL');
    expect(checkI5Html502?.detail).toContain('Proxy Solana retornou HTTP 502 Bad Gateway');
    expect(checkI5Html502?.detail).toContain('resposta HTML inesperada do gateway');
    expect(checkI5Html502?.detail).not.toMatch(/^Error:/);
    expect(checkI5Html502?.detail).not.toContain('SyntaxError');
    expect(checkI5Html502?.detail).not.toContain('<h1>');
    expect(report502.checks.find(c => c.id === 'I6')?.result).toBe('NOT_CHECKED');
    expect(report502.checks.find(c => c.id === 'I7')?.result).toBe('NOT_CHECKED');
  });

  it('rejects placeholder SHA-256 digests in isPlaceholderSha256Hex and isHex64', () => {
    const validDigest = sha256Sync(new TextEncoder().encode('arkhe-valid-digest-vector'));
    const placeholders = [
      '0'.repeat(64),
      'a'.repeat(64),
      'f'.repeat(64),
      'A'.repeat(64),
      'deadbeef'.repeat(8),
      '0123456789abcdef'.repeat(4)
    ];

    expect(isPlaceholderSha256Hex(validDigest)).toBe(false);
    expect(isPlaceholderSha256Hex('not-a-hex-digest')).toBe(false);
    expect(isPlaceholderSha256Hex(null)).toBe(false);
    expect(isHex64(validDigest)).toBe(true);

    for (const placeholder of placeholders) {
      expect(isPlaceholderSha256Hex(placeholder)).toBe(true);
      expect(isHex64(placeholder.toLowerCase())).toBe(false);
    }
  });

  it('fails closed in I14, I8a, and I1a/I1b when placeholder SHA-256 digests are supplied', async () => {
    const scenario = buildSampleScenarios()[0];

    // I14: placeholder script_sha256 must fail
    const ledgerI14: ArkheLedger = {
      ...structuredClone(scenario.ledger),
      script_sha256: '0'.repeat(64)
    };
    const reportI14 = await runPreflightVerificationCore({
      ledger: ledgerI14,
      mode: 'release',
      trustPolicy: ledgerI14.trust_policy,
      audioABytes: scenario.audioABytes,
      audioBBytes: scenario.audioBBytes,
      c2paAVerified: scenario.c2paAVerified,
      c2paBVerified: scenario.c2paBVerified,
      online: false
    });
    expect(reportI14.checks.find(c => c.id === 'I14')?.result).toBe('FAIL');

    // I8a: placeholder anchor.mmr_root must fail
    const ledgerI8a: ArkheLedger = structuredClone(scenario.ledger);
    ledgerI8a.anchor = {
      ...ledgerI8a.anchor!,
      mmr_root: 'a'.repeat(64)
    };
    const reportI8a = await runPreflightVerificationCore({
      ledger: ledgerI8a,
      mode: 'release',
      trustPolicy: ledgerI8a.trust_policy,
      audioABytes: scenario.audioABytes,
      audioBBytes: scenario.audioBBytes,
      c2paAVerified: scenario.c2paAVerified,
      c2paBVerified: scenario.c2paBVerified,
      online: false
    });
    expect(reportI8a.checks.find(c => c.id === 'I8a')?.result).toBe('FAIL');

    // I1a / I1b: matching placeholder audio digests must still fail closed
    const ledgerI1: ArkheLedger = structuredClone(scenario.ledger);
    ledgerI1.target_a = {
      ...ledgerI1.target_a,
      sha256: '0'.repeat(64)
    };
    ledgerI1.target_b = {
      ...ledgerI1.target_b,
      sha256: 'a'.repeat(64)
    };
    const reportI1 = await runPreflightVerificationCore({
      ledger: ledgerI1,
      mode: 'release',
      trustPolicy: ledgerI1.trust_policy,
      audioASha256: '0'.repeat(64),
      audioBSha256: 'a'.repeat(64),
      c2paAVerified: scenario.c2paAVerified,
      c2paBVerified: scenario.c2paBVerified,
      online: false
    });
    expect(reportI1.checks.find(c => c.id === 'I1a')?.result).toBe('FAIL');
    expect(reportI1.checks.find(c => c.id === 'I1b')?.result).toBe('FAIL');
  });
});
