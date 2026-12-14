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
  parseJsonRejectingDuplicates,
  PreflightVerificationCoreParams,
  runGoldenVectors,
  runPreflightVerificationCore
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
});
