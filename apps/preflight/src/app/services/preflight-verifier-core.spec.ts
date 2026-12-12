import {vi} from 'vitest';
import {buildSampleScenarios} from './sample-ledgers';
import {sha256Sync} from './crypto-utils';
import {
  PreflightVerificationCoreParams,
  runPreflightVerificationCore
} from './preflight-verifier-core';
import {PreflightVerificationReport} from '../models/arkhe.types';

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
});
