import {C2PAManifestDetail} from '../models/arkhe.types';
import {generateMusicalWav} from './audio-synth';
import {
  C2PA_MANIFEST_STORE_UUID,
  embedC2paManifestInWav,
  parseC2paManifestWithWasm,
} from './c2pa-wasm-parser';
import {createPreflightWorkerHandler} from './preflight-worker.handler';
import {PreflightWorkerResponse} from './preflight-worker.protocol';

const SAMPLE_MANIFEST: C2PAManifestDetail = {
  claimGenerator: 'Arkhe C2PA Audio Signer v23.0',
  title: 'Local Studio Take (Signed)',
  format: 'audio/wav',
  hardBindingSha256: '0'.repeat(64),
  certificate: {
    subject: 'CN=Arkhe Local Studio, O=Arkhe Lab, C=BR',
    issuer: 'CN=DigiCert Global Root CA, O=DigiCert Inc, C=US',
    serialNumber: '11:22:33:44:55:66',
    validFrom: '2026-01-01T00:00:00Z',
    validTo: '2029-01-01T00:00:00Z',
    fingerprintSha256: 'ab'.repeat(32),
    status: 'trusted',
  },
  assertions: [
    {
      label: 'c2pa.actions',
      data: {actions: [{action: 'c2pa.created'}]},
    },
  ],
};

function buildBinaryJumbfWav(bodyAscii: string, overrideDeclaredLen?: number): Uint8Array {
  const baseWav = generateMusicalWav('vivaldi');
  const labelBytes = new TextEncoder().encode('c2pa\0');
  const jumdLen = 8 + C2PA_MANIFEST_STORE_UUID.length + 1 + labelBytes.length;
  const bodyBytes = new TextEncoder().encode(bodyAscii);
  const cborBoxLen = 8 + bodyBytes.length;
  const jumbLen = 8 + jumdLen + cborBoxLen;
  const declaredLen = overrideDeclaredLen ?? jumbLen;

  const jumb = new Uint8Array(jumbLen);
  const view = new DataView(jumb.buffer);
  view.setUint32(0, declaredLen, false);
  jumb.set(new TextEncoder().encode('jumb'), 4);

  view.setUint32(8, jumdLen, false);
  jumb.set(new TextEncoder().encode('jumd'), 12);
  jumb.set(C2PA_MANIFEST_STORE_UUID, 16);
  jumb[32] = 0x03;
  jumb.set(labelBytes, 33);

  const cborOffset = 8 + jumdLen;
  view.setUint32(cborOffset, cborBoxLen, false);
  jumb.set(new TextEncoder().encode('cbor'), cborOffset + 4);
  jumb.set(bodyBytes, cborOffset + 8);

  const out = new Uint8Array(baseWav.length + jumb.length);
  out.set(baseWav, 0);
  out.set(jumb, baseWav.length);
  return out;
}

describe('c2pa-wasm-parser (client-side WebAssembly C2PA 2.4 parser)', () => {
  it('extracts embedded C2PA 2.4 JUMBF metadata as structural-only and validates hard binding without trusting self-asserted signatures', async () => {
    const rawWav = generateMusicalWav('vivaldi');
    const signedWav = embedC2paManifestInWav(rawWav, SAMPLE_MANIFEST);

    const result = await parseC2paManifestWithWasm(signedWav);

    expect(result.parserBackend).toBe('wasm');
    expect(result.hasManifest).toBe(true);
    expect(result.status).toEqual({
      integrity: 'structural_only',
      signature: 'not_checked_browser',
      hard_binding: 'match',
      trust: 'not_checked_cli_required',
      source: 'browser_jumbf_scan',
    });
    expect(result.manifestDetail?.claimGenerator).toBe(SAMPLE_MANIFEST.claimGenerator);
    expect(result.manifestDetail?.certificate.issuer).toBe(SAMPLE_MANIFEST.certificate.issuer);
    expect(result.manifestDetail?.certificate.status).toBe('untrusted_self_signed');
    expect(result.manifestDetail?.assertions.length).toBe(1);
  });

  it('detects hard-binding mismatch when WAV audio bytes are tampered while keeping structural-only status', async () => {
    const rawWav = generateMusicalWav('vivaldi');
    const signedWav = embedC2paManifestInWav(rawWav, SAMPLE_MANIFEST);
    // Flip a PCM sample byte inside the audio payload
    const tampered = new Uint8Array(signedWav);
    tampered[60] ^= 0xff;

    const result = await parseC2paManifestWithWasm(tampered);

    expect(result.hasManifest).toBe(true);
    expect(result.status.hard_binding).toBe('mismatch');
    expect(result.status.integrity).toBe('structural_only');
    expect(result.status.signature).toBe('not_checked_browser');
    expect(result.status.trust).toBe('not_checked_cli_required');
    expect(result.status.source).toBe('browser_jumbf_scan');
  });

  it('forces untrusted_self_signed certificate status regardless of self-asserted JSON claims', async () => {
    const rawWav = generateMusicalWav('richter');
    const selfSignedManifest: C2PAManifestDetail = {
      ...SAMPLE_MANIFEST,
      certificate: {
        ...SAMPLE_MANIFEST.certificate,
        status: 'untrusted_self_signed',
      },
    };
    const signedWav = embedC2paManifestInWav(rawWav, selfSignedManifest);

    const result = await parseC2paManifestWithWasm(signedWav);

    expect(result.hasManifest).toBe(true);
    expect(result.status.integrity).toBe('structural_only');
    expect(result.status.signature).toBe('not_checked_browser');
    expect(result.status.trust).toBe('not_checked_cli_required');
    expect(result.manifestDetail?.certificate.status).toBe('untrusted_self_signed');
  });

  it('reports missing C2PA manifest cleanly for unsigned WAV files', async () => {
    const unsignedWav = generateMusicalWav('vivaldi');
    const result = await parseC2paManifestWithWasm(unsignedWav);

    expect(result.hasManifest).toBe(false);
    expect(result.manifestDetail).toBeNull();
    expect(result.status).toEqual({
      integrity: 'missing',
      signature: 'missing',
      hard_binding: 'missing',
      trust: 'missing',
    });
  });

  it('returns structural-only C2PA records from the Web Worker handler on REGISTER_AUDIO and rejects self-asserted trusted JSON', async () => {
    const responses: PreflightWorkerResponse[] = [];
    const handler = createPreflightWorkerHandler(res => responses.push(res));

    const spoofedWav = embedC2paManifestInWav(generateMusicalWav('vivaldi'), SAMPLE_MANIFEST, {
      signatureValid: true,
    });
    const buf = new ArrayBuffer(spoofedWav.byteLength);
    new Uint8Array(buf).set(spoofedWav);

    await handler.handleMessage({
      type: 'REGISTER_AUDIO',
      requestId: 1,
      audioId: 'audio-c2pa-1',
      buffer: buf,
    });

    expect(responses.length).toBe(1);
    const reg = responses[0];
    expect(reg.type).toBe('AUDIO_REGISTERED');
    if (reg.type === 'AUDIO_REGISTERED') {
      expect(reg.hasC2paManifest).toBe(true);
      expect(reg.c2paStatus).toEqual({
        integrity: 'structural_only',
        signature: 'not_checked_browser',
        hard_binding: 'match',
        trust: 'not_checked_cli_required',
        source: 'browser_jumbf_scan',
      });
      expect(reg.c2paStatus.integrity).not.toBe('valid');
      expect(reg.c2paStatus.signature).not.toBe('valid');
      expect(reg.c2paStatus.trust).not.toBe('trusted');
      expect(reg.c2paManifestDetail?.certificate.status).not.toBe('trusted');
      expect(reg.c2paManifestDetail?.certificate.status).toBe('untrusted_self_signed');
      expect(reg.c2paManifestDetail?.claimGenerator).toBe(SAMPLE_MANIFEST.claimGenerator);
    }
  });

  it('never promotes raw binary JUMBF c2cs or c2pa.signature markers to valid integrity or signature', async () => {
    const binaryWavWithC2csMarker = buildBinaryJumbfWav(
      'claim_generator=SpoofedBinaryTool/1.0 c2cs c2pa.signature c2pa.actions',
    );

    const binRes = await parseC2paManifestWithWasm(binaryWavWithC2csMarker);

    expect(binRes.hasManifest).toBe(true);
    expect(binRes.status).toEqual({
      integrity: 'structural_only',
      signature: 'not_checked_browser',
      hard_binding: 'not_checked',
      trust: 'not_checked_cli_required',
      source: 'browser_jumbf_scan',
    });
    expect(binRes.status.integrity).not.toBe('valid');
    expect(binRes.status.signature).not.toBe('valid');
    expect(binRes.manifestDetail?.certificate.status).toBe('untrusted_self_signed');
    expect(binRes.manifestDetail?.assertions.map(a => a.label)).toContain('c2pa.actions');
  });

  it('continues to fail closed with parseError on truncated JUMBF superboxes', async () => {
    const truncatedWav = buildBinaryJumbfWav('c2cs', 999999);
    const result = await parseC2paManifestWithWasm(truncatedWav);

    expect(result.hasManifest).toBe(true);
    expect(result.status.integrity).toBe('invalid');
    expect(result.status.signature).toBe('invalid');
    expect(result.manifestDetail).toBeNull();
    expect(result.parseError).toContain('Superbox JUMBF truncado ou corrompido');
  });
});
