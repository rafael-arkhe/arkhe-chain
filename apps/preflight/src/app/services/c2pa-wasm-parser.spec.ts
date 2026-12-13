import {C2PAManifestDetail} from '../models/arkhe.types';
import {generateMusicalWav} from './audio-synth';
import {embedC2paManifestInWav, parseC2paManifestWithWasm} from './c2pa-wasm-parser';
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

describe('c2pa-wasm-parser (client-side WebAssembly C2PA 2.4 parser)', () => {
  it('parses an embedded C2PA 2.4 JUMBF manifest in a signed WAV file and validates hard binding', async () => {
    const rawWav = generateMusicalWav('vivaldi');
    const signedWav = embedC2paManifestInWav(rawWav, SAMPLE_MANIFEST);

    const result = await parseC2paManifestWithWasm(signedWav);

    expect(result.parserBackend).toBe('wasm');
    expect(result.hasManifest).toBe(true);
    expect(result.status).toEqual({
      integrity: 'valid',
      signature: 'valid',
      hard_binding: 'match',
      trust: 'trusted',
    });
    expect(result.manifestDetail?.claimGenerator).toBe(SAMPLE_MANIFEST.claimGenerator);
    expect(result.manifestDetail?.certificate.issuer).toBe(SAMPLE_MANIFEST.certificate.issuer);
    expect(result.manifestDetail?.assertions.length).toBe(1);
  });

  it('detects hard-binding mismatch when signed WAV audio bytes are tampered', async () => {
    const rawWav = generateMusicalWav('vivaldi');
    const signedWav = embedC2paManifestInWav(rawWav, SAMPLE_MANIFEST);
    // Flip a PCM sample byte inside the audio payload
    const tampered = new Uint8Array(signedWav);
    tampered[60] ^= 0xff;

    const result = await parseC2paManifestWithWasm(tampered);

    expect(result.hasManifest).toBe(true);
    expect(result.status.hard_binding).toBe('mismatch');
    expect(result.status.integrity).toBe('invalid');
  });

  it('reports untrusted_self_signed certificate status accurately', async () => {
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
    expect(result.status.integrity).toBe('valid');
    expect(result.status.trust).toBe('untrusted_self_signed');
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

  it('returns parsed C2PA records from the Web Worker handler on REGISTER_AUDIO', async () => {
    const responses: PreflightWorkerResponse[] = [];
    const handler = createPreflightWorkerHandler(res => responses.push(res));

    const signedWav = embedC2paManifestInWav(generateMusicalWav('vivaldi'), SAMPLE_MANIFEST);
    const buf = new ArrayBuffer(signedWav.byteLength);
    new Uint8Array(buf).set(signedWav);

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
      expect(reg.c2paStatus.integrity).toBe('valid');
      expect(reg.c2paStatus.trust).toBe('trusted');
      expect(reg.c2paManifestDetail?.claimGenerator).toBe(SAMPLE_MANIFEST.claimGenerator);
    }
  });
});
