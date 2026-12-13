import {scanJumbfC2pa} from './jumbf-c2pa-scanner';
import {createPreflightWorkerHandler} from './preflight-worker.handler';
import {PreflightWorkerResponse} from './preflight-worker.protocol';

// --- Test Binary Builders (ISO 19566-5 JUMBF & Minimal CBOR) ---

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function asciiBytes(str: string): Uint8Array {
  const out = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) out[i] = str.charCodeAt(i);
  return out;
}

function uint32BE(val: number): Uint8Array {
  return new Uint8Array([(val >>> 24) & 0xff, (val >>> 16) & 0xff, (val >>> 8) & 0xff, val & 0xff]);
}

function uint32LE(val: number): Uint8Array {
  return new Uint8Array([val & 0xff, (val >>> 8) & 0xff, (val >>> 16) & 0xff, (val >>> 24) & 0xff]);
}

function synchsafe32(val: number): Uint8Array {
  return new Uint8Array([
    (val >>> 21) & 0x7f,
    (val >>> 14) & 0x7f,
    (val >>> 7) & 0x7f,
    val & 0x7f,
  ]);
}

function cborHead(major: number, len: number): Uint8Array {
  const prefix = major << 5;
  if (len < 24) return new Uint8Array([prefix | len]);
  if (len < 256) return new Uint8Array([prefix | 24, len]);
  return new Uint8Array([prefix | 25, (len >> 8) & 0xff, len & 0xff]);
}

function cborText(str: string): Uint8Array {
  const utf8 = new TextEncoder().encode(str);
  return concatBytes(cborHead(3, utf8.length), utf8);
}

function cborBytes(data: Uint8Array): Uint8Array {
  return concatBytes(cborHead(2, data.length), data);
}

function cborMap(entries: [string, Uint8Array][]): Uint8Array {
  const parts: Uint8Array[] = [cborHead(5, entries.length)];
  for (const [k, v] of entries) {
    parts.push(cborText(k), v);
  }
  return concatBytes(...parts);
}

function buildBox(type: string, payload: Uint8Array): Uint8Array {
  return concatBytes(uint32BE(8 + payload.length), asciiBytes(type), payload);
}

function buildJumd(uuidPrefix4: string, label: string): Uint8Array {
  const uuid = new Uint8Array(16);
  uuid.set(asciiBytes(uuidPrefix4), 0);
  // toggles = 0x03 (requestable + label present)
  const labelBytes = concatBytes(new TextEncoder().encode(label), new Uint8Array([0]));
  return buildBox('jumd', concatBytes(uuid, new Uint8Array([0x03]), labelBytes));
}

export function buildTestC2paJumbfSuperbox(options?: {
  claimGenerator?: string;
  title?: string;
  format?: string;
  digestBytes?: Uint8Array;
  useJsonAssertion?: boolean;
}): Uint8Array {
  const claimGenerator = options?.claimGenerator ?? 'Arkhe Studio/2.3';
  const title = options?.title ?? 'vivaldi_master.wav';
  const format = options?.format ?? 'audio/wav';
  const digestBytes = options?.digestBytes ?? new Uint8Array(32).fill(0xab);

  const claimCbor = cborMap([
    ['claim_generator', cborText(claimGenerator)],
    ['dc:title', cborText(title)],
    ['dc:format', cborText(format)],
  ]);

  const claimBox = buildBox(
    'jumb',
    concatBytes(buildJumd('c2cl', 'c2pa.claim'), buildBox('cbor', claimCbor))
  );

  let hashContentBox: Uint8Array;
  if (options?.useJsonAssertion) {
    const hex = Array.from(digestBytes)
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');
    hashContentBox = buildBox(
      'json',
      new TextEncoder().encode(JSON.stringify({alg: 'sha256', hash: hex}))
    );
  } else {
    const hashCbor = cborMap([
      ['alg', cborText('sha256')],
      ['hash', cborBytes(digestBytes)],
    ]);
    hashContentBox = buildBox('cbor', hashCbor);
  }

  const hashBox = buildBox(
    'jumb',
    concatBytes(buildJumd('c2as', 'c2pa.hash.data'), hashContentBox)
  );

  const assertionsBox = buildBox(
    'jumb',
    concatBytes(buildJumd('c2as', 'c2pa.assertions'), hashBox)
  );

  const manifestBox = buildBox(
    'jumb',
    concatBytes(buildJumd('c2ma', 'urn:uuid:arkhe-test-manifest'), assertionsBox, claimBox)
  );

  return buildBox('jumb', concatBytes(buildJumd('c2pa', 'c2pa'), manifestBox));
}

export function wrapInWav(chunkId: 'C2PA' | 'JUMB' | null, payload?: Uint8Array): Uint8Array {
  const fmtChunk = concatBytes(asciiBytes('fmt '), uint32LE(16), new Uint8Array(16));
  const dataChunk = concatBytes(asciiBytes('data'), uint32LE(8), new Uint8Array(8));
  let extraChunk: Uint8Array = new Uint8Array(0);
  if (chunkId && payload) {
    const pad = payload.length & 1 ? new Uint8Array([0]) : new Uint8Array(0);
    extraChunk = concatBytes(asciiBytes(chunkId), uint32LE(payload.length), payload, pad);
  }
  const body = concatBytes(asciiBytes('WAVE'), fmtChunk, dataChunk, extraChunk);
  return concatBytes(asciiBytes('RIFF'), uint32LE(body.length), body);
}

function wrapInMp4(jumbfPayload: Uint8Array): Uint8Array {
  const ftyp = buildBox('ftyp', concatBytes(asciiBytes('M4A '), uint32BE(0), asciiBytes('M4A ')));
  const c2paUuid = new Uint8Array([
    0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c,
    0x92, 0x97, 0x58, 0x28, 0x87, 0x7e, 0xc4, 0x81,
  ]);
  const uuidBox = buildBox('uuid', concatBytes(c2paUuid, jumbfPayload));
  return concatBytes(ftyp, uuidBox);
}

function wrapInId3v24(jumbfPayload: Uint8Array): Uint8Array {
  const geobBody = concatBytes(
    new Uint8Array([0x03]), // UTF-8 encoding
    asciiBytes('application/x-c2pa-manifest-store'),
    new Uint8Array([0]),
    asciiBytes('manifest.c2pa'),
    new Uint8Array([0]),
    asciiBytes('C2PA Manifest'),
    new Uint8Array([0]),
    jumbfPayload
  );
  const frameHeader = concatBytes(
    asciiBytes('GEOB'),
    synchsafe32(geobBody.length),
    new Uint8Array([0, 0])
  );
  const frame = concatBytes(frameHeader, geobBody);
  const id3Header = concatBytes(
    asciiBytes('ID3'),
    new Uint8Array([4, 0, 0]),
    synchsafe32(frame.length)
  );
  return concatBytes(id3Header, frame);
}

function wrapInFlac(jumbfPayload: Uint8Array): Uint8Array {
  const appBody = concatBytes(asciiBytes('C2PA'), jumbfPayload);
  const len = appBody.length;
  // Last metadata block (0x80) | blockType 2 (APPLICATION) = 0x82
  const header = new Uint8Array([0x82, (len >> 16) & 0xff, (len >> 8) & 0xff, len & 0xff]);
  return concatBytes(asciiBytes('fLaC'), header, appBody);
}

describe('scanJumbfC2pa (zero-dependency JUMBF/C2PA structural scanner)', () => {
  it('detects C2PA JUMBF superbox in RIFF WAV C2PA chunk and extracts CBOR claim + hard-binding digest', () => {
    const digest = new Uint8Array(32).fill(0xcd);
    const jumbf = buildTestC2paJumbfSuperbox({
      claimGenerator: 'Arkhe Studio/2.3',
      title: 'vivaldi_master.wav',
      format: 'audio/wav',
      digestBytes: digest,
    });
    const wav = wrapInWav('C2PA', jumbf);

    const result = scanJumbfC2pa(wav);
    expect(result.detected).toBe(true);
    expect(result.container).toBe('wav');
    expect(result.boxType).toBe('C2PA');
    expect(result.claimGenerator).toBe('Arkhe Studio/2.3');
    expect(result.title).toBe('vivaldi_master.wav');
    expect(result.format).toBe('audio/wav');
    expect(result.hardBindingHashAlg).toBe('sha256');
    expect(result.hardBindingDigestHex).toBe('cd'.repeat(32));
    expect(result.assertionLabels).toContain('c2pa.claim');
    expect(result.assertionLabels).toContain('c2pa.hash.data');
    expect(result.structuralOnly).toBe(true);
  });

  it('detects C2PA JUMBF superbox in RIFF WAV JUMB chunk with JSON hash assertion', () => {
    const jumbf = buildTestC2paJumbfSuperbox({
      claimGenerator: 'Arkhe CLI/2.3',
      useJsonAssertion: true,
    });
    const wav = wrapInWav('JUMB', jumbf);

    const result = scanJumbfC2pa(wav);
    expect(result.detected).toBe(true);
    expect(result.container).toBe('wav');
    expect(result.boxType).toBe('JUMB');
    expect(result.claimGenerator).toBe('Arkhe CLI/2.3');
    expect(result.hardBindingDigestHex).toBe('ab'.repeat(32));
    expect(result.structuralOnly).toBe(true);
  });

  it('detects C2PA JUMBF superbox in MP4/M4A uuid box', () => {
    const jumbf = buildTestC2paJumbfSuperbox({
      claimGenerator: 'Arkhe M4A Signer',
      title: 'recomp_stems.m4a',
      format: 'audio/mp4',
    });
    const mp4 = wrapInMp4(jumbf);

    const result = scanJumbfC2pa(mp4);
    expect(result.detected).toBe(true);
    expect(result.container).toBe('mp4');
    expect(result.boxType).toBe('uuid');
    expect(result.claimGenerator).toBe('Arkhe M4A Signer');
    expect(result.title).toBe('recomp_stems.m4a');
    expect(result.structuralOnly).toBe(true);
  });

  it('detects C2PA JUMBF superbox in MP3 ID3v2.4 GEOB frame', () => {
    const jumbf = buildTestC2paJumbfSuperbox({
      claimGenerator: 'Arkhe MP3 Encoder',
      title: 'podcast_master.mp3',
    });
    const mp3 = wrapInId3v24(jumbf);

    const result = scanJumbfC2pa(mp3);
    expect(result.detected).toBe(true);
    expect(result.container).toBe('mp3-id3');
    expect(result.boxType).toBe('GEOB');
    expect(result.claimGenerator).toBe('Arkhe MP3 Encoder');
    expect(result.title).toBe('podcast_master.mp3');
    expect(result.structuralOnly).toBe(true);
  });

  it('detects C2PA JUMBF superbox in FLAC APPLICATION metadata block', () => {
    const jumbf = buildTestC2paJumbfSuperbox({
      claimGenerator: 'Arkhe FLAC Archiver',
      title: 'concert_lossless.flac',
    });
    const flac = wrapInFlac(jumbf);

    const result = scanJumbfC2pa(flac);
    expect(result.detected).toBe(true);
    expect(result.container).toBe('flac');
    expect(result.boxType).toBe('APPLICATION:C2PA');
    expect(result.claimGenerator).toBe('Arkhe FLAC Archiver');
    expect(result.title).toBe('concert_lossless.flac');
    expect(result.structuralOnly).toBe(true);
  });

  it('returns detected=false for unsigned WAV and handles truncated/malformed boxes safely', () => {
    const unsignedWav = wrapInWav(null);
    const unsignedRes = scanJumbfC2pa(unsignedWav);
    expect(unsignedRes.detected).toBe(false);
    expect(unsignedRes.container).toBe('wav');
    expect(unsignedRes.structuralOnly).toBe(true);

    // Malformed C2PA chunk with invalid/truncated JUMBF size
    const malformed = wrapInWav('C2PA', new Uint8Array([0xff, 0xff, 0xff, 0xff, 0x6a, 0x75, 0x6d, 0x62]));
    const malformedRes = scanJumbfC2pa(malformed);
    expect(malformedRes.detected).toBe(false);
    expect(malformedRes.structuralOnly).toBe(true);
  });

  it('returns jumbfScan alongside sha256 from preflight-worker.handler REGISTER_AUDIO', async () => {
    const responses: PreflightWorkerResponse[] = [];
    const handler = createPreflightWorkerHandler(res => responses.push(res));

    const jumbf = buildTestC2paJumbfSuperbox({claimGenerator: 'Worker Test Studio'});
    const wav = wrapInWav('C2PA', jumbf);

    await handler.handleMessage({
      type: 'REGISTER_AUDIO',
      requestId: 1,
      audioId: 'audio-test-1',
      buffer: wav.buffer.slice(wav.byteOffset, wav.byteOffset + wav.byteLength) as ArrayBuffer,
    });

    expect(responses.length).toBe(1);
    const resp = responses[0];
    expect(resp.type).toBe('AUDIO_REGISTERED');
    if (resp.type === 'AUDIO_REGISTERED') {
      expect(resp.sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(resp.jumbfScan.detected).toBe(true);
      expect(resp.jumbfScan.claimGenerator).toBe('Worker Test Studio');
      expect(handler.getCachedJumbfScan('audio-test-1')?.detected).toBe(true);
    }
  });
});
