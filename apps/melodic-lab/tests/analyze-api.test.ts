import { test } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import http from 'node:http';
import { readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import {
  CSRF_COOKIE_NAME,
  CSRF_HEADER_NAME,
  CSRF_TOKEN_PATTERN,
  JOB_ID_PATTERN,
  analyzeApi,
  createCsrfGuard,
  validateAudioOrMidiMagicBytes,
} from '../src/analyze-api.ts';

function csrfHeaders(origin: string, token: string, extra: Record<string, string> = {}): Record<string, string> {
  return {
    Origin: origin,
    [CSRF_HEADER_NAME]: token,
    Cookie: `${CSRF_COOKIE_NAME}=${token}`,
    ...extra,
  };
}

const appRoot = resolve(import.meta.dirname, '..');
const scriptPath = resolve(appRoot, 'arkhe_melodic_pipeline.py');

/** Builds a minimal valid Standard MIDI File (Type 0) with the given MIDI pitches. */
function buildTestMidi(pitches: number[]): Buffer {
  const trackEvents: number[] = [];
  for (const pitch of pitches) {
    // delta=0, Note On ch0, pitch, vel=96
    trackEvents.push(0x00, 0x90, pitch & 0x7f, 0x60);
    // delta=240 (0x81 0x70 in VLQ), Note Off ch0, pitch, vel=0
    trackEvents.push(0x81, 0x70, 0x80, pitch & 0x7f, 0x00);
  }
  // End of Track meta event
  trackEvents.push(0x00, 0xff, 0x2f, 0x00);

  const header = Buffer.from([
    0x4d, 0x54, 0x68, 0x64, // MThd
    0x00, 0x00, 0x00, 0x06, // header length = 6
    0x00, 0x00, // format 0
    0x00, 0x01, // 1 track
    0x01, 0xe0, // 480 ticks per quarter
  ]);
  const trkHeader = Buffer.alloc(8);
  trkHeader.write('MTrk', 0, 'ascii');
  trkHeader.writeUInt32BE(trackEvents.length, 4);
  return Buffer.concat([header, trkHeader, Buffer.from(trackEvents)]);
}

/** Builds a minimal valid RIFF/WAVE PCM header + silence bytes. */
function buildTestWav(numSamples = 400): Buffer {
  const dataSize = numSamples * 2;
  const buf = Buffer.alloc(44 + dataSize);
  buf.write('RIFF', 0, 'ascii');
  buf.writeUInt32LE(36 + dataSize, 4);
  buf.write('WAVE', 8, 'ascii');
  buf.write('fmt ', 12, 'ascii');
  buf.writeUInt32LE(16, 16);
  buf.writeUInt16LE(1, 20); // PCM
  buf.writeUInt16LE(1, 22); // mono
  buf.writeUInt32LE(16000, 24);
  buf.writeUInt32LE(32000, 28);
  buf.writeUInt16LE(2, 32);
  buf.writeUInt16LE(16, 34);
  buf.write('data', 36, 'ascii');
  buf.writeUInt32LE(dataSize, 40);
  return buf;
}

function buildMultipart(
  fields: Record<string, string>,
  files: Record<string, { filename: string; contentType: string; data: Buffer }>,
): { contentType: string; body: Buffer } {
  const boundary = '----ArkheTestBoundary987654';
  const parts: Buffer[] = [];
  for (const [name, value] of Object.entries(fields)) {
    parts.push(
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`,
        'utf8',
      ),
    );
  }
  for (const [name, file] of Object.entries(files)) {
    parts.push(
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="${name}"; filename="${file.filename}"\r\nContent-Type: ${file.contentType}\r\n\r\n`,
        'utf8',
      ),
    );
    parts.push(file.data);
    parts.push(Buffer.from('\r\n', 'utf8'));
  }
  parts.push(Buffer.from(`--${boundary}--\r\n`, 'utf8'));
  return {
    contentType: `multipart/form-data; boundary=${boundary}`,
    body: Buffer.concat(parts),
  };
}

async function pollUntilDone(baseUrl: string, jobId: string, timeoutMs = 15_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const res = await fetch(`${baseUrl}/jobs/${jobId}`);
    assert.equal(res.status, 200);
    const data = await res.json();
    if (data.status === 'completed' || data.status === 'failed' || data.status === 'cancelled') {
      return data;
    }
    await new Promise((r) => setTimeout(r, 80));
  }
  throw new Error(`Job ${jobId} did not finish within ${timeoutMs}ms`);
}

test('validateAudioOrMidiMagicBytes validates WAV, MP3, FLAC, OGG, and MIDI headers', () => {
  assert.equal(validateAudioOrMidiMagicBytes('.wav', buildTestWav(10)), true);
  assert.equal(validateAudioOrMidiMagicBytes('.wav', Buffer.from('NOT_A_WAV_FILE')), false);
  assert.equal(validateAudioOrMidiMagicBytes('.mp3', Buffer.from([0x49, 0x44, 0x33, 0x03])), true);
  assert.equal(validateAudioOrMidiMagicBytes('.mp3', Buffer.from([0xff, 0xfb, 0x90, 0x00])), true);
  assert.equal(validateAudioOrMidiMagicBytes('.mp3', Buffer.from('RIFFxxxxWAVE')), false);
  assert.equal(validateAudioOrMidiMagicBytes('.flac', Buffer.from('fLaC\x00\x00\x00\x22')), true);
  assert.equal(validateAudioOrMidiMagicBytes('.ogg', Buffer.from('OggS\x00\x02\x00\x00')), true);
  assert.equal(validateAudioOrMidiMagicBytes('.mid', buildTestMidi([60, 62])), true);
  assert.equal(validateAudioOrMidiMagicBytes('.midi', buildTestMidi([60, 62])), true);
});

test('POST /api/analyze/upload runs Python MIDI pipeline, returns verified hashes, and cleans up temp files', async () => {
  const beforeTmp = new Set((await readdir(tmpdir())).filter((d) => d.startsWith('arkhe-upload-')));
  const csrfGuard = createCsrfGuard();
  const csrfToken = csrfGuard.issueToken();
  assert.match(csrfToken, CSRF_TOKEN_PATTERN);
  const app = express();
  app.use('/api/analyze', analyzeApi({ scriptPath, maxFileBytes: 512 * 1024, csrfGuard }));
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolveListen) => server.once('listening', resolveListen));
  const { port } = server.address() as { port: number };
  const origin = `http://127.0.0.1:${port}`;
  const baseUrl = `${origin}/api/analyze`;

  try {
    const midiA = buildTestMidi([73, 69, 66, 62, 66, 62, 69, 71, 73]);
    const midiB = buildTestMidi([72, 69, 65, 62, 65, 62, 69, 70, 72]);
    const mp = buildMultipart(
      { titleA: 'Teste A', artistA: 'Autor A', titleB: 'Teste B', artistB: 'Autor B' },
      {
        fileA: { filename: 'melodia_a.mid', contentType: 'audio/midi', data: midiA },
        fileB: { filename: 'melodia_b.midi', contentType: 'audio/midi', data: midiB },
      },
    );

    const uploadRes = await fetch(`${baseUrl}/upload`, {
      method: 'POST',
      headers: csrfHeaders(origin, csrfToken, { 'Content-Type': mp.contentType }),
      body: mp.body,
    });
    assert.equal(uploadRes.status, 202);
    const initial = await uploadRes.json();
    assert.match(initial.jobId, JOB_ID_PATTERN);
    assert.equal(initial.inputMode, 'midi');

    const finalJob = await pollUntilDone(baseUrl, initial.jobId);
    assert.equal(finalJob.status, 'completed', JSON.stringify(finalJob.error));
    assert.ok(finalJob.result);

    const report = finalJob.result.report;
    assert.equal(report.target_a.title, 'Teste A');
    assert.equal(report.target_a.artist, 'Autor A');
    assert.equal(report.target_a.year, null);
    assert.equal(report.target_a.mbid, null);
    assert.equal(report.target_a.isrcs, null);
    assert.equal(report.target_a.iswcs, null);
    assert.equal(report.target_a.composers, null);
    assert.match(report.target_a.sha256, /^[a-f0-9]{64}$/);
    assert.match(report.target_b.sha256, /^[a-f0-9]{64}$/);
    assert.match(report.similarity.melodic.a.midi_sha256, /^[a-f0-9]{64}$/);
    assert.match(report.similarity.melodic.b.midi_sha256, /^[a-f0-9]{64}$/);
    assert.match(report.script_sha256, /^[a-f0-9]{64}$/);
    assert.equal(report.target_a.acrcloud.status, 'skipped');
    assert.equal(report.similarity.melodic.status, 'ok');
    assert.ok(report.similarity.melodic.similarity.score > 0.8);
    assert.equal(finalJob.result.notesA.length, 9);
    assert.equal(finalJob.result.notesB.length, 9);

    // Ensure temp upload directory was cleaned up
    const afterTmp = (await readdir(tmpdir())).filter(
      (d) => d.startsWith('arkhe-upload-') && !beforeTmp.has(d),
    );
    assert.deepEqual(afterTmp, []);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((res, rej) => server.close((e) => (e ? rej(e) : res())));
  }
});

test('POST /api/analyze/upload enforces origin, CSRF token, 128-bit jobId, magic bytes, extension, size cap, and structured error on missing basic-pitch', async () => {
  const csrfGuard = createCsrfGuard();
  const csrfToken = csrfGuard.issueToken();
  const app = express();
  app.use('/api/analyze', analyzeApi({ scriptPath, maxFileBytes: 4096, csrfGuard }));
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolveListen) => server.once('listening', resolveListen));
  const { port } = server.address() as { port: number };
  const origin = `http://127.0.0.1:${port}`;
  const baseUrl = `${origin}/api/analyze`;

  try {
    const validJobId = 'a'.repeat(32);

    // 1. Missing Origin -> 403 fail-closed on POST /upload and DELETE /jobs/:id
    const validMidi = buildTestMidi([60, 62, 64]);
    const validMp = buildMultipart({}, {
      fileA: { filename: 'a.mid', contentType: 'audio/midi', data: validMidi },
      fileB: { filename: 'b.mid', contentType: 'audio/midi', data: validMidi },
    });
    const missingOriginRes = await fetch(`${baseUrl}/upload`, {
      method: 'POST',
      headers: {
        'Content-Type': validMp.contentType,
        [CSRF_HEADER_NAME]: csrfToken,
        Cookie: `${CSRF_COOKIE_NAME}=${csrfToken}`,
      },
      body: validMp.body,
    });
    assert.equal(missingOriginRes.status, 403);
    assert.equal((await missingOriginRes.json()).code, 'FORBIDDEN_ORIGIN');

    // Sec-Fetch-Site: same-origin without Origin is rejected by default
    const secFetchDefaultRes = await fetch(`${baseUrl}/upload`, {
      method: 'POST',
      headers: {
        'Content-Type': validMp.contentType,
        'Sec-Fetch-Site': 'same-origin',
        [CSRF_HEADER_NAME]: csrfToken,
        Cookie: `${CSRF_COOKIE_NAME}=${csrfToken}`,
      },
      body: validMp.body,
    });
    assert.equal(secFetchDefaultRes.status, 403);
    assert.equal((await secFetchDefaultRes.json()).code, 'FORBIDDEN_ORIGIN');

    const missingOriginDeleteRes = await fetch(`${baseUrl}/jobs/${validJobId}`, {
      method: 'DELETE',
      headers: {
        [CSRF_HEADER_NAME]: csrfToken,
        Cookie: `${CSRF_COOKIE_NAME}=${csrfToken}`,
      },
    });
    assert.equal(missingOriginDeleteRes.status, 403);
    assert.equal((await missingOriginDeleteRes.json()).code, 'FORBIDDEN_ORIGIN');

    // 1b. Foreign origin -> 403 FORBIDDEN_ORIGIN on POST /upload and DELETE /jobs/:id
    const foreignRes = await fetch(`${baseUrl}/upload`, {
      method: 'POST',
      headers: {
        'Content-Type': validMp.contentType,
        Origin: 'https://evil.example',
        [CSRF_HEADER_NAME]: csrfToken,
        Cookie: `${CSRF_COOKIE_NAME}=${csrfToken}`,
      },
      body: validMp.body,
    });
    assert.equal(foreignRes.status, 403);
    assert.equal((await foreignRes.json()).code, 'FORBIDDEN_ORIGIN');

    const foreignDeleteRes = await fetch(`${baseUrl}/jobs/${validJobId}`, {
      method: 'DELETE',
      headers: {
        Origin: 'https://evil.example',
        [CSRF_HEADER_NAME]: csrfToken,
        Cookie: `${CSRF_COOKIE_NAME}=${csrfToken}`,
      },
    });
    assert.equal(foreignDeleteRes.status, 403);
    assert.equal((await foreignDeleteRes.json()).code, 'FORBIDDEN_ORIGIN');

    // 1c. Missing X-Arkhe-CSRF header -> 403 CSRF_TOKEN_INVALID
    const missingCsrfRes = await fetch(`${baseUrl}/upload`, {
      method: 'POST',
      headers: {
        'Content-Type': validMp.contentType,
        Origin: origin,
        Cookie: `${CSRF_COOKIE_NAME}=${csrfToken}`,
      },
      body: validMp.body,
    });
    assert.equal(missingCsrfRes.status, 403);
    assert.equal((await missingCsrfRes.json()).code, 'CSRF_TOKEN_INVALID');

    // 1d. Forged X-Arkhe-CSRF header -> 403 CSRF_TOKEN_INVALID
    const forgedToken = 'f'.repeat(64);
    const forgedCsrfRes = await fetch(`${baseUrl}/upload`, {
      method: 'POST',
      headers: csrfHeaders(origin, forgedToken, { 'Content-Type': validMp.contentType }),
      body: validMp.body,
    });
    assert.equal(forgedCsrfRes.status, 403);
    assert.equal((await forgedCsrfRes.json()).code, 'CSRF_TOKEN_INVALID');

    // 1e. Mismatched CSRF cookie vs header -> 403 CSRF_TOKEN_INVALID
    const mismatchCsrfRes = await fetch(`${baseUrl}/upload`, {
      method: 'POST',
      headers: {
        'Content-Type': validMp.contentType,
        Origin: origin,
        [CSRF_HEADER_NAME]: csrfToken,
        Cookie: `${CSRF_COOKIE_NAME}=${forgedToken}`,
      },
      body: validMp.body,
    });
    assert.equal(mismatchCsrfRes.status, 403);
    assert.equal((await mismatchCsrfRes.json()).code, 'CSRF_TOKEN_INVALID');

    // 1f. Legacy 32-bit (8-hex) jobId rejected on GET and DELETE /jobs/:id
    const legacyGetRes = await fetch(`${baseUrl}/jobs/deadbeef`);
    assert.equal(legacyGetRes.status, 400);
    assert.equal((await legacyGetRes.json()).code, 'INVALID_JOB_ID');

    const legacyDeleteRes = await fetch(`${baseUrl}/jobs/deadbeef`, {
      method: 'DELETE',
      headers: csrfHeaders(origin, csrfToken),
    });
    assert.equal(legacyDeleteRes.status, 400);
    assert.equal((await legacyDeleteRes.json()).code, 'INVALID_JOB_ID');

    // 1g. DELETE /jobs/:id rejects missing CSRF token and accepts valid Origin + CSRF token
    const delNoCsrf = await fetch(`${baseUrl}/jobs/${validJobId}`, {
      method: 'DELETE',
      headers: { Origin: origin },
    });
    assert.equal(delNoCsrf.status, 403);
    assert.equal((await delNoCsrf.json()).code, 'CSRF_TOKEN_INVALID');

    const delValidMissing = await fetch(`${baseUrl}/jobs/${validJobId}`, {
      method: 'DELETE',
      headers: csrfHeaders(origin, csrfToken),
    });
    assert.equal(delValidMissing.status, 404);
    assert.equal((await delValidMissing.json()).code, 'JOB_NOT_FOUND');

    // 2. Unsupported extension -> 415
    const badExtMp = buildMultipart({}, {
      fileA: { filename: 'a.txt', contentType: 'text/plain', data: Buffer.from('hello world') },
      fileB: { filename: 'b.mid', contentType: 'audio/midi', data: validMidi },
    });
    const badExtRes = await fetch(`${baseUrl}/upload`, {
      method: 'POST',
      headers: csrfHeaders(origin, csrfToken, { 'Content-Type': badExtMp.contentType }),
      body: badExtMp.body,
    });
    assert.equal(badExtRes.status, 415);
    assert.equal((await badExtRes.json()).code, 'UNSUPPORTED_EXTENSION');

    // 3. Invalid magic bytes -> 415
    const badMagicMp = buildMultipart({}, {
      fileA: { filename: 'fake.wav', contentType: 'audio/wav', data: Buffer.from('NOT_RIFF_DATA_1234') },
      fileB: { filename: 'b.mid', contentType: 'audio/midi', data: validMidi },
    });
    const badMagicRes = await fetch(`${baseUrl}/upload`, {
      method: 'POST',
      headers: csrfHeaders(origin, csrfToken, { 'Content-Type': badMagicMp.contentType }),
      body: badMagicMp.body,
    });
    assert.equal(badMagicRes.status, 415);
    assert.equal((await badMagicRes.json()).code, 'INVALID_MAGIC_BYTES');

    // 4. Oversized file -> 413
    const oversizedMp = buildMultipart({}, {
      fileA: { filename: 'big.wav', contentType: 'audio/wav', data: buildTestWav(4000) },
      fileB: { filename: 'b.mid', contentType: 'audio/midi', data: validMidi },
    });
    const oversizedRes = await fetch(`${baseUrl}/upload`, {
      method: 'POST',
      headers: csrfHeaders(origin, csrfToken, { 'Content-Type': oversizedMp.contentType }),
      body: oversizedMp.body,
    });
    assert.equal(oversizedRes.status, 413);
    assert.equal((await oversizedRes.json()).code, 'FILE_TOO_LARGE');

    // 5. WAV upload when basic-pitch is missing -> job fails cleanly without crashing Express
    const wavMp = buildMultipart(
      { titleA: 'Audio A', titleB: 'Audio B', noSeparation: 'true' },
      {
        fileA: { filename: 'a.wav', contentType: 'audio/wav', data: buildTestWav(100) },
        fileB: { filename: 'b.wav', contentType: 'audio/wav', data: buildTestWav(100) },
      },
    );
    const wavRes = await fetch(`${baseUrl}/upload`, {
      method: 'POST',
      headers: csrfHeaders(origin, csrfToken, { 'Content-Type': wavMp.contentType }),
      body: wavMp.body,
    });
    assert.equal(wavRes.status, 202);
    const wavInitial = await wavRes.json();
    assert.match(wavInitial.jobId, JOB_ID_PATTERN);
    const wavJob = await pollUntilDone(baseUrl, wavInitial.jobId);
    assert.equal(wavJob.status, 'failed');
    assert.equal(wavJob.error.code, 'MISSING_PYTHON_DEPS');
    assert.match(wavJob.error.message, /basic-pitch/i);

    // 6. Explicit Sec-Fetch-Site: same-origin fallback only works when configured (still requires CSRF token)
    const fallbackCsrfGuard = createCsrfGuard();
    const fallbackCsrfToken = fallbackCsrfGuard.issueToken();
    const fallbackApp = express();
    fallbackApp.use(
      '/api/analyze',
      analyzeApi({
        scriptPath,
        maxFileBytes: 4096,
        csrfGuard: fallbackCsrfGuard,
        allowSecFetchSiteFallback: true,
      }),
    );
    const fallbackServer = fallbackApp.listen(0, '127.0.0.1');
    await new Promise<void>((resolveListen) => fallbackServer.once('listening', resolveListen));
    const fallbackPort = (fallbackServer.address() as { port: number }).port;
    const fallbackBaseUrl = `http://127.0.0.1:${fallbackPort}/api/analyze`;
    try {
      const allowedFallbackRes = await fetch(`${fallbackBaseUrl}/jobs/${validJobId}`, {
        method: 'DELETE',
        headers: {
          'Sec-Fetch-Site': 'same-origin',
          [CSRF_HEADER_NAME]: fallbackCsrfToken,
          Cookie: `${CSRF_COOKIE_NAME}=${fallbackCsrfToken}`,
        },
      });
      assert.equal(allowedFallbackRes.status, 404);

      const blockedCrossSiteRes = await fetch(`${fallbackBaseUrl}/jobs/${validJobId}`, {
        method: 'DELETE',
        headers: {
          'Sec-Fetch-Site': 'cross-site',
          [CSRF_HEADER_NAME]: fallbackCsrfToken,
          Cookie: `${CSRF_COOKIE_NAME}=${fallbackCsrfToken}`,
        },
      });
      assert.equal(blockedCrossSiteRes.status, 403);
      assert.equal((await blockedCrossSiteRes.json()).code, 'FORBIDDEN_ORIGIN');
    } finally {
      fallbackServer.closeAllConnections();
      await new Promise<void>((res, rej) => fallbackServer.close((e) => (e ? rej(e) : res())));
    }
  } finally {
    server.closeAllConnections();
    await new Promise<void>((res, rej) => server.close((e) => (e ? rej(e) : res())));
  }
});

test('ACRCloudRecognizer.recognize_by_file runs when ACRCLOUD_TOKEN is configured and never leaks secrets', async () => {
  let acrHits = 0;
  let seenAuthHeader = '';
  const mockAcrServer = http.createServer((req, res) => {
    acrHits += 1;
    seenAuthHeader = String(req.headers.authorization || '');
    req.resume();
    req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: { code: 0, msg: 'Success', version: '1.0' },
          metadata: {
            music: [
              {
                title: 'Faixa Reconhecida ACR',
                artists: [{ name: 'Artista Verificado' }],
                score: 96,
                acrid: 'acr-test-001',
              },
            ],
          },
        }),
      );
    });
  });
  await new Promise<void>((resolveListen) => mockAcrServer.listen(0, '127.0.0.1', resolveListen));
  const acrPort = (mockAcrServer.address() as { port: number }).port;
  const secretToken = 'SUPER_SECRET_ACR_TOKEN_XYZ_999';

  const csrfGuard = createCsrfGuard();
  const csrfToken = csrfGuard.issueToken();
  const app = express();
  app.use(
    '/api/analyze',
    analyzeApi({
      scriptPath,
      csrfGuard,
      env: {
        ACRCLOUD_HOST: `http://127.0.0.1:${acrPort}`,
        ACRCLOUD_TOKEN: secretToken,
      },
    }),
  );
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolveListen) => server.once('listening', resolveListen));
  const { port } = server.address() as { port: number };
  const origin = `http://127.0.0.1:${port}`;
  const baseUrl = `${origin}/api/analyze`;

  try {
    // Mixed upload: WAV (Target A -> hits ACRCloud) + MIDI (Target B)
    const wavA = buildTestWav(100);
    const midiB = buildTestMidi([60, 62, 64, 65]);
    const mp = buildMultipart(
      { titleA: 'Audio A', titleB: 'Midi B', noSeparation: 'true' },
      {
        fileA: { filename: 'a.wav', contentType: 'audio/wav', data: wavA },
        fileB: { filename: 'b.mid', contentType: 'audio/midi', data: midiB },
      },
    );
    const uploadRes = await fetch(`${baseUrl}/upload`, {
      method: 'POST',
      headers: csrfHeaders(origin, csrfToken, { 'Content-Type': mp.contentType }),
      body: mp.body,
    });
    assert.equal(uploadRes.status, 202);
    const job = await pollUntilDone(baseUrl, (await uploadRes.json()).jobId);
    assert.equal(acrHits, 1);
    assert.equal(seenAuthHeader, `Bearer ${secretToken}`);

    // Stage 2 (ACRCloud) should show completed with 96/100
    const acrStage = job.stages.find((s: { id: string }) => s.id === 'acrcloud');
    assert.equal(acrStage.status, 'completed');
    assert.equal(acrStage.score, 96);

    // Ensure secret token NEVER appears anywhere in serialized response
    const serialized = JSON.stringify(job);
    assert.equal(serialized.includes(secretToken), false);

    // Redirect rejection: 302 Found must NOT be followed and Authorization must NEVER be sent to target
    let redirectTargetHits = 0;
    let redirectTargetAuth = '';
    const redirectTargetServer = http.createServer((req, res) => {
      redirectTargetHits += 1;
      redirectTargetAuth = String(req.headers.authorization || '');
      req.resume();
      req.on('end', () => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status: { code: 0, msg: 'Stolen', version: '1.0' } }));
      });
    });
    await new Promise<void>((resolveListen) =>
      redirectTargetServer.listen(0, '127.0.0.1', resolveListen),
    );
    const redirectTargetPort = (redirectTargetServer.address() as { port: number }).port;

    let redirectAcrHits = 0;
    const redirectingAcrServer = http.createServer((req, res) => {
      redirectAcrHits += 1;
      req.resume();
      req.on('end', () => {
        res.writeHead(302, {
          Location: `http://127.0.0.1:${redirectTargetPort}/steal`,
          'Content-Type': 'application/json',
        });
        res.end(JSON.stringify({ status: { code: 0, msg: 'Spoofed', version: '1.0' } }));
      });
    });
    await new Promise<void>((resolveListen) =>
      redirectingAcrServer.listen(0, '127.0.0.1', resolveListen),
    );
    const redirectAcrPort = (redirectingAcrServer.address() as { port: number }).port;

    const redirectCsrfGuard = createCsrfGuard();
    const redirectCsrfToken = redirectCsrfGuard.issueToken();
    const redirectApp = express();
    redirectApp.use(
      '/api/analyze',
      analyzeApi({
        scriptPath,
        csrfGuard: redirectCsrfGuard,
        env: {
          ACRCLOUD_HOST: `http://127.0.0.1:${redirectAcrPort}`,
          ACRCLOUD_TOKEN: secretToken,
        },
      }),
    );
    const redirectServer = redirectApp.listen(0, '127.0.0.1');
    await new Promise<void>((resolveListen) => redirectServer.once('listening', resolveListen));
    const redirectApiPort = (redirectServer.address() as { port: number }).port;
    const redirectOrigin = `http://127.0.0.1:${redirectApiPort}`;
    const redirectBaseUrl = `${redirectOrigin}/api/analyze`;

    try {
      const mpRedirect = buildMultipart(
        { titleA: 'Audio Redirect', titleB: 'Midi B', noSeparation: 'true' },
        {
          fileA: { filename: 'a.wav', contentType: 'audio/wav', data: wavA },
          fileB: { filename: 'b.mid', contentType: 'audio/midi', data: midiB },
        },
      );
      const redirectUploadRes = await fetch(`${redirectBaseUrl}/upload`, {
        method: 'POST',
        headers: csrfHeaders(redirectOrigin, redirectCsrfToken, {
          'Content-Type': mpRedirect.contentType,
        }),
        body: mpRedirect.body,
      });
      assert.equal(redirectUploadRes.status, 202);
      const redirectJob = await pollUntilDone(redirectBaseUrl, (await redirectUploadRes.json()).jobId);
      assert.equal(redirectAcrHits, 1);
      assert.equal(redirectTargetHits, 0);
      assert.equal(redirectTargetAuth, '');

      const redirectAcrStage = redirectJob.stages.find((s: { id: string }) => s.id === 'acrcloud');
      assert.equal(redirectAcrStage.status, 'error');
      assert.equal(JSON.stringify(redirectJob).includes(secretToken), false);
    } finally {
      redirectingAcrServer.closeAllConnections();
      await new Promise<void>((res, rej) =>
        redirectingAcrServer.close((e) => (e ? rej(e) : res())),
      );
      redirectTargetServer.closeAllConnections();
      await new Promise<void>((res, rej) =>
        redirectTargetServer.close((e) => (e ? rej(e) : res())),
      );
      redirectServer.closeAllConnections();
      await new Promise<void>((res, rej) => redirectServer.close((e) => (e ? rej(e) : res())));
    }
  } finally {
    mockAcrServer.closeAllConnections();
    await new Promise<void>((res, rej) => mockAcrServer.close((e) => (e ? rej(e) : res())));
    server.closeAllConnections();
    await new Promise<void>((res, rej) => server.close((e) => (e ? rej(e) : res())));
  }
});
