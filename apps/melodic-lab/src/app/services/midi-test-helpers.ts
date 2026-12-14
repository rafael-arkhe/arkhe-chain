function writeUint16(buf: number[], val: number): void {
  buf.push((val >> 8) & 0xff, val & 0xff);
}

function writeUint32(buf: number[], val: number): void {
  buf.push((val >> 24) & 0xff, (val >> 16) & 0xff, (val >> 8) & 0xff, val & 0xff);
}

function writeVlq(buf: number[], value: number): void {
  const bytes: number[] = [value & 0x7f];
  let v = value >> 7;
  while (v > 0) {
    bytes.unshift((v & 0x7f) | 0x80);
    v >>= 7;
  }
  buf.push(...bytes);
}

function buildTrackChunk(events: number[]): number[] {
  const chunk: number[] = [0x4d, 0x54, 0x72, 0x6b]; // MTrk
  writeUint32(chunk, events.length);
  chunk.push(...events);
  return chunk;
}

function buildMetaTrackName(name: string): number[] {
  const encoded = Array.from(new TextEncoder().encode(name));
  const out: number[] = [0x00, 0xff, 0x03];
  writeVlq(out, encoded.length);
  out.push(...encoded);
  return out;
}

export function createTestMultiTrackMidiBuffer(bpm = 122): ArrayBuffer {
  const ppq = 480;
  const usPerBeat = Math.round(60_000_000 / bpm);

  // Track 1 (Lead): 3 notes with non-uniform durations (quarter, eighth, half)
  const track1: number[] = [
    ...buildMetaTrackName('Lead'),
    0x00, 0xff, 0x51, 0x03, (usPerBeat >> 16) & 0xff, (usPerBeat >> 8) & 0xff, usPerBeat & 0xff,
    0x00, 0x90, 65, 100,
  ];
  writeVlq(track1, 480);
  track1.push(0x80, 65, 0);
  track1.push(0x00, 0x90, 69, 96);
  writeVlq(track1, 240);
  track1.push(0x80, 69, 0);
  track1.push(0x00, 0x90, 72, 110);
  writeVlq(track1, 960);
  track1.push(0x80, 72, 0);
  track1.push(0x00, 0xff, 0x2f, 0x00);

  // Track 2 (Bass): 2 notes
  const track2: number[] = [
    ...buildMetaTrackName('Bass'),
    0x00, 0x91, 45, 90,
  ];
  writeVlq(track2, 960);
  track2.push(0x81, 45, 0);
  track2.push(0x00, 0x91, 48, 88);
  writeVlq(track2, 960);
  track2.push(0x81, 48, 0);
  track2.push(0x00, 0xff, 0x2f, 0x00);

  const bytes: number[] = [0x4d, 0x54, 0x68, 0x64]; // MThd
  writeUint32(bytes, 6);
  writeUint16(bytes, 1); // Format 1
  writeUint16(bytes, 2); // 2 tracks
  writeUint16(bytes, ppq);
  bytes.push(...buildTrackChunk(track1));
  bytes.push(...buildTrackChunk(track2));

  return new Uint8Array(bytes).buffer;
}
