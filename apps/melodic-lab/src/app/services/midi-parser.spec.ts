import {
  computeSha256Hex,
  MAX_MIDI_FILE_BYTES,
  MAX_MIDI_NOTES,
  parseMidiFile,
} from './midi-parser';

function writeVlq(value: number): number[] {
  const bytes: number[] = [value & 0x7f];
  let v = value >> 7;
  while (v > 0) {
    bytes.unshift((v & 0x7f) | 0x80);
    v >>= 7;
  }
  return bytes;
}

function uint32BE(v: number): number[] {
  return [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
}

function uint16BE(v: number): number[] {
  return [(v >>> 8) & 0xff, v & 0xff];
}

function asciiBytes(str: string): number[] {
  return Array.from(str, (ch) => ch.charCodeAt(0));
}

function buildTrack(events: number[]): number[] {
  const withEot = [...events, 0x00, 0xff, 0x2f, 0x00];
  return [...asciiBytes('MTrk'), ...uint32BE(withEot.length), ...withEot];
}

function buildMidi(format: number, tpq: number, tracks: number[][]): ArrayBuffer {
  const header = [
    ...asciiBytes('MThd'),
    ...uint32BE(6),
    ...uint16BE(format),
    ...uint16BE(tracks.length),
    ...uint16BE(tpq),
  ];
  const all = [...header, ...tracks.flat()];
  return new Uint8Array(all).buffer;
}

describe('Standard MIDI parser', () => {
  it('extracts real note onsets, durations, pitches, and tempo BPM from a Format 1 multi-track file', () => {
    const tpq = 480;
    // Tempo 118 BPM => 60_000_000 / 118 = 508475 us (0x07C23B)
    const usPerBeat = Math.round(60_000_000 / 118);
    const tempoTrack = buildTrack([
      0x00, 0xff, 0x51, 0x03,
      (usPerBeat >> 16) & 0xff,
      (usPerBeat >> 8) & 0xff,
      usPerBeat & 0xff,
    ]);

    const vocalName = asciiBytes('Vocal');
    const vocalTrack = buildTrack([
      0x00, 0xff, 0x03, ...writeVlq(vocalName.length), ...vocalName,
      // Note C4 (60) at beat 0, duration 1.0 beat (480 ticks)
      0x00, 0x90, 60, 100,
      ...writeVlq(480), 0x80, 60, 0,
      // Note E4 (64) at beat 1.5 (240 ticks after 480), duration 0.5 beat (240 ticks) using Note-On vel=0
      ...writeVlq(240), 0x90, 64, 96,
      ...writeVlq(240), 0x90, 64, 0,
    ]);

    const pianoName = asciiBytes('Piano');
    const pianoTrack = buildTrack([
      0x00, 0xff, 0x03, ...writeVlq(pianoName.length), ...pianoName,
      // Running status: G4 (67) for 2 beats, then A4 (69) for 1 beat
      0x00, 0x91, 67, 90,
      ...writeVlq(960), 67, 0,
      0x00, 69, 90,
      ...writeVlq(480), 69, 0,
    ]);

    const buf = buildMidi(1, tpq, [tempoTrack, vocalTrack, pianoTrack]);
    const parsed = parseMidiFile(buf, 'melodia_a.mid');

    expect(parsed.format).toBe(1);
    expect(parsed.bpm).toBe(118);
    expect(parsed.tracks).toHaveLength(2);

    expect(parsed.tracks[0].name).toBe('Vocal');
    expect(parsed.tracks[0].notes).toEqual([
      { pitch: 60, pitchName: 'C4', onset: 0, duration: 1, velocity: 100 },
      { pitch: 64, pitchName: 'E4', onset: 1.5, duration: 0.5, velocity: 96 },
    ]);

    expect(parsed.tracks[1].name).toBe('Piano');
    expect(parsed.tracks[1].notes).toEqual([
      { pitch: 67, pitchName: 'G4', onset: 0, duration: 2, velocity: 90 },
      { pitch: 69, pitchName: 'A4', onset: 2, duration: 1, velocity: 90 },
    ]);
  });

  it('caps extracted notes at 512 events per track and flags truncation', () => {
    const events: number[] = [];
    for (let i = 0; i < MAX_MIDI_NOTES + 20; i++) {
      events.push(0x00, 0x90, 60 + (i % 12), 80, ...writeVlq(120), 0x80, 60 + (i % 12), 0);
    }
    const buf = buildMidi(0, 480, [buildTrack(events)]);
    const parsed = parseMidiFile(buf, 'dense.mid');

    expect(parsed.tracks[0].totalNoteCount).toBe(MAX_MIDI_NOTES + 20);
    expect(parsed.tracks[0].notes).toHaveLength(MAX_MIDI_NOTES);
    expect(parsed.tracks[0].truncated).toBe(true);
  });

  it('rejects files larger than 2 MB, WAV/MP3 audio files, and corrupted headers', () => {
    const oversized = new ArrayBuffer(MAX_MIDI_FILE_BYTES + 1);
    expect(() => parseMidiFile(oversized, 'huge.mid')).toThrow(/2 MB/);

    const wavBytes = new Uint8Array(asciiBytes('RIFF0000WAVEfmt ')).buffer;
    expect(() => parseMidiFile(wavBytes, 'audio.wav')).toThrow(/arkhe_melodic_pipeline\.py/);

    const corrupt = new Uint8Array(asciiBytes('NOT_A_MIDI_FILE_DATA')).buffer;
    expect(() => parseMidiFile(corrupt, 'bad.mid')).toThrow(/MThd/);
  });

  it('computes a 64-character lowercase hex SHA-256 digest via Web Crypto', async () => {
    const buf = new Uint8Array(asciiBytes('arkhe-midi-test')).buffer;
    const hash = await computeSha256Hex(buf);
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
  });
});
