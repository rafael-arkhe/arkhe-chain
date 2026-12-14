import { extractMelodicNotesFromPcm } from './audio-pitch-tracker';

function synthesizeSineMelody(
  notes: { freq: number; durationSec: number; gapSec?: number }[],
  sampleRate = 22050,
): Float32Array {
  const totalSec = notes.reduce((acc, n) => acc + n.durationSec + (n.gapSec ?? 0.04), 0);
  const samples = new Float32Array(Math.ceil(totalSec * sampleRate));
  let cursor = 0;

  for (const note of notes) {
    const count = Math.floor(note.durationSec * sampleRate);
    for (let i = 0; i < count && cursor + i < samples.length; i++) {
      const t = i / sampleRate;
      const env = Math.min(1, i / 200, (count - i) / 200);
      samples[cursor + i] = 0.6 * env * Math.sin(2 * Math.PI * note.freq * t);
    }
    cursor += count + Math.floor((note.gapSec ?? 0.04) * sampleRate);
  }

  return samples;
}

describe('extractMelodicNotesFromPcm (YIN pitch tracker)', () => {
  it('extracts accurate MIDI pitches and non-uniform durations from synthetic vocal-range sine PCM', () => {
    const sampleRate = 22050;
    const pcm = synthesizeSineMelody(
      [
        { freq: 440.0, durationSec: 0.25 }, // A4 = 69
        { freq: 523.25, durationSec: 0.5 }, // C5 = 72
        { freq: 587.33, durationSec: 0.25 }, // D5 = 74
        { freq: 659.25, durationSec: 0.6 }, // E5 = 76
      ],
      sampleRate,
    );

    const result = extractMelodicNotesFromPcm(pcm, sampleRate);

    expect(result.notes.map((n) => n.pitch)).toEqual([69, 72, 74, 76]);
    expect(result.notes.map((n) => n.pitchName)).toEqual(['A4', 'C5', 'D5', 'E5']);
    expect(result.notes[0].onset).toBe(0);
    // Second note (0.5s) must be noticeably longer than first note (0.25s)
    expect(result.notes[1].duration).toBeGreaterThan(result.notes[0].duration * 1.5);
    expect(result.bpm).toBeGreaterThanOrEqual(60);
    expect(result.bpm).toBeLessThanOrEqual(180);
    expect(result.durationSeconds).toBeGreaterThan(1.5);
  });

  it('returns zero notes for silent PCM input', () => {
    const silent = new Float32Array(22050);
    const result = extractMelodicNotesFromPcm(silent, 22050);
    expect(result.notes).toEqual([]);
  });
});
