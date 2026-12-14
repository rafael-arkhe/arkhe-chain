import { parseMidiFile } from './midi-parser';
import { createTestMultiTrackMidiBuffer } from './midi-test-helpers';

describe('parseMidiFile', () => {
  it('parses multi-track SMF files with real tempo BPM and non-uniform onsets/durations', () => {
    const buffer = createTestMultiTrackMidiBuffer(122);
    const parsed = parseMidiFile(buffer);

    expect(parsed.format).toBe(1);
    expect(parsed.ticksPerBeat).toBe(480);
    expect(parsed.bpm).toBe(122);
    expect(parsed.tracks.length).toBe(2);
    expect(parsed.defaultTrackIndex).toBe(0);

    const lead = parsed.tracks[0];
    expect(lead.name).toBe('Lead');
    expect(lead.notes.map((n) => n.pitch)).toEqual([65, 69, 72]);
    expect(lead.notes.map((n) => n.pitchName)).toEqual(['F4', 'A4', 'C5']);
    expect(lead.notes.map((n) => n.onset)).toEqual([0, 1, 1.5]);
    expect(lead.notes.map((n) => n.duration)).toEqual([1, 0.5, 2]);
    expect(lead.notes.map((n) => n.velocity)).toEqual([100, 96, 110]);

    const bass = parsed.tracks[1];
    expect(bass.name).toBe('Bass');
    expect(bass.notes.map((n) => n.pitch)).toEqual([45, 48]);
  });

  it('rejects non-MIDI binary buffers with a descriptive error', () => {
    const invalid = new TextEncoder().encode('NOT_A_MIDI_FILE_AT_ALL').buffer;
    expect(() => parseMidiFile(invalid)).toThrow(/MThd/i);
  });
});
