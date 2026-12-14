import { MelodicNote } from '../models/pipeline.model';

export interface MidiTrackSummary {
  index: number;
  name: string;
  noteCount: number;
  notes: MelodicNote[];
  durationSeconds: number;
}

export interface ParsedMidiFile {
  format: number;
  ticksPerBeat: number;
  bpm: number;
  tracks: MidiTrackSummary[];
  defaultTrackIndex: number;
}

const NOTE_NAMES = ['C', 'C#', 'D', 'D#', 'E', 'F', 'F#', 'G', 'G#', 'A', 'A#', 'B'] as const;
const MAX_EXTRACTED_NOTES = 256;

export function midiPitchToName(pitch: number): string {
  const clamped = Math.max(0, Math.min(127, Math.round(pitch)));
  const octave = Math.floor(clamped / 12) - 1;
  return `${NOTE_NAMES[clamped % 12]}${octave}`;
}

function readAscii(view: DataView, offset: number, length: number): string {
  let out = '';
  for (let i = 0; i < length; i++) {
    out += String.fromCharCode(view.getUint8(offset + i));
  }
  return out;
}

function readVlq(bytes: Uint8Array, offset: number, end: number): { value: number; nextOffset: number } {
  let value = 0;
  let pos = offset;
  let count = 0;
  while (pos < end && count < 4) {
    const byte = bytes[pos++];
    value = (value << 7) | (byte & 0x7f);
    count++;
    if ((byte & 0x80) === 0) {
      return { value, nextOffset: pos };
    }
  }
  throw new Error('Arquivo MIDI corrompido: valor VLQ inválido.');
}

function decodeTrackName(bytes: Uint8Array, offset: number, length: number): string {
  const slice = bytes.subarray(offset, offset + length);
  try {
    return new TextDecoder('utf-8', { fatal: false }).decode(slice).trim();
  } catch {
    return Array.from(slice, (b) => String.fromCharCode(b)).join('').trim();
  }
}

interface RawMidiNote {
  pitch: number;
  onsetTick: number;
  durationTick: number;
  velocity: number;
}

export function parseMidiFile(buffer: ArrayBuffer): ParsedMidiFile {
  if (buffer.byteLength < 14) {
    throw new Error('Arquivo MIDI inválido: cabeçalho MThd ausente ou incompleto.');
  }

  const view = new DataView(buffer);
  const bytes = new Uint8Array(buffer);

  if (readAscii(view, 0, 4) !== 'MThd') {
    throw new Error('Arquivo MIDI inválido: assinatura MThd não encontrada.');
  }

  const headerLength = view.getUint32(4, false);
  if (headerLength < 6 || 8 + headerLength > buffer.byteLength) {
    throw new Error('Arquivo MIDI inválido: tamanho de cabeçalho inconsistente.');
  }

  const format = view.getUint16(8, false);
  const trackCount = view.getUint16(10, false);
  const division = view.getUint16(12, false);

  if ((division & 0x8000) !== 0 || division === 0) {
    throw new Error('Arquivos MIDI com divisão SMPTE não são suportados. Use divisão em ticks por semínima (PPQ).');
  }

  const ticksPerBeat = division;
  let offset = 8 + headerLength;
  let firstTempoUsPerBeat: number | null = null;
  const parsedTracks: { rawIndex: number; name: string; rawNotes: RawMidiNote[] }[] = [];

  for (let t = 0; t < trackCount && offset + 8 <= buffer.byteLength; t++) {
    const chunkId = readAscii(view, offset, 4);
    const chunkLength = view.getUint32(offset + 4, false);
    const chunkStart = offset + 8;
    const chunkEnd = Math.min(chunkStart + chunkLength, buffer.byteLength);
    offset = chunkStart + chunkLength;

    if (chunkId !== 'MTrk') {
      continue;
    }

    let pos = chunkStart;
    let absTick = 0;
    let runningStatus = 0;
    let trackName = '';
    const activeNotes = new Map<string, { onsetTick: number; velocity: number }[]>();
    const rawNotes: RawMidiNote[] = [];

    while (pos < chunkEnd) {
      const vlq = readVlq(bytes, pos, chunkEnd);
      absTick += vlq.value;
      pos = vlq.nextOffset;
      if (pos >= chunkEnd) break;

      let status = bytes[pos];
      if ((status & 0x80) !== 0) {
        pos++;
        if (status < 0xf0) {
          runningStatus = status;
        }
      } else {
        if (runningStatus === 0) {
          throw new Error('Arquivo MIDI inválido: running status sem byte de status anterior.');
        }
        status = runningStatus;
      }

      if (status === 0xff) {
        if (pos >= chunkEnd) break;
        const metaType = bytes[pos++];
        const lenVlq = readVlq(bytes, pos, chunkEnd);
        pos = lenVlq.nextOffset;
        const metaEnd = Math.min(pos + lenVlq.value, chunkEnd);

        if (metaType === 0x03 && !trackName) {
          trackName = decodeTrackName(bytes, pos, metaEnd - pos);
        } else if (metaType === 0x51 && metaEnd - pos === 3 && firstTempoUsPerBeat === null) {
          const usPerBeat = (bytes[pos] << 16) | (bytes[pos + 1] << 8) | bytes[pos + 2];
          if (usPerBeat > 0) {
            firstTempoUsPerBeat = usPerBeat;
          }
        } else if (metaType === 0x2f) {
          pos = metaEnd;
          break;
        }
        pos = metaEnd;
        continue;
      }

      if (status === 0xf0 || status === 0xf7) {
        const lenVlq = readVlq(bytes, pos, chunkEnd);
        pos = Math.min(lenVlq.nextOffset + lenVlq.value, chunkEnd);
        continue;
      }

      const eventType = status & 0xf0;
      const channel = status & 0x0f;

      if (eventType === 0xc0 || eventType === 0xd0) {
        pos += 1;
        continue;
      }

      if (pos + 2 > chunkEnd) break;
      const data1 = bytes[pos++];
      const data2 = bytes[pos++];

      if (eventType === 0x90 && data2 > 0) {
        const key = `${channel}:${data1}`;
        const stack = activeNotes.get(key) ?? [];
        stack.push({ onsetTick: absTick, velocity: data2 });
        activeNotes.set(key, stack);
      } else if (eventType === 0x80 || (eventType === 0x90 && data2 === 0)) {
        const key = `${channel}:${data1}`;
        const stack = activeNotes.get(key);
        const started = stack?.shift();
        if (started) {
          const durationTick = Math.max(1, absTick - started.onsetTick);
          rawNotes.push({
            pitch: data1,
            onsetTick: started.onsetTick,
            durationTick,
            velocity: started.velocity,
          });
        }
      }
    }

    // Flush any unterminated notes at end of track
    for (const [key, stack] of activeNotes.entries()) {
      const pitch = Number(key.split(':')[1]);
      for (const started of stack) {
        const durationTick = Math.max(Math.round(ticksPerBeat * 0.25), absTick - started.onsetTick);
        rawNotes.push({
          pitch,
          onsetTick: started.onsetTick,
          durationTick,
          velocity: started.velocity,
        });
      }
    }

    if (rawNotes.length > 0) {
      parsedTracks.push({
        rawIndex: t,
        name: trackName || `Faixa ${parsedTracks.length + 1}`,
        rawNotes,
      });
    }
  }

  if (parsedTracks.length === 0) {
    throw new Error('Nenhuma nota MIDI encontrada no arquivo enviado.');
  }

  const rawBpm = firstTempoUsPerBeat ? 60_000_000 / firstTempoUsPerBeat : 120;
  const bpm = Math.max(40, Math.min(240, Math.round(rawBpm)));

  const tracks: MidiTrackSummary[] = parsedTracks.map((track, idx) => {
    const sorted = [...track.rawNotes].sort((a, b) => a.onsetTick - b.onsetTick || b.pitch - a.pitch);
    const limited = sorted.slice(0, MAX_EXTRACTED_NOTES);
    const firstOnsetTick = limited[0]?.onsetTick ?? 0;

    const notes: MelodicNote[] = limited.map((n) => {
      const onsetBeats = (n.onsetTick - firstOnsetTick) / ticksPerBeat;
      const durationBeats = Math.max(0.0625, n.durationTick / ticksPerBeat);
      return {
        pitch: n.pitch,
        pitchName: midiPitchToName(n.pitch),
        onset: Math.round(onsetBeats * 1000) / 1000,
        duration: Math.round(durationBeats * 1000) / 1000,
        velocity: n.velocity,
      };
    });

    const lastEndBeats = notes.reduce((acc, n) => Math.max(acc, n.onset + n.duration), 0);
    const durationSeconds = Math.round(((lastEndBeats * 60) / bpm) * 10) / 10;

    return {
      index: idx,
      name: track.name,
      noteCount: notes.length,
      notes,
      durationSeconds,
    };
  });

  // Select the track with the highest note count by default (typically the lead/melody)
  let defaultTrackIndex = 0;
  for (let i = 1; i < tracks.length; i++) {
    if (tracks[i].noteCount > tracks[defaultTrackIndex].noteCount) {
      defaultTrackIndex = i;
    }
  }

  return {
    format,
    ticksPerBeat,
    bpm,
    tracks,
    defaultTrackIndex,
  };
}
