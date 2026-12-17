import { MelodicNote } from '../models/pipeline.model';

export const MAX_MIDI_FILE_BYTES = 2 * 1024 * 1024; // 2 MB
export const MAX_MIDI_NOTES = 512;
export const DEFAULT_MIDI_BPM = 120;

const NOTE_NAMES = ['C', 'C#', 'D', 'D#', 'E', 'F', 'F#', 'G', 'G#', 'A', 'A#', 'B'] as const;
const AUDIO_EXTENSIONS = /\.(wav|mp3|flac|ogg|m4a|aac|aiff|wma)$/i;

export interface ParsedMidiTrack {
  index: number;
  name: string;
  notes: MelodicNote[];
  totalNoteCount: number;
  truncated: boolean;
  durationSeconds: number;
}

export type MidiTrackSummary = ParsedMidiTrack;

export interface ParsedMidiFile {
  format: number;
  ticksPerQuarter: number;
  bpm: number;
  tracks: ParsedMidiTrack[];
  defaultTrackIndex: number;
}

export function midiPitchToName(pitch: number): string {
  const clamped = Math.max(0, Math.min(127, Math.round(pitch)));
  const octave = Math.floor(clamped / 12) - 1;
  return `${NOTE_NAMES[clamped % 12]}${octave}`;
}

export async function computeSha256Hex(buffer: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

function readAscii(bytes: Uint8Array, offset: number, length: number): string {
  let out = '';
  for (let i = 0; i < length && offset + i < bytes.length; i++) {
    out += String.fromCharCode(bytes[offset + i]);
  }
  return out;
}

function isAudioMagic(bytes: Uint8Array): boolean {
  if (bytes.length < 4) return false;
  const sig4 = readAscii(bytes, 0, 4);
  if (sig4 === 'RIFF' || sig4 === 'OggS' || sig4 === 'fLaC' || sig4 === 'FORM') {
    return true;
  }
  if (sig4.startsWith('ID3')) {
    return true;
  }
  // MP3 frame sync (0xFF 0xFB / 0xFF 0xF3 / 0xFF 0xF2)
  if (bytes[0] === 0xff && (bytes[1] & 0xe0) === 0xe0) {
    return true;
  }
  return false;
}

function readVlq(bytes: Uint8Array, pos: number, end: number): { value: number; nextPos: number } {
  let value = 0;
  let offset = pos;
  for (let i = 0; i < 4; i++) {
    if (offset >= end) {
      throw new Error('Arquivo MIDI corrompido: fim inesperado ao ler delta-time.');
    }
    const byte = bytes[offset++];
    value = (value << 7) | (byte & 0x7f);
    if ((byte & 0x80) === 0) {
      return { value, nextPos: offset };
    }
  }
  throw new Error('Arquivo MIDI corrompido: valor VLQ inválido.');
}

function decodeTrackName(bytes: Uint8Array, start: number, length: number): string {
  const slice = bytes.subarray(start, start + length);
  try {
    return new TextDecoder('utf-8', { fatal: false }).decode(slice).replace(/\0/g, '').trim();
  } catch {
    return readAscii(bytes, start, length).replace(/\0/g, '').trim();
  }
}

function roundBeats(val: number): number {
  return Math.round(val * 10000) / 10000;
}

export function parseMidiFile(buffer: ArrayBuffer, fileName = ''): ParsedMidiFile {
  if (!buffer || buffer.byteLength === 0) {
    throw new Error('O arquivo selecionado está vazio.');
  }

  if (buffer.byteLength > MAX_MIDI_FILE_BYTES) {
    throw new Error('O arquivo MIDI excede o limite de 2 MB.');
  }

  const bytes = new Uint8Array(buffer);

  if (AUDIO_EXTENSIONS.test(fileName) || isAudioMagic(bytes)) {
    throw new Error(
      'Arquivos de áudio WAV ou MP3 requerem o CLI Python local (arkhe_melodic_pipeline.py) na aba Relatório. Envie um arquivo MIDI (.mid ou .midi).',
    );
  }

  if (bytes.length < 14 || readAscii(bytes, 0, 4) !== 'MThd') {
    throw new Error('Arquivo inválido: cabeçalho Standard MIDI (MThd) não encontrado.');
  }

  const view = new DataView(buffer);
  const headerLength = view.getUint32(4, false);
  if (headerLength < 6 || 8 + headerLength > bytes.length) {
    throw new Error('Arquivo MIDI corrompido: cabeçalho MThd truncado.');
  }

  const format = view.getUint16(8, false);
  if (format !== 0 && format !== 1) {
    throw new Error(`Formato MIDI ${format} não suportado. Use Standard MIDI formato 0 ou 1.`);
  }

  const numTracks = view.getUint16(10, false);
  const rawDivision = view.getUint16(12, false);
  let ticksPerQuarter: number;
  if ((rawDivision & 0x8000) === 0) {
    ticksPerQuarter = rawDivision;
  } else {
    // SMPTE timecode: upper byte is negative FPS, lower byte is ticks per frame
    const smpteFps = 256 - ((rawDivision >> 8) & 0xff);
    const ticksPerFrame = rawDivision & 0xff;
    ticksPerQuarter = Math.max(1, Math.round((smpteFps * ticksPerFrame) / 2));
  }

  if (ticksPerQuarter <= 0) {
    throw new Error('Arquivo MIDI corrompido: divisão de ticks por semínima inválida.');
  }

  let offset = 8 + headerLength;
  let detectedBpm: number | null = null;
  const parsedTracks: ParsedMidiTrack[] = [];

  for (let trackIdx = 0; trackIdx < numTracks && offset < bytes.length; trackIdx++) {
    if (offset + 8 > bytes.length) {
      throw new Error('Arquivo MIDI corrompido: cabeçalho de faixa MTrk incompleto.');
    }

    const chunkId = readAscii(bytes, offset, 4);
    const chunkLen = view.getUint32(offset + 4, false);
    offset += 8;

    if (offset + chunkLen > bytes.length) {
      throw new Error('Arquivo MIDI corrompido: dados da faixa MTrk truncados.');
    }

    const trackEnd = offset + chunkLen;
    if (chunkId !== 'MTrk') {
      offset = trackEnd;
      continue;
    }

    let pos = offset;
    let tick = 0;
    let runningStatus = 0;
    let trackName = '';

    interface ActiveNote {
      startTick: number;
      velocity: number;
    }

    const activeNotes = new Map<string, ActiveNote[]>();
    const rawNotes: MelodicNote[] = [];

    const closeNote = (channel: number, pitch: number, endTick: number) => {
      const key = `${channel}:${pitch}`;
      const stack = activeNotes.get(key);
      if (!stack || stack.length === 0) return;
      const started = stack.shift()!;
      const durationBeats = Math.max((endTick - started.startTick) / ticksPerQuarter, 0.0625);
      rawNotes.push({
        pitch,
        pitchName: midiPitchToName(pitch),
        onset: roundBeats(started.startTick / ticksPerQuarter),
        duration: roundBeats(durationBeats),
        velocity: started.velocity,
      });
    };

    while (pos < trackEnd) {
      const delta = readVlq(bytes, pos, trackEnd);
      tick += delta.value;
      pos = delta.nextPos;

      if (pos >= trackEnd) break;

      let statusByte = bytes[pos];
      if ((statusByte & 0x80) !== 0) {
        pos++;
        if (statusByte < 0xf0) {
          runningStatus = statusByte;
        }
      } else {
        if (runningStatus === 0) {
          throw new Error('Arquivo MIDI corrompido: evento sem byte de status válido.');
        }
        statusByte = runningStatus;
      }

      if (statusByte === 0xff) {
        // Meta event
        if (pos >= trackEnd) {
          throw new Error('Arquivo MIDI corrompido: meta-evento incompleto.');
        }
        const metaType = bytes[pos++];
        const lenVlq = readVlq(bytes, pos, trackEnd);
        pos = lenVlq.nextPos;
        const metaEnd = pos + lenVlq.value;
        if (metaEnd > trackEnd) {
          throw new Error('Arquivo MIDI corrompido: conteúdo de meta-evento truncado.');
        }

        if (metaType === 0x03 && !trackName) {
          trackName = decodeTrackName(bytes, pos, lenVlq.value);
        } else if (metaType === 0x51 && lenVlq.value === 3 && detectedBpm === null) {
          const usPerQuarter = (bytes[pos] << 16) | (bytes[pos + 1] << 8) | bytes[pos + 2];
          if (usPerQuarter > 0) {
            detectedBpm = Math.max(20, Math.min(300, Math.round(60_000_000 / usPerQuarter)));
          }
        } else if (metaType === 0x2f) {
          pos = metaEnd;
          break;
        }

        pos = metaEnd;
      } else if (statusByte === 0xf0 || statusByte === 0xf7) {
        // SysEx event
        const lenVlq = readVlq(bytes, pos, trackEnd);
        pos = lenVlq.nextPos + lenVlq.value;
        if (pos > trackEnd) {
          throw new Error('Arquivo MIDI corrompido: evento SysEx truncado.');
        }
      } else {
        const eventType = statusByte & 0xf0;
        const channel = statusByte & 0x0f;

        if (eventType === 0xc0 || eventType === 0xd0) {
          // 1 data byte
          if (pos + 1 > trackEnd) {
            throw new Error('Arquivo MIDI corrompido: evento de canal truncado.');
          }
          pos += 1;
        } else if (
          eventType === 0x80 ||
          eventType === 0x90 ||
          eventType === 0xa0 ||
          eventType === 0xb0 ||
          eventType === 0xe0
        ) {
          if (pos + 2 > trackEnd) {
            throw new Error('Arquivo MIDI corrompido: evento de nota truncado.');
          }
          const data1 = bytes[pos++];
          const data2 = bytes[pos++];

          if (eventType === 0x90) {
            const pitch = data1 & 0x7f;
            const velocity = data2 & 0x7f;
            if (velocity > 0) {
              const key = `${channel}:${pitch}`;
              const stack = activeNotes.get(key) ?? [];
              stack.push({ startTick: tick, velocity });
              activeNotes.set(key, stack);
            } else {
              closeNote(channel, pitch, tick);
            }
          } else if (eventType === 0x80) {
            const pitch = data1 & 0x7f;
            closeNote(channel, pitch, tick);
          }
        } else {
          throw new Error('Arquivo MIDI corrompido: tipo de evento desconhecido.');
        }
      }
    }

    // Flush any dangling notes without an explicit note-off
    for (const [key, stack] of activeNotes.entries()) {
      const pitch = Number(key.split(':')[1]);
      for (const started of stack) {
        const durationBeats = Math.max((tick - started.startTick) / ticksPerQuarter, 0.25);
        rawNotes.push({
          pitch,
          pitchName: midiPitchToName(pitch),
          onset: roundBeats(started.startTick / ticksPerQuarter),
          duration: roundBeats(durationBeats),
          velocity: started.velocity,
        });
      }
    }

    if (rawNotes.length > 0) {
      rawNotes.sort((a, b) => a.onset - b.onset || b.pitch - a.pitch);
      const totalNoteCount = rawNotes.length;
      const truncated = totalNoteCount > MAX_MIDI_NOTES;
      const notes = truncated ? rawNotes.slice(0, MAX_MIDI_NOTES) : rawNotes;
      const resolvedBpm = detectedBpm ?? DEFAULT_MIDI_BPM;
      const maxEndBeats = notes.reduce((acc, n) => Math.max(acc, n.onset + n.duration), 0);
      const durationSeconds = Math.round(((maxEndBeats * 60) / resolvedBpm) * 100) / 100;

      parsedTracks.push({
        index: parsedTracks.length + 1,
        name: trackName || `Faixa ${parsedTracks.length + 1}`,
        notes,
        totalNoteCount,
        truncated,
        durationSeconds,
      });
    }

    offset = trackEnd;
  }

  if (parsedTracks.length === 0) {
    throw new Error('Nenhuma nota melódica encontrada no arquivo MIDI.');
  }

  return {
    format,
    ticksPerQuarter,
    bpm: detectedBpm ?? DEFAULT_MIDI_BPM,
    tracks: parsedTracks,
    defaultTrackIndex: 0,
  };
}
