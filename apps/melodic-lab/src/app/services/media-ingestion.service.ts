import { Injectable } from '@angular/core';
import { MelodicNote } from '../models/pipeline.model';
import { AudioPitchAnalysisResult, extractMelodicNotesFromPcm } from './audio-pitch-tracker';
import type { AudioPitchWorkerResponse } from './audio-pitch.worker';
import { ParsedMidiTrack, parseMidiFile } from './midi-parser';

export const MAX_UPLOAD_FILE_BYTES = 25 * 1024 * 1024; // 25 MB
export const MAX_AUDIO_DURATION_SECONDS = 120; // 120 seconds
export const SUPPORTED_MIDI_EXTENSIONS = ['.mid', '.midi'] as const;
export const SUPPORTED_AUDIO_EXTENSIONS = ['.wav', '.mp3', '.ogg', '.flac'] as const;
export const SUPPORTED_UPLOAD_EXTENSIONS = [
  ...SUPPORTED_MIDI_EXTENSIONS,
  ...SUPPORTED_AUDIO_EXTENSIONS,
] as const;

export interface IngestedMidiResult {
  kind: 'midi';
  fileName: string;
  sha256: string;
  bpm: number;
  tracks: ParsedMidiTrack[];
  selectedTrackIndex: number;
  notes: MelodicNote[];
  durationSeconds: number;
}

export interface IngestedAudioResult {
  kind: 'audio';
  fileName: string;
  sha256: string;
  bpm: number;
  notes: MelodicNote[];
  durationSeconds: number;
  voicedFrameRatio: number;
}

export type IngestedMediaResult = IngestedMidiResult | IngestedAudioResult;

const SUPPORTED_FORMATS_LABEL = '.mid, .midi, .wav, .mp3, .ogg ou .flac';

@Injectable({
  providedIn: 'root',
})
export class MediaIngestionService {
  private workerRequestSeq = 0;

  getFileExtension(fileName: string): string {
    const dot = fileName.lastIndexOf('.');
    return dot >= 0 ? fileName.slice(dot).toLowerCase() : '';
  }

  validateFile(file: File): 'midi' | 'audio' {
    const ext = this.getFileExtension(file.name);
    const isMidi = (SUPPORTED_MIDI_EXTENSIONS as readonly string[]).includes(ext);
    const isAudio = (SUPPORTED_AUDIO_EXTENSIONS as readonly string[]).includes(ext);

    if (!isMidi && !isAudio) {
      throw new Error(
        `Formato não suportado (${file.name}). Formatos aceitos: ${SUPPORTED_FORMATS_LABEL} (máx. 25 MB).`,
      );
    }

    if (file.size <= 0) {
      throw new Error(`O arquivo "${file.name}" está vazio.`);
    }

    if (file.size > MAX_UPLOAD_FILE_BYTES) {
      const sizeMb = (file.size / (1024 * 1024)).toFixed(1);
      throw new Error(
        `Arquivo muito grande (${sizeMb} MB). O limite local é de 25 MB para formatos ${SUPPORTED_FORMATS_LABEL}.`,
      );
    }

    return isMidi ? 'midi' : 'audio';
  }

  async computeSha256Hex(buffer: ArrayBuffer): Promise<string> {
    const digest = await crypto.subtle.digest('SHA-256', buffer);
    return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
  }

  private readFileAsArrayBuffer(file: File): Promise<ArrayBuffer> {
    if (typeof file.arrayBuffer === 'function') {
      return file.arrayBuffer();
    }
    return new Promise<ArrayBuffer>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        if (reader.result instanceof ArrayBuffer) {
          resolve(reader.result);
        } else {
          reject(new Error('Não foi possível ler os bytes do arquivo.'));
        }
      };
      reader.onerror = () => reject(reader.error ?? new Error('Erro ao ler o arquivo.'));
      reader.readAsArrayBuffer(file);
    });
  }

  async ingestFile(file: File, options?: { signal?: AbortSignal }): Promise<IngestedMediaResult> {
    const kind = this.validateFile(file);
    if (options?.signal?.aborted) {
      throw new DOMException('Análise cancelada pelo usuário.', 'AbortError');
    }

    const buffer = await this.readFileAsArrayBuffer(file);
    if (options?.signal?.aborted) {
      throw new DOMException('Análise cancelada pelo usuário.', 'AbortError');
    }

    const sha256 = await this.computeSha256Hex(buffer);

    if (kind === 'midi') {
      const parsed = parseMidiFile(buffer, file.name);
      const defaultTrackIndex = Math.max(
        0,
        parsed.tracks.findIndex((track) => track.notes.length >= 2),
      );
      const selected = parsed.tracks[defaultTrackIndex];
      if (!selected || selected.notes.length < 2) {
        throw new Error('O arquivo MIDI precisa conter ao menos 2 notas para o alinhamento Smith-Waterman.');
      }
      const maxEndBeats = selected.notes.reduce(
        (max, note) => Math.max(max, note.onset + note.duration),
        0,
      );
      const durationSeconds =
        parsed.bpm > 0 ? Math.round(((maxEndBeats * 60) / parsed.bpm) * 10) / 10 : 0;
      return {
        kind: 'midi',
        fileName: file.name,
        sha256,
        bpm: parsed.bpm,
        tracks: parsed.tracks,
        selectedTrackIndex: defaultTrackIndex,
        notes: selected.notes,
        durationSeconds,
      };
    }

    const audioBuffer = await this.decodeAudio(buffer.slice(0));
    if (options?.signal?.aborted) {
      throw new DOMException('Análise cancelada pelo usuário.', 'AbortError');
    }

    if (audioBuffer.duration > MAX_AUDIO_DURATION_SECONDS) {
      throw new Error(
        `Áudio excede o limite local de ${MAX_AUDIO_DURATION_SECONDS} segundos (${audioBuffer.duration.toFixed(1)} s). Envie um trecho de até 2 minutos.`,
      );
    }

    const mono = this.mixDownToMono(audioBuffer);
    const analysis = await this.runPitchTrackingInWorker(mono, audioBuffer.sampleRate, options?.signal);

    if (analysis.notes.length < 2) {
      throw new Error(
        'Não foi possível extrair ao menos 2 notas melódicas deste áudio. Tente um trecho vocal ou monofônico mais nítido.',
      );
    }

    return {
      kind: 'audio',
      fileName: file.name,
      sha256,
      bpm: analysis.bpm,
      notes: analysis.notes,
      durationSeconds: Math.round(audioBuffer.duration * 10) / 10,
      voicedFrameRatio: analysis.voicedFrameRatio,
    };
  }

  protected async decodeAudio(buffer: ArrayBuffer): Promise<AudioBuffer> {
    const AudioContextCtor =
      globalThis.AudioContext ||
      (globalThis as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;

    if (!AudioContextCtor) {
      throw new Error('Web Audio API indisponível neste navegador para decodificar áudio localmente.');
    }

    const ctx = new AudioContextCtor();
    try {
      return await ctx.decodeAudioData(buffer);
    } catch {
      throw new Error(
        `Não foi possível decodificar o arquivo de áudio. Verifique se está em formato ${SUPPORTED_AUDIO_EXTENSIONS.join(', ')} válido.`,
      );
    } finally {
      if (typeof ctx.close === 'function' && ctx.state !== 'closed') {
        await ctx.close().catch(() => undefined);
      }
    }
  }

  private mixDownToMono(audioBuffer: AudioBuffer): Float32Array {
    const channelCount = audioBuffer.numberOfChannels;
    const length = audioBuffer.length;
    if (channelCount === 1) {
      return new Float32Array(audioBuffer.getChannelData(0));
    }
    const mono = new Float32Array(length);
    for (let ch = 0; ch < channelCount; ch++) {
      const data = audioBuffer.getChannelData(ch);
      for (let i = 0; i < length; i++) {
        mono[i] += data[i] / channelCount;
      }
    }
    return mono;
  }

  protected createPitchWorker(): Worker | null {
    if (typeof Worker === 'undefined') {
      return null;
    }
    try {
      return new Worker(new URL('./audio-pitch.worker', import.meta.url), {
        type: 'module',
      });
    } catch {
      return null;
    }
  }

  private runPitchTrackingInWorker(
    samples: Float32Array,
    sampleRate: number,
    signal?: AbortSignal,
  ): Promise<AudioPitchAnalysisResult> {
    if (signal?.aborted) {
      return Promise.reject(new DOMException('Análise cancelada pelo usuário.', 'AbortError'));
    }

    const worker = this.createPitchWorker();
    if (!worker) {
      return Promise.resolve().then(() => extractMelodicNotesFromPcm(samples, sampleRate));
    }

    const requestId = ++this.workerRequestSeq;

    return new Promise<AudioPitchAnalysisResult>((resolve, reject) => {
      const cleanup = () => {
        signal?.removeEventListener('abort', onAbort);
        worker.terminate();
      };

      const onAbort = () => {
        cleanup();
        reject(new DOMException('Análise cancelada pelo usuário.', 'AbortError'));
      };

      signal?.addEventListener('abort', onAbort, { once: true });

      worker.onmessage = (event: MessageEvent<AudioPitchWorkerResponse>) => {
        if (event.data.requestId !== requestId) return;
        cleanup();
        if (event.data.error) {
          reject(new Error(event.data.error));
        } else if (event.data.result) {
          resolve(event.data.result);
        } else {
          reject(new Error('Resposta vazia do worker de análise de áudio.'));
        }
      };

      worker.onerror = (event: ErrorEvent) => {
        cleanup();
        reject(new Error(event.message || 'Erro no worker de análise de áudio.'));
      };

      worker.postMessage({ requestId, samples, sampleRate }, [samples.buffer]);
    });
  }
}
