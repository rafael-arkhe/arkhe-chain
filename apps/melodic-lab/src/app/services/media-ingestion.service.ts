import { Injectable } from '@angular/core';
import { MelodicNote } from '../models/pipeline.model';
import { AudioPitchAnalysisResult, extractMelodicNotesFromPcm } from './audio-pitch-tracker';
import type { AudioPitchWorkerMessage } from './audio-pitch.worker';
import { ParsedMidiTrack, parseMidiFile } from './midi-parser';

export const MAX_UPLOAD_FILE_BYTES = 25 * 1024 * 1024; // 25 MB
export const MAX_AUDIO_DURATION_SECONDS = 120; // 120 seconds
export const MAX_WAVEFORM_BUCKETS = 96;
export const LOW_VOICING_THRESHOLD = 0.25;
export const SUPPORTED_MIDI_EXTENSIONS = ['.mid', '.midi'] as const;
export const SUPPORTED_AUDIO_EXTENSIONS = ['.wav', '.mp3', '.ogg', '.flac'] as const;
export const SUPPORTED_UPLOAD_EXTENSIONS = [
  ...SUPPORTED_MIDI_EXTENSIONS,
  ...SUPPORTED_AUDIO_EXTENSIONS,
] as const;

export type MediaIngestionStage = 'hashing' | 'decoding' | 'tracking';

export interface MediaIngestionProgress {
  stage: MediaIngestionStage;
  progress: number;
  label: string;
}

export interface MediaIngestionOptions {
  signal?: AbortSignal;
  onProgress?: (progress: MediaIngestionProgress) => void;
}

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
  waveformPeaks: number[];
}

export type IngestedMediaResult = IngestedMidiResult | IngestedAudioResult;

const SUPPORTED_FORMATS_LABEL = '.mid, .midi, .wav, .mp3, .ogg ou .flac';

function createAbortError(): DOMException {
  return new DOMException('Análise cancelada pelo usuário.', 'AbortError');
}

function throwIfAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw createAbortError();
  }
}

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

  async computeSha256Hex(buffer: ArrayBuffer, signal?: AbortSignal): Promise<string> {
    throwIfAborted(signal);
    const digest = await crypto.subtle.digest('SHA-256', buffer);
    throwIfAborted(signal);
    return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
  }

  private readFileAsArrayBuffer(file: File, signal?: AbortSignal): Promise<ArrayBuffer> {
    if (signal?.aborted) {
      return Promise.reject(createAbortError());
    }
    if (typeof file.arrayBuffer === 'function') {
      return file.arrayBuffer().then((buffer) => {
        throwIfAborted(signal);
        return buffer;
      });
    }
    return new Promise<ArrayBuffer>((resolve, reject) => {
      const reader = new FileReader();
      const cleanup = () => {
        signal?.removeEventListener('abort', onAbort);
      };
      const onAbort = () => {
        cleanup();
        reader.abort();
        reject(createAbortError());
      };
      signal?.addEventListener('abort', onAbort, { once: true });
      reader.onload = () => {
        cleanup();
        if (signal?.aborted) {
          reject(createAbortError());
          return;
        }
        if (reader.result instanceof ArrayBuffer) {
          resolve(reader.result);
        } else {
          reject(new Error('Não foi possível ler os bytes do arquivo.'));
        }
      };
      reader.onerror = () => {
        cleanup();
        reject(reader.error ?? new Error('Erro ao ler o arquivo.'));
      };
      reader.readAsArrayBuffer(file);
    });
  }

  async ingestFile(file: File, options?: MediaIngestionOptions): Promise<IngestedMediaResult> {
    const kind = this.validateFile(file);
    const signal = options?.signal;
    const emit = (stage: MediaIngestionStage, progress: number, label: string) => {
      if (signal?.aborted) {
        return;
      }
      options?.onProgress?.({
        stage,
        progress: Math.max(0, Math.min(1, progress)),
        label,
      });
    };

    throwIfAborted(signal);

    emit('hashing', 0.1, 'Lendo arquivo e calculando SHA-256…');
    const buffer = await this.readFileAsArrayBuffer(file, signal);
    throwIfAborted(signal);

    const sha256 = await this.computeSha256Hex(buffer, signal);
    throwIfAborted(signal);
    emit('hashing', 1, 'SHA-256 verificado');

    if (kind === 'midi') {
      emit('decoding', 0.5, 'Analisando faixas MIDI…');
      const parsed = parseMidiFile(buffer, file.name);
      throwIfAborted(signal);
      const selectedTrackIndex = Math.max(
        0,
        parsed.tracks.findIndex((track) => track.notes.length >= 2),
      );
      const selected = parsed.tracks[selectedTrackIndex];
      if (!selected || selected.notes.length < 2) {
        throw new Error('O arquivo MIDI precisa conter ao menos 2 notas para o alinhamento Smith-Waterman.');
      }
      const durationSeconds = this.estimateMidiDurationSeconds(selected.notes, parsed.bpm);
      emit('decoding', 1, 'MIDI carregado');
      return {
        kind: 'midi',
        fileName: file.name,
        sha256,
        bpm: parsed.bpm,
        tracks: parsed.tracks,
        selectedTrackIndex,
        notes: selected.notes,
        durationSeconds,
      };
    }

    emit('decoding', 0.2, 'Decodificando áudio localmente…');
    const audioBuffer = await this.decodeAudio(buffer.slice(0), signal);
    throwIfAborted(signal);

    if (audioBuffer.duration > MAX_AUDIO_DURATION_SECONDS) {
      throw new Error(
        `Áudio excede o limite local de ${MAX_AUDIO_DURATION_SECONDS} segundos (${audioBuffer.duration.toFixed(1)} s). Envie um trecho de até 2 minutos.`,
      );
    }

    const mono = this.mixDownToMono(audioBuffer);
    const waveformPeaks = this.computeWaveformPeaks(mono, MAX_WAVEFORM_BUCKETS);
    emit('decoding', 1, 'Áudio decodificado');

    emit('tracking', 0, 'Extraindo melodia (YIN)…');
    const analysis = await this.runPitchTrackingInWorker(
      mono,
      audioBuffer.sampleRate,
      signal,
      (trackingProgress) => emit('tracking', trackingProgress, 'Extraindo melodia (YIN)…'),
    );
    throwIfAborted(signal);

    if (analysis.notes.length < 2) {
      throw new Error(
        'Não foi possível extrair ao menos 2 notas melódicas deste áudio. Tente um trecho vocal ou monofônico mais nítido.',
      );
    }

    emit('tracking', 1, 'Extração melódica concluída');

    return {
      kind: 'audio',
      fileName: file.name,
      sha256,
      bpm: analysis.bpm,
      notes: analysis.notes,
      durationSeconds: Math.round(audioBuffer.duration * 10) / 10,
      voicedFrameRatio: analysis.voicedFrameRatio,
      waveformPeaks,
    };
  }

  estimateMidiDurationSeconds(notes: MelodicNote[], bpm: number): number {
    if (!notes.length || bpm <= 0) return 0;
    let maxEndBeats = 0;
    for (const note of notes) {
      const end = note.onset + note.duration;
      if (end > maxEndBeats) {
        maxEndBeats = end;
      }
    }
    return Math.round(((maxEndBeats * 60) / bpm) * 10) / 10;
  }

  computeWaveformPeaks(samples: Float32Array, maxBuckets = MAX_WAVEFORM_BUCKETS): number[] {
    if (!samples.length || maxBuckets <= 0) {
      return [];
    }
    const bucketCount = Math.min(maxBuckets, samples.length);
    const samplesPerBucket = samples.length / bucketCount;
    const rawPeaks = new Float32Array(bucketCount);
    let maxPeak = 0;

    for (let b = 0; b < bucketCount; b++) {
      const start = Math.floor(b * samplesPerBucket);
      const end = Math.min(samples.length, Math.max(start + 1, Math.floor((b + 1) * samplesPerBucket)));
      let peak = 0;
      for (let i = start; i < end; i++) {
        const amp = Math.abs(samples[i]);
        if (amp > peak) peak = amp;
      }
      rawPeaks[b] = peak;
      if (peak > maxPeak) maxPeak = peak;
    }

    const peaks: number[] = new Array(bucketCount);
    for (let b = 0; b < bucketCount; b++) {
      const normalized = maxPeak > 0 ? rawPeaks[b] / maxPeak : 0;
      peaks[b] = Math.round(normalized * 1000) / 1000;
    }
    return peaks;
  }

  protected async decodeAudio(buffer: ArrayBuffer, signal?: AbortSignal): Promise<AudioBuffer> {
    throwIfAborted(signal);

    const AudioContextCtor =
      globalThis.AudioContext ||
      (globalThis as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;

    if (!AudioContextCtor) {
      throw new Error('Web Audio API indisponível neste navegador para decodificar áudio localmente.');
    }

    const ctx = new AudioContextCtor();
    const closeContext = async () => {
      if (typeof ctx.close === 'function' && ctx.state !== 'closed') {
        await ctx.close().catch(() => undefined);
      }
    };

    try {
      return await new Promise<AudioBuffer>((resolve, reject) => {
        let settled = false;
        const cleanup = () => {
          signal?.removeEventListener('abort', onAbort);
        };
        const onAbort = () => {
          if (settled) return;
          settled = true;
          cleanup();
          void closeContext();
          reject(createAbortError());
        };

        signal?.addEventListener('abort', onAbort, { once: true });

        ctx
          .decodeAudioData(buffer)
          .then((decoded) => {
            if (settled) return;
            settled = true;
            cleanup();
            if (signal?.aborted) {
              reject(createAbortError());
              return;
            }
            resolve(decoded);
          })
          .catch(() => {
            if (settled) return;
            settled = true;
            cleanup();
            if (signal?.aborted) {
              reject(createAbortError());
              return;
            }
            reject(
              new Error(
                `Não foi possível decodificar o arquivo de áudio. Verifique se está em formato ${SUPPORTED_AUDIO_EXTENSIONS.join(', ')} válido.`,
              ),
            );
          });
      });
    } finally {
      await closeContext();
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
    onProgress?: (progress: number) => void,
  ): Promise<AudioPitchAnalysisResult> {
    if (signal?.aborted) {
      return Promise.reject(createAbortError());
    }

    const worker = this.createPitchWorker();
    if (!worker) {
      return Promise.resolve().then(() => {
        throwIfAborted(signal);
        let lastSentAt = 0;
        const throttledProgress = onProgress
          ? (progress: number) => {
              if (signal?.aborted) {
                return;
              }
              const now = Date.now();
              if (progress < 1 && now - lastSentAt < 100) {
                return;
              }
              lastSentAt = now;
              onProgress(progress);
            }
          : undefined;
        const result = extractMelodicNotesFromPcm(samples, sampleRate, throttledProgress);
        throwIfAborted(signal);
        return result;
      });
    }

    const requestId = ++this.workerRequestSeq;

    return new Promise<AudioPitchAnalysisResult>((resolve, reject) => {
      const cleanup = () => {
        signal?.removeEventListener('abort', onAbort);
        worker.terminate();
      };

      const onAbort = () => {
        cleanup();
        reject(createAbortError());
      };

      signal?.addEventListener('abort', onAbort, { once: true });

      worker.onmessage = (event: MessageEvent<AudioPitchWorkerMessage>) => {
        if (event.data.requestId !== requestId) return;
        if (signal?.aborted) {
          cleanup();
          reject(createAbortError());
          return;
        }
        if (event.data.type === 'progress') {
          onProgress?.(event.data.progress);
          return;
        }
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
