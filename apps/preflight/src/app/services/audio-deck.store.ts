import {DestroyRef, Injectable, computed, inject, signal} from '@angular/core';
import {ArkheLedger, JumbfScanResult, TrustPolicy} from '../models/arkhe.types';
import {AudioDeckSource, AudioDeckTarget, AudioDeckView} from '../models/tab-views.types';
import {C2paInspectionStore} from './c2pa-inspection.store';
import {SampleScenario} from './sample-ledgers';

export const MAX_LOCAL_AUDIO_BYTES = 25 * 1024 * 1024;
export const DSP_TARGET_SAMPLE_RATE = 16000;
export const DSP_MAX_DURATION_SEC = 30;
export const DSP_MAX_SAMPLES = DSP_TARGET_SAMPLE_RATE * DSP_MAX_DURATION_SEC;
export const WAVEFORM_BAR_COUNT = 64;

const DEFAULT_FLAT_WAVEFORM: readonly number[] = Array(WAVEFORM_BAR_COUNT).fill(6);

export type AudioDeckLoadResult =
  | {accepted: true; bytes: Uint8Array; seq: number}
  | {accepted: false; error: string};

export interface AudioDownloadPayload {
  bytes: Uint8Array;
  fileName: string;
  mimeType: string;
}

interface DecodedDeckMetadata {
  sampleRateHz: number | null;
  durationSec: number | null;
  channelCount: number | null;
  waveformPoints: readonly number[];
  monoPcm: Float32Array | null;
  decodeError: string | null;
}

type AudioContextCtor = typeof AudioContext;

function getAudioContextCtor(): AudioContextCtor | null {
  if (typeof window === 'undefined') return null;
  return (
    window.AudioContext ||
    (window as unknown as {webkitAudioContext?: AudioContextCtor}).webkitAudioContext ||
    null
  );
}

export function inferAudioMimeType(fileName: string, providedType?: string): string {
  const trimmedType = (providedType ?? '').trim().toLowerCase();
  if (trimmedType.startsWith('audio/')) {
    return trimmedType;
  }

  const lower = (fileName ?? '').trim().toLowerCase();
  if (lower.endsWith('.wav')) return 'audio/wav';
  if (lower.endsWith('.mp3')) return 'audio/mpeg';
  if (lower.endsWith('.flac')) return 'audio/flac';
  if (lower.endsWith('.m4a') || lower.endsWith('.mp4')) return 'audio/mp4';
  if (lower.endsWith('.ogg')) return 'audio/ogg';
  if (lower.endsWith('.opus')) return 'audio/opus';
  if (lower.endsWith('.aac')) return 'audio/aac';
  if (lower.endsWith('.webm')) return 'audio/webm';
  return 'application/octet-stream';
}

export function formatAudioFormatLabel(fileName: string, mimeType: string): string {
  const lower = (fileName ?? '').trim().toLowerCase();
  if (lower.endsWith('.flac') || mimeType === 'audio/flac' || mimeType === 'audio/x-flac') return 'FLAC';
  if (lower.endsWith('.mp3') || mimeType === 'audio/mpeg' || mimeType === 'audio/mp3') return 'MP3';
  if (lower.endsWith('.m4a') || mimeType === 'audio/mp4' || mimeType === 'audio/x-m4a') return 'M4A';
  if (lower.endsWith('.ogg') || mimeType === 'audio/ogg') return 'OGG';
  if (lower.endsWith('.opus') || mimeType === 'audio/opus') return 'OPUS';
  if (lower.endsWith('.aac') || mimeType === 'audio/aac') return 'AAC';
  if (lower.endsWith('.webm') || mimeType === 'audio/webm') return 'WEBM';
  if (lower.endsWith('.wav') || mimeType === 'audio/wav' || mimeType === 'audio/x-wav') return 'WAV';
  return 'Áudio';
}

function formatHzPtBr(sampleRateHz: number): string {
  const rounded = Math.round(sampleRateHz);
  return rounded.toString().replace(/\B(?=(\d{3})+(?!\d))/g, '.');
}

function formatSampleRateLabel(
  sampleRateHz: number | null,
  channelCount: number | null,
  isDemoWav: boolean,
): string {
  if (sampleRateHz === null || !Number.isFinite(sampleRateHz) || sampleRateHz <= 0) {
    return 'Taxa não decodificada';
  }
  const hz = `${formatHzPtBr(sampleRateHz)} Hz`;
  if (isDemoWav) {
    return `${hz} · 16-bit PCM`;
  }
  if (channelCount === 1) return `${hz} · Mono`;
  if (channelCount === 2) return `${hz} · Estéreo`;
  if (channelCount && channelCount > 2) return `${hz} · ${channelCount} canais`;
  return hz;
}

function formatCompactSampleRate(
  sampleRateHz: number | null,
  formatLabel: string,
  isLocalUpload: boolean,
): string {
  if (sampleRateHz !== null && Number.isFinite(sampleRateHz) && sampleRateHz > 0) {
    const khzNum = sampleRateHz / 1000;
    const khz = Number.isInteger(khzNum) ? `${khzNum} kHz` : `${khzNum.toFixed(1)} kHz`;
    return isLocalUpload ? `${khz} · ${formatLabel}` : khz;
  }
  return isLocalUpload ? `Áudio local · ${formatLabel}` : formatLabel;
}

function formatDurationLabel(durationSec: number | null): string {
  if (durationSec === null || !Number.isFinite(durationSec) || durationSec <= 0) {
    return 'Duração indisponível';
  }
  return `0s - ${durationSec.toFixed(1)}s`;
}

export function extractWaveformFromAudioBuffer(
  buffer: AudioBuffer,
  barCount = WAVEFORM_BAR_COUNT,
): number[] {
  const length = buffer.length;
  const channelCount = Math.max(1, buffer.numberOfChannels || 1);
  if (!length || typeof buffer.getChannelData !== 'function') {
    return [...DEFAULT_FLAT_WAVEFORM];
  }

  const channels: Float32Array[] = [];
  for (let ch = 0; ch < channelCount; ch++) {
    channels.push(buffer.getChannelData(ch));
  }

  const points: number[] = [];
  const bucketSize = Math.max(1, Math.floor(length / barCount));

  for (let i = 0; i < barCount; i++) {
    const start = Math.floor((i * length) / barCount);
    const end = Math.min(length, Math.max(start + 1, Math.floor(((i + 1) * length) / barCount)));
    const stride = Math.max(1, Math.floor(bucketSize / 256));
    let maxAmp = 0;

    for (const data of channels) {
      const limit = Math.min(end, data.length);
      for (let s = start; s < limit; s += stride) {
        const val = Math.abs(data[s]);
        if (val > maxAmp) maxAmp = val;
      }
    }

    const clamped = Math.min(1, maxAmp);
    points.push(Math.max(4, Math.min(48, Math.round(clamped * 48))));
  }

  return points;
}

export function extractDownsampledMonoPcm(buffer: AudioBuffer): Float32Array {
  const srcRate = buffer.sampleRate > 0 ? buffer.sampleRate : DSP_TARGET_SAMPLE_RATE;
  const channelCount = Math.max(1, buffer.numberOfChannels || 1);
  const maxSrcSamples = Math.min(buffer.length, Math.floor(srcRate * DSP_MAX_DURATION_SEC));

  const mono = new Float32Array(maxSrcSamples);
  if (typeof buffer.getChannelData === 'function') {
    for (let ch = 0; ch < channelCount; ch++) {
      const channelData = buffer.getChannelData(ch);
      const limit = Math.min(maxSrcSamples, channelData.length);
      for (let i = 0; i < limit; i++) {
        mono[i] += channelData[i] / channelCount;
      }
    }
  }

  if (srcRate === DSP_TARGET_SAMPLE_RATE) {
    return mono.length > DSP_MAX_SAMPLES ? mono.subarray(0, DSP_MAX_SAMPLES) : mono;
  }

  const targetLen = Math.min(
    DSP_MAX_SAMPLES,
    Math.max(1, Math.floor((mono.length * DSP_TARGET_SAMPLE_RATE) / srcRate)),
  );
  const ratio = srcRate / DSP_TARGET_SAMPLE_RATE;
  const resampled = new Float32Array(targetLen);
  for (let i = 0; i < targetLen; i++) {
    const srcIdx = i * ratio;
    const idx0 = Math.floor(srcIdx);
    const idx1 = Math.min(mono.length - 1, idx0 + 1);
    const frac = srcIdx - idx0;
    resampled[i] = mono[idx0] * (1 - frac) + mono[idx1] * frac;
  }
  return resampled;
}

function readAscii(bytes: Uint8Array, offset: number, length: number): string {
  let out = '';
  for (let i = 0; i < length && offset + i < bytes.length; i++) {
    out += String.fromCharCode(bytes[offset + i]);
  }
  return out;
}

/**
 * Fallback parser strictly for uncompressed 16-bit PCM RIFF/WAVE demo buffers
 * when Web Audio API is unavailable (e.g. SSR or headless JSDOM).
 */
export function parseUncompressedPcmWav(
  bytes: Uint8Array | null,
): {sampleRateHz: number; channelCount: number; durationSec: number; waveformPoints: number[]} | null {
  if (!bytes || bytes.byteLength < 44) return null;
  if (readAscii(bytes, 0, 4) !== 'RIFF' || readAscii(bytes, 8, 4) !== 'WAVE') {
    return null;
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 12;
  let audioFormat = 0;
  let channelCount = 0;
  let sampleRateHz = 0;
  let bitsPerSample = 0;
  let dataOffset = -1;
  let dataSize = 0;

  while (offset + 8 <= bytes.byteLength) {
    const chunkId = readAscii(bytes, offset, 4);
    const chunkSize = view.getUint32(offset + 4, true);
    const chunkDataStart = offset + 8;

    if (chunkId === 'fmt ' && chunkDataStart + 16 <= bytes.byteLength) {
      audioFormat = view.getUint16(chunkDataStart, true);
      channelCount = view.getUint16(chunkDataStart + 2, true);
      sampleRateHz = view.getUint32(chunkDataStart + 4, true);
      bitsPerSample = view.getUint16(chunkDataStart + 14, true);
    } else if (chunkId === 'data') {
      dataOffset = chunkDataStart;
      dataSize = Math.min(chunkSize, bytes.byteLength - chunkDataStart);
      break;
    }

    offset = chunkDataStart + chunkSize + (chunkSize % 2);
  }

  if (
    audioFormat !== 1 ||
    bitsPerSample !== 16 ||
    channelCount <= 0 ||
    sampleRateHz <= 0 ||
    dataOffset < 0 ||
    dataSize < 2
  ) {
    return null;
  }

  const bytesPerFrame = channelCount * (bitsPerSample / 8);
  const totalFrames = Math.floor(dataSize / bytesPerFrame);
  const durationSec = totalFrames / sampleRateHz;

  const numSamples = Math.floor(dataSize / 2);
  const step = Math.max(1, Math.floor(numSamples / WAVEFORM_BAR_COUNT));
  const points: number[] = [];

  for (let i = 0; i < WAVEFORM_BAR_COUNT; i++) {
    let maxAmp = 0;
    const start = dataOffset + i * step * 2;
    const sampleStride = Math.max(1, Math.floor(step / 128));
    for (let s = 0; s < step && start + s * 2 + 1 < dataOffset + dataSize; s += sampleStride) {
      const val = Math.abs(view.getInt16(start + s * 2, true));
      if (val > maxAmp) maxAmp = val;
    }
    points.push(Math.max(4, Math.min(48, Math.round((maxAmp / 32768) * 48))));
  }

  return {sampleRateHz, channelCount, durationSec, waveformPoints: points};
}

@Injectable({providedIn: 'root'})
export class AudioDeckStore {
  private readonly destroyRef = inject(DestroyRef);
  private readonly c2paStore = inject(C2paInspectionStore);

  // Deck A state
  readonly audioABytes = signal<Uint8Array | null>(null);
  readonly audioAName = signal<string>('');
  readonly audioAMimeType = signal<string>('audio/wav');
  readonly audioASource = signal<AudioDeckSource>('demo');
  readonly audioAIsLocalUpload = computed<boolean>(() => this.audioASource() === 'local');
  readonly audioATampered = signal<boolean>(false);
  readonly audioAComputedSha = signal<string>('—');
  readonly audioAJumbfScan = signal<JumbfScanResult | null>(null);
  readonly audioASampleRateHz = signal<number | null>(null);
  readonly audioADurationSec = signal<number | null>(null);
  readonly audioAChannelCount = signal<number | null>(null);
  readonly audioAWaveformPoints = signal<readonly number[]>(DEFAULT_FLAT_WAVEFORM);
  readonly audioASizeKb = computed<string>(() => {
    const bytes = this.audioABytes();
    return bytes ? (bytes.byteLength / 1024).toFixed(1) : '0';
  });

  // Deck B state
  readonly audioBBytes = signal<Uint8Array | null>(null);
  readonly audioBName = signal<string>('');
  readonly audioBMimeType = signal<string>('audio/wav');
  readonly audioBSource = signal<AudioDeckSource>('demo');
  readonly audioBIsLocalUpload = computed<boolean>(() => this.audioBSource() === 'local');
  readonly audioBTampered = signal<boolean>(false);
  readonly audioBComputedSha = signal<string>('—');
  readonly audioBJumbfScan = signal<JumbfScanResult | null>(null);
  readonly audioBSampleRateHz = signal<number | null>(null);
  readonly audioBDurationSec = signal<number | null>(null);
  readonly audioBChannelCount = signal<number | null>(null);
  readonly audioBWaveformPoints = signal<readonly number[]>(DEFAULT_FLAT_WAVEFORM);
  readonly audioBSizeKb = computed<string>(() => {
    const bytes = this.audioBBytes();
    return bytes ? (bytes.byteLength / 1024).toFixed(1) : '0';
  });

  // Sequential single-file intake routing
  readonly intakeAudioTarget = signal<AudioDeckTarget>('A');

  // Monotonic sequence counters & cached decoded audio state
  private seqA = 0;
  private seqB = 0;
  private decodedMonoPcmA: Float32Array | null = null;
  private decodedMonoPcmB: Float32Array | null = null;
  private decodeErrorA: string | null = null;
  private decodeErrorB: string | null = null;
  private decodePromiseA: Promise<DecodedDeckMetadata> | null = null;
  private decodePromiseB: Promise<DecodedDeckMetadata> | null = null;

  private audioContext: AudioContext | null = null;
  private audioContextCtor: AudioContextCtor | null = null;

  constructor() {
    this.destroyRef.onDestroy(() => {
      if (this.audioContext && typeof this.audioContext.close === 'function') {
        void this.audioContext.close().catch(() => undefined);
      }
      this.audioContext = null;
      this.audioContextCtor = null;
    });
  }

  currentSeq(target: AudioDeckTarget): number {
    return target === 'A' ? this.seqA : this.seqB;
  }

  nextSeq(target: AudioDeckTarget): number {
    return target === 'A' ? ++this.seqA : ++this.seqB;
  }

  isWebAudioAvailable(): boolean {
    return getAudioContextCtor() !== null;
  }

  loadDemoScenario(scenario: SampleScenario): void {
    this.applyDemoDeck('A', scenario.audioAName, scenario.audioABytes);
    this.applyDemoDeck('B', scenario.audioBName, scenario.audioBBytes);
    this.intakeAudioTarget.set('A');
  }

  restoreDeckToDemo(target: AudioDeckTarget, scenario: SampleScenario): number {
    const name = target === 'A' ? scenario.audioAName : scenario.audioBName;
    const bytes = target === 'A' ? scenario.audioABytes : scenario.audioBBytes;
    const seq = this.applyDemoDeck(target, name, bytes);
    this.updateIntakeRouting();
    return seq;
  }

  async loadLocalFile(
    target: AudioDeckTarget,
    file: File,
    trustPolicy: TrustPolicy = 'signer_trusted',
  ): Promise<AudioDeckLoadResult> {
    if (typeof file.size === 'number' && file.size > MAX_LOCAL_AUDIO_BYTES) {
      const error = this.rejectOversizedFile(target, file.name, file.size);
      return {accepted: false, error};
    }

    const arrayBuffer = await file.arrayBuffer();
    const bytes = new Uint8Array(arrayBuffer);

    if (bytes.byteLength > MAX_LOCAL_AUDIO_BYTES) {
      const error = this.rejectOversizedFile(target, file.name, bytes.byteLength);
      return {accepted: false, error};
    }

    const seq = this.nextSeq(target);
    const mimeType = inferAudioMimeType(file.name, file.type);

    this.c2paStore.dismissDropzoneError();

    if (target === 'A') {
      this.audioASource.set('local');
      this.audioABytes.set(bytes);
      this.audioAName.set(file.name);
      this.audioAMimeType.set(mimeType);
      this.audioATampered.set(false);
      this.audioAComputedSha.set('—');
      this.audioAJumbfScan.set(null);
      this.audioASampleRateHz.set(null);
      this.audioADurationSec.set(null);
      this.audioAChannelCount.set(null);
      this.audioAWaveformPoints.set(DEFAULT_FLAT_WAVEFORM);
      this.decodedMonoPcmA = null;
      this.decodeErrorA = null;
      this.decodePromiseA = null;
    } else {
      this.audioBSource.set('local');
      this.audioBBytes.set(bytes);
      this.audioBName.set(file.name);
      this.audioBMimeType.set(mimeType);
      this.audioBTampered.set(false);
      this.audioBComputedSha.set('—');
      this.audioBJumbfScan.set(null);
      this.audioBSampleRateHz.set(null);
      this.audioBDurationSec.set(null);
      this.audioBChannelCount.set(null);
      this.audioBWaveformPoints.set(DEFAULT_FLAT_WAVEFORM);
      this.decodedMonoPcmB = null;
      this.decodeErrorB = null;
      this.decodePromiseB = null;
    }

    this.updateIntakeRouting();

    // Delegate abortable backend C2PA inspection to C2paInspectionStore
    void this.c2paStore.inspectLocalAudio(target, file, bytes, trustPolicy);

    // Single-pass Web Audio decoding for metadata, waveform, and DSP mono PCM
    this.startDeckDecode(target, bytes, seq, false);

    return {accepted: true, bytes, seq};
  }

  tamperDeck(target: AudioDeckTarget): {bytes: Uint8Array; seq: number} | null {
    const existing = target === 'A' ? this.audioABytes() : this.audioBBytes();
    if (!existing) return null;

    const tampered = new Uint8Array(existing.byteLength + 4);
    tampered.set(existing, 0);
    tampered.set([0xde, 0xad, 0xbe, 0xef], existing.byteLength);

    const seq = this.nextSeq(target);
    const isDemo = (target === 'A' ? this.audioASource() : this.audioBSource()) === 'demo';

    if (target === 'A') {
      this.audioATampered.set(true);
      this.audioABytes.set(tampered);
      this.audioAComputedSha.set('—');
      this.decodedMonoPcmA = null;
      this.decodeErrorA = null;
      this.decodePromiseA = null;
    } else {
      this.audioBTampered.set(true);
      this.audioBBytes.set(tampered);
      this.audioBComputedSha.set('—');
      this.decodedMonoPcmB = null;
      this.decodeErrorB = null;
      this.decodePromiseB = null;
    }

    this.startDeckDecode(target, tampered, seq, isDemo);

    return {bytes: tampered, seq};
  }

  setRegistrationResult(
    target: AudioDeckTarget,
    seq: number,
    sha256: string,
    jumbfScan: JumbfScanResult | null,
  ): boolean {
    if (seq !== this.currentSeq(target)) {
      return false;
    }
    if (target === 'A') {
      this.audioAComputedSha.set(sha256);
      this.audioAJumbfScan.set(jumbfScan);
    } else {
      this.audioBComputedSha.set(sha256);
      this.audioBJumbfScan.set(jumbfScan);
    }
    return true;
  }

  clearRegistrationState(target: AudioDeckTarget): void {
    if (target === 'A') {
      this.audioAComputedSha.set('—');
      this.audioAJumbfScan.set(null);
    } else {
      this.audioBComputedSha.set('—');
      this.audioBJumbfScan.set(null);
    }
  }

  async getDownsampledMonoPcm(
    target: AudioDeckTarget,
    options?: {forceRedecode?: boolean},
  ): Promise<Float32Array> {
    const forceRedecode = options?.forceRedecode ?? false;

    if (!forceRedecode) {
      const pending = target === 'A' ? this.decodePromiseA : this.decodePromiseB;
      if (pending) {
        const result = await pending;
        if (result.monoPcm) return result.monoPcm;
        if (result.decodeError) throw new Error(result.decodeError);
      }

      const cached = target === 'A' ? this.decodedMonoPcmA : this.decodedMonoPcmB;
      if (cached) return cached;

      const cachedErr = target === 'A' ? this.decodeErrorA : this.decodeErrorB;
      if (cachedErr) throw new Error(cachedErr);
    }

    const bytes = target === 'A' ? this.audioABytes() : this.audioBBytes();
    if (!bytes) {
      throw new Error(`Nenhum áudio carregado no Alvo ${target}.`);
    }

    const seq = this.currentSeq(target);
    const isDemo = (target === 'A' ? this.audioASource() : this.audioBSource()) === 'demo';
    const decoded = await this.decodeWithWebAudio(target, bytes, seq, isDemo);
    if (decoded.monoPcm) {
      return decoded.monoPcm;
    }
    throw new Error(decoded.decodeError || 'Falha ao decodificar áudio via Web Audio API.');
  }

  getDownloadPayload(target: AudioDeckTarget): AudioDownloadPayload | null {
    const bytes = target === 'A' ? this.audioABytes() : this.audioBBytes();
    if (!bytes) return null;
    const rawName = (target === 'A' ? this.audioAName() : this.audioBName()).trim();
    const mimeType = target === 'A' ? this.audioAMimeType() : this.audioBMimeType();
    const fileName = rawName || `audio_${target.toLowerCase()}.wav`;
    return {
      bytes,
      fileName,
      mimeType: mimeType || inferAudioMimeType(fileName),
    };
  }

  buildDeckView(target: AudioDeckTarget, ledger: ArkheLedger): AudioDeckView {
    const isA = target === 'A';
    const source = isA ? this.audioASource() : this.audioBSource();
    const isLocalUpload = source === 'local';
    const isTampered = isA ? this.audioATampered() : this.audioBTampered();
    const fileName = (isA ? this.audioAName() : this.audioBName()).trim();
    const mimeType = isA ? this.audioAMimeType() : this.audioBMimeType();
    const formatLabel = formatAudioFormatLabel(fileName, mimeType);
    const ledgerTarget = isA ? ledger.target_a : ledger.target_b;
    const sampleRateHz = isA ? this.audioASampleRateHz() : this.audioBSampleRateHz();
    const durationSec = isA ? this.audioADurationSec() : this.audioBDurationSec();
    const channelCount = isA ? this.audioAChannelCount() : this.audioBChannelCount();
    const waveformPoints = isA ? this.audioAWaveformPoints() : this.audioBWaveformPoints();
    const sizeKb = isA ? this.audioASizeKb() : this.audioBSizeKb();
    const computedSha = isA ? this.audioAComputedSha() : this.audioBComputedSha();

    const title = isLocalUpload
      ? fileName || `Alvo ${target}`
      : ledgerTarget.title || fileName || `Alvo ${target}`;

    const subtitleLabel = isLocalUpload ? 'Origem do Arquivo' : 'Compositor / Artista';
    const subtitle = isLocalUpload
      ? `Upload local · ${formatLabel}`
      : `${ledgerTarget.artist} (${ledgerTarget.year})`;

    const durationLabel = formatDurationLabel(durationSec);
    const waveformLabel = isLocalUpload
      ? durationSec !== null && durationSec > 0
        ? `Forma de Onda Decodificada (${durationLabel})`
        : 'Forma de Onda Decodificada'
      : `Osciloscópio PCM (${durationLabel})`;

    return {
      target,
      source,
      isLocalUpload,
      isTampered,
      title,
      fileName,
      mimeType,
      formatLabel,
      subtitleLabel,
      subtitle,
      sizeKb,
      sampleRateHz,
      sampleRateLabel: formatSampleRateLabel(sampleRateHz, channelCount, !isLocalUpload),
      compactFormatLabel: formatCompactSampleRate(sampleRateHz, formatLabel, isLocalUpload),
      durationSec,
      durationLabel,
      channelCount,
      waveformLabel,
      waveformPoints,
      computedSha,
      declaredSha: ledgerTarget.sha256,
    };
  }

  private applyDemoDeck(target: AudioDeckTarget, fileName: string, bytes: Uint8Array): number {
    const seq = this.nextSeq(target);
    const parsed = parseUncompressedPcmWav(bytes);

    if (target === 'A') {
      this.audioASource.set('demo');
      this.audioABytes.set(bytes);
      this.audioAName.set(fileName);
      this.audioAMimeType.set('audio/wav');
      this.audioATampered.set(false);
      this.audioAJumbfScan.set(null);
      this.audioASampleRateHz.set(parsed?.sampleRateHz ?? null);
      this.audioADurationSec.set(parsed?.durationSec ?? null);
      this.audioAChannelCount.set(parsed?.channelCount ?? null);
      this.audioAWaveformPoints.set(parsed?.waveformPoints ?? DEFAULT_FLAT_WAVEFORM);
      this.decodedMonoPcmA = null;
      this.decodeErrorA = null;
      this.decodePromiseA = null;
    } else {
      this.audioBSource.set('demo');
      this.audioBBytes.set(bytes);
      this.audioBName.set(fileName);
      this.audioBMimeType.set('audio/wav');
      this.audioBTampered.set(false);
      this.audioBJumbfScan.set(null);
      this.audioBSampleRateHz.set(parsed?.sampleRateHz ?? null);
      this.audioBDurationSec.set(parsed?.durationSec ?? null);
      this.audioBChannelCount.set(parsed?.channelCount ?? null);
      this.audioBWaveformPoints.set(parsed?.waveformPoints ?? DEFAULT_FLAT_WAVEFORM);
      this.decodedMonoPcmB = null;
      this.decodeErrorB = null;
      this.decodePromiseB = null;
    }

    return seq;
  }

  private updateIntakeRouting(): void {
    const aIsLocal = this.audioASource() === 'local';
    const bIsLocal = this.audioBSource() === 'local';
    if (aIsLocal && !bIsLocal) {
      this.intakeAudioTarget.set('B');
    } else if (!aIsLocal) {
      this.intakeAudioTarget.set('A');
    }
  }

  private rejectOversizedFile(target: AudioDeckTarget, fileName: string, byteLength: number): string {
    const sizeMb = (byteLength / (1024 * 1024)).toFixed(1);
    const maxMb = (MAX_LOCAL_AUDIO_BYTES / (1024 * 1024)).toFixed(0);
    const safeName = fileName || `Alvo ${target}`;
    const errorMsg = `Arquivo "${safeName}" (${sizeMb} MB) excede o limite máximo de ${maxMb} MB para análise local.`;
    this.c2paStore.setDropzoneError(errorMsg);
    this.c2paStore.addIntakeMessage(
      'error',
      `Alvo ${target}: arquivo acima do limite de ${maxMb} MB`,
      errorMsg,
    );
    return errorMsg;
  }

  private startDeckDecode(
    target: AudioDeckTarget,
    bytes: Uint8Array,
    seq: number,
    allowWavFallback: boolean,
  ): void {
    if (!this.isWebAudioAvailable()) {
      const fallback = allowWavFallback ? parseUncompressedPcmWav(bytes) : null;
      const meta: DecodedDeckMetadata = {
        sampleRateHz: fallback?.sampleRateHz ?? null,
        durationSec: fallback?.durationSec ?? null,
        channelCount: fallback?.channelCount ?? null,
        waveformPoints: fallback?.waveformPoints ?? DEFAULT_FLAT_WAVEFORM,
        monoPcm: null,
        decodeError: 'Web Audio API indisponível neste navegador.',
      };
      this.applyDecodedMetadata(target, seq, meta);
      return;
    }

    const promise = this.decodeWithWebAudio(target, bytes, seq, allowWavFallback);
    if (target === 'A') {
      this.decodePromiseA = promise;
    } else {
      this.decodePromiseB = promise;
    }
    void promise.finally(() => {
      if (target === 'A' && this.decodePromiseA === promise) {
        this.decodePromiseA = null;
      } else if (target === 'B' && this.decodePromiseB === promise) {
        this.decodePromiseB = null;
      }
    });
  }

  private async decodeWithWebAudio(
    target: AudioDeckTarget,
    bytes: Uint8Array,
    seq: number,
    allowWavFallback: boolean,
  ): Promise<DecodedDeckMetadata> {
    const AudioCtx = getAudioContextCtor();
    if (!AudioCtx) {
      const fallback = allowWavFallback ? parseUncompressedPcmWav(bytes) : null;
      const meta: DecodedDeckMetadata = {
        sampleRateHz: fallback?.sampleRateHz ?? null,
        durationSec: fallback?.durationSec ?? null,
        channelCount: fallback?.channelCount ?? null,
        waveformPoints: fallback?.waveformPoints ?? DEFAULT_FLAT_WAVEFORM,
        monoPcm: null,
        decodeError: 'Web Audio API indisponível neste navegador.',
      };
      this.applyDecodedMetadata(target, seq, meta);
      return meta;
    }

    try {
      if (!this.audioContext || this.audioContext.state === 'closed' || this.audioContextCtor !== AudioCtx) {
        this.audioContext = new AudioCtx();
        this.audioContextCtor = AudioCtx;
      }

      const arrayBuffer = new ArrayBuffer(bytes.byteLength);
      new Uint8Array(arrayBuffer).set(bytes);
      const decoded = await this.audioContext.decodeAudioData(arrayBuffer);

      const sampleRateHz = decoded.sampleRate > 0 ? decoded.sampleRate : null;
      const channelCount = Math.max(1, decoded.numberOfChannels || 1);
      const durationSec =
        decoded.duration > 0
          ? decoded.duration
          : sampleRateHz && decoded.length > 0
            ? decoded.length / sampleRateHz
            : null;

      const meta: DecodedDeckMetadata = {
        sampleRateHz,
        durationSec,
        channelCount,
        waveformPoints: extractWaveformFromAudioBuffer(decoded),
        monoPcm: extractDownsampledMonoPcm(decoded),
        decodeError: null,
      };
      this.applyDecodedMetadata(target, seq, meta);
      return meta;
    } catch (error: unknown) {
      const reason = error instanceof Error ? error.message : String(error);
      const fallback = allowWavFallback ? parseUncompressedPcmWav(bytes) : null;
      const meta: DecodedDeckMetadata = {
        sampleRateHz: fallback?.sampleRateHz ?? null,
        durationSec: fallback?.durationSec ?? null,
        channelCount: fallback?.channelCount ?? null,
        waveformPoints: fallback?.waveformPoints ?? DEFAULT_FLAT_WAVEFORM,
        monoPcm: null,
        decodeError: reason,
      };
      this.applyDecodedMetadata(target, seq, meta);
      return meta;
    }
  }

  private applyDecodedMetadata(
    target: AudioDeckTarget,
    seq: number,
    meta: DecodedDeckMetadata,
  ): void {
    if (seq !== this.currentSeq(target)) {
      return;
    }

    if (target === 'A') {
      this.audioASampleRateHz.set(meta.sampleRateHz);
      this.audioADurationSec.set(meta.durationSec);
      this.audioAChannelCount.set(meta.channelCount);
      this.audioAWaveformPoints.set(meta.waveformPoints);
      this.decodedMonoPcmA = meta.monoPcm;
      this.decodeErrorA = meta.decodeError;
    } else {
      this.audioBSampleRateHz.set(meta.sampleRateHz);
      this.audioBDurationSec.set(meta.durationSec);
      this.audioBChannelCount.set(meta.channelCount);
      this.audioBWaveformPoints.set(meta.waveformPoints);
      this.decodedMonoPcmB = meta.monoPcm;
      this.decodeErrorB = meta.decodeError;
    }
  }
}
