import {parseC2paManifestWithWasm} from './c2pa-wasm-parser';
import {sha256} from './crypto-utils';
import {JumbfScanResult, scanJumbfC2pa} from './jumbf-c2pa-scanner';
import {runPreflightVerificationCore} from './preflight-verifier-core';
import {
  AudioMetricsDspResult,
  PreflightWorkerRequest,
  PreflightWorkerResponse
} from './preflight-worker.protocol';

export {scanJumbfC2pa};
export type {JumbfScanResult};

const MAX_ANALYSIS_SECONDS = 30;
const FFT_FRAME_SIZE = 1024;
const FFT_HOP_SIZE = 1024;
const MIN_CHROMA_HZ = 65.40639132514966; // C2

const HANN_WINDOW = (() => {
  const w = new Float32Array(FFT_FRAME_SIZE);
  const denom = FFT_FRAME_SIZE - 1;
  for (let i = 0; i < FFT_FRAME_SIZE; i++) {
    w[i] = 0.5 * (1 - Math.cos((2 * Math.PI * i) / denom));
  }
  return w;
})();

function fftInPlace(re: Float32Array, im: Float32Array): void {
  const n = re.length;
  // Bit-reversal permutation
  for (let i = 1, j = 0; i < n; i++) {
    let bit = n >> 1;
    while (j & bit) {
      j ^= bit;
      bit >>= 1;
    }
    j ^= bit;
    if (i < j) {
      const tr = re[i];
      re[i] = re[j];
      re[j] = tr;
      const ti = im[i];
      im[i] = im[j];
      im[j] = ti;
    }
  }

  // Iterative Cooley-Tukey radix-2 FFT
  for (let len = 2; len <= n; len <<= 1) {
    const halfLen = len >> 1;
    const angle = (-2 * Math.PI) / len;
    const wLenRe = Math.cos(angle);
    const wLenIm = Math.sin(angle);
    for (let i = 0; i < n; i += len) {
      let wRe = 1;
      let wIm = 0;
      for (let j = 0; j < halfLen; j++) {
        const uRe = re[i + j];
        const uIm = im[i + j];
        const vRe = re[i + j + halfLen] * wRe - im[i + j + halfLen] * wIm;
        const vIm = re[i + j + halfLen] * wIm + im[i + j + halfLen] * wRe;
        re[i + j] = uRe + vRe;
        im[i + j] = uIm + vIm;
        re[i + j + halfLen] = uRe - vRe;
        im[i + j + halfLen] = uIm - vIm;
        const nextWRe = wRe * wLenRe - wIm * wLenIm;
        wIm = wRe * wLenIm + wIm * wLenRe;
        wRe = nextWRe;
      }
    }
  }
}

interface TrackDspFeatures {
  rms: number;
  zcr: number;
  centroids: Float32Array;
  chroma: Float32Array;
}

function extractTrackDspFeatures(samples: Float32Array, sampleRate: number, maxSamples: number): TrackDspFeatures {
  const len = Math.min(samples.length, maxSamples);
  if (len <= 0) {
    return {
      rms: 0,
      zcr: 0,
      centroids: new Float32Array(0),
      chroma: new Float32Array(12)
    };
  }

  let sumSq = 0;
  let crossings = 0;
  for (let i = 0; i < len; i++) {
    const s = samples[i];
    sumSq += s * s;
    if (i > 0) {
      const prev = samples[i - 1];
      if ((s >= 0 && prev < 0) || (s < 0 && prev >= 0)) {
        crossings++;
      }
    }
  }
  const rms = Math.sqrt(sumSq / len);
  const zcr = len > 1 ? crossings / (len - 1) : 0;

  const frameCount = len <= FFT_FRAME_SIZE ? 1 : Math.floor((len - FFT_FRAME_SIZE) / FFT_HOP_SIZE) + 1;
  const centroids = new Float32Array(frameCount);
  const chroma = new Float32Array(12);
  const re = new Float32Array(FFT_FRAME_SIZE);
  const im = new Float32Array(FFT_FRAME_SIZE);
  const halfBins = FFT_FRAME_SIZE >> 1;
  const binHz = sampleRate / FFT_FRAME_SIZE;

  for (let f = 0; f < frameCount; f++) {
    const offset = f * FFT_HOP_SIZE;
    re.fill(0);
    im.fill(0);
    const frameEnd = Math.min(FFT_FRAME_SIZE, len - offset);
    for (let i = 0; i < frameEnd; i++) {
      re[i] = samples[offset + i] * HANN_WINDOW[i];
    }

    fftInPlace(re, im);

    let weightedFreqSum = 0;
    let magSum = 0;
    for (let k = 1; k <= halfBins; k++) {
      const magSq = re[k] * re[k] + im[k] * im[k];
      const mag = Math.sqrt(magSq);
      const freq = k * binHz;
      weightedFreqSum += freq * mag;
      magSum += mag;

      if (freq >= MIN_CHROMA_HZ && magSq > 0) {
        const midi = 69 + 12 * Math.log2(freq / 440);
        const pitchClass = ((Math.round(midi) % 12) + 12) % 12;
        chroma[pitchClass] += magSq;
      }
    }
    centroids[f] = magSum > 0 ? weightedFreqSum / magSum : 0;
  }

  return {rms, zcr, centroids, chroma};
}

function cosineSimilarity(a: Float32Array, b: Float32Array): number {
  const len = Math.min(a.length, b.length);
  if (len === 0) return 0;
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < len; i++) {
    dot += a[i] * b[i];
    normA += a[i] * a[i];
    normB += b[i] * b[i];
  }
  if (normA === 0 && normB === 0) return 1;
  if (normA === 0 || normB === 0) return 0;
  const sim = dot / (Math.sqrt(normA) * Math.sqrt(normB));
  return Math.max(0, Math.min(1, sim));
}

function pearsonCorrelation(a: Float32Array, b: Float32Array): number {
  const len = Math.min(a.length, b.length);
  if (len === 0) return 0;
  let meanA = 0;
  let meanB = 0;
  for (let i = 0; i < len; i++) {
    meanA += a[i];
    meanB += b[i];
  }
  meanA /= len;
  meanB /= len;

  let cov = 0;
  let varA = 0;
  let varB = 0;
  for (let i = 0; i < len; i++) {
    const da = a[i] - meanA;
    const db = b[i] - meanB;
    cov += da * db;
    varA += da * da;
    varB += db * db;
  }
  if (varA === 0 && varB === 0) {
    return Math.abs(meanA - meanB) < 1e-12 ? 1 : 0;
  }
  if (varA === 0 || varB === 0) return 0;
  const corr = cov / Math.sqrt(varA * varB);
  return Math.max(-1, Math.min(1, corr));
}

/**
 * Deterministic client-side PCM comparative DSP extractor.
 * Capped to the first 30 seconds at the provided sample rate to bound memory and latency.
 */
export function computeAudioDspMetrics(
  pcmA: Float32Array,
  pcmB: Float32Array,
  sampleRate: number
): AudioMetricsDspResult {
  const startMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const safeSampleRate = sampleRate > 0 ? sampleRate : 16000;
  const maxSamples = Math.floor(safeSampleRate * MAX_ANALYSIS_SECONDS);

  const featA = extractTrackDspFeatures(pcmA, safeSampleRate, maxSamples);
  const featB = extractTrackDspFeatures(pcmB, safeSampleRate, maxSamples);

  const rmsEnergyDistance = Math.abs(featA.rms - featB.rms);
  const zeroCrossingDelta = Math.abs(featA.zcr - featB.zcr);
  const spectralCentroidCosine = cosineSimilarity(featA.centroids, featB.centroids);
  const chromaCorrelation = pearsonCorrelation(featA.chroma, featB.chroma);

  const analyzedSamples = Math.min(Math.max(pcmA.length, pcmB.length), maxSamples);
  const endMs = typeof performance !== 'undefined' ? performance.now() : Date.now();

  return {
    rmsEnergyDistance,
    zeroCrossingDelta,
    spectralCentroidCosine,
    chromaCorrelation,
    sampleRate: safeSampleRate,
    analyzedDurationSec: Number((analyzedSamples / safeSampleRate).toFixed(2)),
    computeTimeMs: Math.max(0, Number((endMs - startMs).toFixed(2)))
  };
}

export interface PreflightWorkerHandler {
  handleMessage(message: PreflightWorkerRequest): Promise<void>;
  getCachedDigest(audioId: string): string | undefined;
  getCachedJumbfScan(audioId: string): JumbfScanResult | undefined;
  getCachedCount(): number;
}

/**
 * Creates a stateful message handler for the preflight verification worker.
 * Caches SHA-256 digests and structural JUMBF/C2PA scans keyed by audioId so audio buffers
 * are hashed and scanned once and reused across subsequent verification runs.
 */
export function createPreflightWorkerHandler(
  postResponse: (response: PreflightWorkerResponse) => void
): PreflightWorkerHandler {
  const audioDigests = new Map<string, string>();
  const audioJumbfScans = new Map<string, JumbfScanResult>();
  let latestVerificationRequestId = 0;

  return {
    async handleMessage(message: PreflightWorkerRequest): Promise<void> {
      try {
        switch (message.type) {
          case 'REGISTER_AUDIO': {
            const bytes = new Uint8Array(message.buffer);
            const [digest, jumbfScan, c2paParsed] = await Promise.all([
              sha256(bytes),
              Promise.resolve(scanJumbfC2pa(bytes)),
              parseC2paManifestWithWasm(bytes)
            ]);
            audioDigests.set(message.audioId, digest);
            audioJumbfScans.set(message.audioId, jumbfScan);
            postResponse({
              type: 'AUDIO_REGISTERED',
              requestId: message.requestId,
              audioId: message.audioId,
              sha256: digest,
              jumbfScan,
              hasC2paManifest: c2paParsed.hasManifest,
              c2paStatus: c2paParsed.status,
              c2paManifestDetail: c2paParsed.manifestDetail,
              c2paError: c2paParsed.parseError ?? null
            });
            return;
          }

          case 'RELEASE_AUDIO': {
            audioDigests.delete(message.audioId);
            audioJumbfScans.delete(message.audioId);
            postResponse({
              type: 'AUDIO_RELEASED',
              requestId: message.requestId,
              audioId: message.audioId
            });
            return;
          }

          case 'COMPUTE_AUDIO_METRICS': {
            const metrics = computeAudioDspMetrics(
              message.pcmA,
              message.pcmB,
              message.sampleRate
            );
            postResponse({
              type: 'AUDIO_METRICS_RESULT',
              requestId: message.requestId,
              metrics
            });
            return;
          }

          case 'RUN_VERIFICATION': {
            latestVerificationRequestId = Math.max(latestVerificationRequestId, message.requestId);
            const {payload} = message;
            const audioASha256 =
              (payload.audioAId ? audioDigests.get(payload.audioAId) : undefined) ??
              payload.audioASha256;
            const audioBSha256 =
              (payload.audioBId ? audioDigests.get(payload.audioBId) : undefined) ??
              payload.audioBSha256;

            const report = await runPreflightVerificationCore({
              ledger: payload.ledger,
              mode: payload.mode,
              trustPolicy: payload.trustPolicy,
              requireTrustPolicy: payload.requireTrustPolicy,
              audioASha256,
              audioBSha256,
              c2paAVerified: payload.c2paAVerified,
              c2paBVerified: payload.c2paBVerified,
              c2paVerifyAvailable: payload.c2paVerifyAvailable,
              c2paInstalledVersion: payload.c2paInstalledVersion,
              online: payload.online,
              solanaRpcUrl: payload.solanaRpcUrl
            });

            if (message.requestId < latestVerificationRequestId) {
              return;
            }

            postResponse({
              type: 'VERIFICATION_RESULT',
              requestId: message.requestId,
              report
            });
            return;
          }
        }
      } catch (error: unknown) {
        const errorMessage = error instanceof Error ? error.message : String(error);
        postResponse({
          type: 'ERROR',
          requestId: message.requestId,
          message: errorMessage
        });
      }
    },

    getCachedDigest(audioId: string): string | undefined {
      return audioDigests.get(audioId);
    },

    getCachedJumbfScan(audioId: string): JumbfScanResult | undefined {
      return audioJumbfScans.get(audioId);
    },

    getCachedCount(): number {
      return audioDigests.size;
    }
  };
}
