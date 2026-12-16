import { MelodicNote } from '../models/pipeline.model';
import { midiPitchToName } from './midi-parser';

export interface AudioPitchAnalysisResult {
  notes: MelodicNote[];
  bpm: number;
  durationSeconds: number;
  voicedFrameRatio: number;
}

const MIN_FREQ_HZ = 65.41; // C2
const MAX_FREQ_HZ = 1046.5; // C6
const YIN_THRESHOLD = 0.15;
const RMS_SILENCE_THRESHOLD = 0.015;
const MIN_NOTE_DURATION_SEC = 0.06;
const MAX_EXTRACTED_NOTES = 256;

function detectYinPitch(frame: Float32Array, sampleRate: number): number | null {
  const halfLen = Math.floor(frame.length / 2);
  const minTau = Math.max(2, Math.floor(sampleRate / MAX_FREQ_HZ));
  const maxTau = Math.min(halfLen - 1, Math.ceil(sampleRate / MIN_FREQ_HZ));
  if (minTau >= maxTau) return null;

  // Step 1 & 2: Difference function d(tau)
  const diff = new Float32Array(maxTau + 1);
  for (let tau = 1; tau <= maxTau; tau++) {
    let sum = 0;
    for (let i = 0; i < halfLen; i++) {
      const delta = frame[i] - frame[i + tau];
      sum += delta * delta;
    }
    diff[tau] = sum;
  }

  // Step 3: Cumulative mean normalized difference function (CMNDF)
  const cmndf = new Float32Array(maxTau + 1);
  cmndf[0] = 1;
  let runningSum = 0;
  for (let tau = 1; tau <= maxTau; tau++) {
    runningSum += diff[tau];
    cmndf[tau] = runningSum > 0 ? (diff[tau] * tau) / runningSum : 1;
  }

  // Step 4: Absolute threshold
  let tauEstimate = -1;
  for (let tau = minTau; tau <= maxTau; tau++) {
    if (cmndf[tau] < YIN_THRESHOLD) {
      while (tau + 1 <= maxTau && cmndf[tau + 1] < cmndf[tau]) {
        tau++;
      }
      tauEstimate = tau;
      break;
    }
  }

  if (tauEstimate === -1) {
    return null;
  }

  // Step 5: Parabolic interpolation for sub-sample precision
  let betterTau = tauEstimate;
  if (tauEstimate > minTau && tauEstimate < maxTau) {
    const s0 = cmndf[tauEstimate - 1];
    const s1 = cmndf[tauEstimate];
    const s2 = cmndf[tauEstimate + 1];
    const denom = 2 * s1 - s2 - s0;
    if (Math.abs(denom) > 1e-12) {
      betterTau = tauEstimate + (s2 - s0) / (2 * denom);
    }
  }

  const freq = sampleRate / betterTau;
  if (!Number.isFinite(freq) || freq < MIN_FREQ_HZ || freq > MAX_FREQ_HZ) {
    return null;
  }
  return freq;
}

function medianFilterPitches(pitches: (number | null)[]): (number | null)[] {
  const result: (number | null)[] = new Array(pitches.length).fill(null);
  for (let i = 0; i < pitches.length; i++) {
    const window: number[] = [];
    for (let k = Math.max(0, i - 1); k <= Math.min(pitches.length - 1, i + 1); k++) {
      const val = pitches[k];
      if (val !== null) window.push(val);
    }
    if (window.length >= 2) {
      window.sort((a, b) => a - b);
      result[i] = window[Math.floor(window.length / 2)];
    }
  }
  return result;
}

function estimateBpmFromOnsets(onsetsSec: number[]): number {
  if (onsetsSec.length < 3) return 120;
  const iois: number[] = [];
  for (let i = 1; i < onsetsSec.length; i++) {
    const dt = onsetsSec[i] - onsetsSec[i - 1];
    if (dt >= 0.12 && dt <= 2.0) {
      iois.push(dt);
    }
  }
  if (iois.length === 0) return 120;

  // Map each IOI into the 70-170 BPM octave range and take the median
  const candidateBpms = iois.map((dt) => {
    let bpm = 60 / dt;
    while (bpm < 70) bpm *= 2;
    while (bpm > 170) bpm /= 2;
    return bpm;
  });
  candidateBpms.sort((a, b) => a - b);
  const medianBpm = candidateBpms[Math.floor(candidateBpms.length / 2)];
  return Math.max(60, Math.min(180, Math.round(medianBpm)));
}

export function extractMelodicNotesFromPcm(
  samples: Float32Array,
  sampleRate: number,
  onProgress?: (progress: number) => void,
): AudioPitchAnalysisResult {
  if (!samples.length || sampleRate <= 0) {
    return { notes: [], bpm: 120, durationSeconds: 0, voicedFrameRatio: 0 };
  }

  const durationSeconds = Math.round((samples.length / sampleRate) * 10) / 10;
  const frameSize = sampleRate >= 32000 ? 2048 : 1024;
  const hopSize = Math.floor(frameSize / 4);
  const frameDurationSec = hopSize / sampleRate;
  const totalFrames = Math.max(1, Math.floor((samples.length - frameSize) / hopSize) + 1);

  const rawPitches: (number | null)[] = [];
  const frameRms: number[] = [];
  let voicedCount = 0;
  let processedFrames = 0;

  for (let start = 0; start + frameSize <= samples.length; start += hopSize) {
    const frame = samples.subarray(start, start + frameSize);
    let energy = 0;
    for (const sample of frame) {
      energy += sample * sample;
    }
    const rms = Math.sqrt(energy / frame.length);
    frameRms.push(rms);

    if (rms < RMS_SILENCE_THRESHOLD) {
      rawPitches.push(null);
      processedFrames++;
      if (onProgress && (processedFrames % 16 === 0 || processedFrames === totalFrames)) {
        onProgress(Math.min(1, processedFrames / totalFrames));
      }
      continue;
    }

    const f0 = detectYinPitch(frame, sampleRate);
    if (f0 !== null) {
      const midi = Math.round(69 + 12 * Math.log2(f0 / 440));
      if (midi >= 24 && midi <= 108) {
        rawPitches.push(midi);
        voicedCount++;
        processedFrames++;
        if (onProgress && (processedFrames % 16 === 0 || processedFrames === totalFrames)) {
          onProgress(Math.min(1, processedFrames / totalFrames));
        }
        continue;
      }
    }
    rawPitches.push(null);
    processedFrames++;
    if (onProgress && (processedFrames % 16 === 0 || processedFrames === totalFrames)) {
      onProgress(Math.min(1, processedFrames / totalFrames));
    }
  }

  const smoothed = medianFilterPitches(rawPitches);

  interface RawSegment {
    pitch: number;
    onsetSec: number;
    durationSec: number;
    rmsAvg: number;
  }

  const segments: RawSegment[] = [];
  let activePitch: number | null = null;
  let segStartIdx = 0;
  let segRmsSum = 0;
  let segFrameCount = 0;

  const flushSegment = (endIdx: number): void => {
    if (activePitch === null || segFrameCount === 0) return;
    const durationSec = (endIdx - segStartIdx) * frameDurationSec;
    if (durationSec >= MIN_NOTE_DURATION_SEC) {
      segments.push({
        pitch: activePitch,
        onsetSec: segStartIdx * frameDurationSec,
        durationSec,
        rmsAvg: segRmsSum / segFrameCount,
      });
    }
    activePitch = null;
    segRmsSum = 0;
    segFrameCount = 0;
  };

  for (let i = 0; i < smoothed.length; i++) {
    const pitch = smoothed[i];
    if (pitch === null) {
      flushSegment(i);
      continue;
    }
    if (activePitch === null) {
      activePitch = pitch;
      segStartIdx = i;
      segRmsSum = frameRms[i] ?? 0.1;
      segFrameCount = 1;
    } else if (pitch === activePitch) {
      segRmsSum += frameRms[i] ?? 0.1;
      segFrameCount++;
    } else {
      flushSegment(i);
      activePitch = pitch;
      segStartIdx = i;
      segRmsSum = frameRms[i] ?? 0.1;
      segFrameCount = 1;
    }
  }
  flushSegment(smoothed.length);

  const limitedSegments = segments.slice(0, MAX_EXTRACTED_NOTES);
  const bpm = estimateBpmFromOnsets(limitedSegments.map((s) => s.onsetSec));
  const beatsPerSec = bpm / 60;
  const firstOnsetSec = limitedSegments[0]?.onsetSec ?? 0;

  const notes: MelodicNote[] = limitedSegments.map((seg) => {
    const onsetBeats = (seg.onsetSec - firstOnsetSec) * beatsPerSec;
    const durationBeats = Math.max(0.125, seg.durationSec * beatsPerSec);
    const velocity = Math.max(40, Math.min(120, Math.round(seg.rmsAvg * 220)));
    return {
      pitch: seg.pitch,
      pitchName: midiPitchToName(seg.pitch),
      onset: Math.round(onsetBeats * 1000) / 1000,
      duration: Math.round(durationBeats * 1000) / 1000,
      velocity,
    };
  });

  const voicedFrameRatio = rawPitches.length > 0 ? voicedCount / rawPitches.length : 0;

  return {
    notes,
    bpm,
    durationSeconds,
    voicedFrameRatio: Math.round(voicedFrameRatio * 1000) / 1000,
  };
}
