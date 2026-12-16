/// <reference lib="webworker" />

import { AudioPitchAnalysisResult, extractMelodicNotesFromPcm } from './audio-pitch-tracker';

export interface AudioPitchWorkerRequest {
  requestId: number;
  samples: Float32Array;
  sampleRate: number;
}

export interface AudioPitchWorkerProgress {
  type: 'progress';
  requestId: number;
  stage: 'tracking';
  progress: number;
}

export interface AudioPitchWorkerResponse {
  type?: 'result' | 'error';
  requestId: number;
  result?: AudioPitchAnalysisResult;
  error?: string;
}

export type AudioPitchWorkerMessage = AudioPitchWorkerProgress | AudioPitchWorkerResponse;

const PROGRESS_THROTTLE_MS = 100; // Max 10 updates/sec

addEventListener('message', ({ data }: MessageEvent<AudioPitchWorkerRequest>) => {
  try {
    let lastSentAt = 0;
    const emitProgress = (progress: number) => {
      const now = Date.now();
      if (progress < 1 && now - lastSentAt < PROGRESS_THROTTLE_MS) {
        return;
      }
      lastSentAt = now;
      const progressMsg: AudioPitchWorkerProgress = {
        type: 'progress',
        requestId: data.requestId,
        stage: 'tracking',
        progress: Math.max(0, Math.min(1, progress)),
      };
      postMessage(progressMsg);
    };

    const result = extractMelodicNotesFromPcm(data.samples, data.sampleRate, emitProgress);
    const response: AudioPitchWorkerResponse = {
      type: 'result',
      requestId: data.requestId,
      result,
    };
    postMessage(response);
  } catch (err) {
    const response: AudioPitchWorkerResponse = {
      type: 'error',
      requestId: data.requestId,
      error: err instanceof Error ? err.message : 'Falha na extração de altura do áudio.',
    };
    postMessage(response);
  }
});
