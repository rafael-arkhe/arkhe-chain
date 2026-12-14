/// <reference lib="webworker" />

import { AudioPitchAnalysisResult, extractMelodicNotesFromPcm } from './audio-pitch-tracker';

export interface AudioPitchWorkerRequest {
  requestId: number;
  samples: Float32Array;
  sampleRate: number;
}

export interface AudioPitchWorkerResponse {
  requestId: number;
  result?: AudioPitchAnalysisResult;
  error?: string;
}

addEventListener('message', ({ data }: MessageEvent<AudioPitchWorkerRequest>) => {
  try {
    const result = extractMelodicNotesFromPcm(data.samples, data.sampleRate);
    const response: AudioPitchWorkerResponse = {
      requestId: data.requestId,
      result,
    };
    postMessage(response);
  } catch (err) {
    const response: AudioPitchWorkerResponse = {
      requestId: data.requestId,
      error: err instanceof Error ? err.message : 'Falha na extração de altura do áudio.',
    };
    postMessage(response);
  }
});
