/// <reference lib="webworker" />

import {computeAudioDspMetrics, createPreflightWorkerHandler} from './preflight-worker.handler';
import {PreflightWorkerRequest} from './preflight-worker.protocol';

export {computeAudioDspMetrics};

const handler = createPreflightWorkerHandler(response => {
  postMessage(response);
});

addEventListener('message', ({data}: MessageEvent<PreflightWorkerRequest>) => {
  void handler.handleMessage(data);
});
