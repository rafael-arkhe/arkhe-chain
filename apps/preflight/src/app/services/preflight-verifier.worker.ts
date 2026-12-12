/// <reference lib="webworker" />

import {createPreflightWorkerHandler} from './preflight-worker.handler';
import {PreflightWorkerRequest} from './preflight-worker.protocol';

const handler = createPreflightWorkerHandler(response => {
  postMessage(response);
});

addEventListener('message', ({data}: MessageEvent<PreflightWorkerRequest>) => {
  void handler.handleMessage(data);
});
