import {parseC2paManifestWithWasm} from './c2pa-wasm-parser';
import {sha256} from './crypto-utils';
import {JumbfScanResult, scanJumbfC2pa} from './jumbf-c2pa-scanner';
import {runPreflightVerificationCore} from './preflight-verifier-core';
import {PreflightWorkerRequest, PreflightWorkerResponse} from './preflight-worker.protocol';

export {scanJumbfC2pa};
export type {JumbfScanResult};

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
            const [digest, jumbfScan] = await Promise.all([
              sha256(bytes),
              Promise.resolve(scanJumbfC2pa(bytes))
            ]);
            const c2paParsed = jumbfScan.detected
              ? await parseC2paManifestWithWasm(bytes, digest)
              : {
                  hasManifest: false,
                  status: {
                    integrity: 'missing',
                    signature: 'missing',
                    hard_binding: 'missing',
                    trust: 'missing',
                  },
                  manifestDetail: null,
                  parseError: undefined,
                };
            audioDigests.set(message.audioId, digest);
            audioJumbfScans.set(message.audioId, jumbfScan);
            postResponse({
              type: 'AUDIO_REGISTERED',
              requestId: message.requestId,
              audioId: message.audioId,
              sha256: digest,
              jumbfScan,
              c2paStatus: c2paParsed.status,
              c2paManifestDetail: c2paParsed.manifestDetail,
              hasC2paManifest: c2paParsed.hasManifest,
              c2paError: c2paParsed.parseError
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
