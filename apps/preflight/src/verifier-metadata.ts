export const VERIFIER_VERSION = '23' as const;
export const VERIFIER_VERSION_TAG = `v${VERIFIER_VERSION}` as const;
export const VERIFIER_RELEASE_DATE = '2026-10-11' as const;
export const VERIFIER_RELEASE_DATE_LABEL = '11 out 2026' as const;
export const VERIFIER_SCRIPT_FILENAME = `arkhe_preflight_${VERIFIER_VERSION_TAG}.py` as const;
export const VERIFIER_APP_NAME = `Arkhe Preflight ${VERIFIER_VERSION_TAG} Provenance Engine` as const;

export const VERIFIER_METADATA = {
  version: VERIFIER_VERSION,
  versionTag: VERIFIER_VERSION_TAG,
  releaseDate: VERIFIER_RELEASE_DATE,
  releaseDateLabel: VERIFIER_RELEASE_DATE_LABEL,
  scriptFilename: VERIFIER_SCRIPT_FILENAME,
  appName: VERIFIER_APP_NAME,
} as const;

export type VerifierMetadata = typeof VERIFIER_METADATA;
