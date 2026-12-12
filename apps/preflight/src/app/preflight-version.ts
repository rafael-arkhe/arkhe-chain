import versionManifest from '../../../../verification/preflight/version.json';

export interface PreflightVersionInfo {
  readonly version: string;
  readonly releaseDate: string;
  readonly downloadFilename: string;
  readonly versionTag: string;
  readonly releaseDateDisplay: string;
}

const PT_BR_MONTHS = [
  'jan',
  'fev',
  'mar',
  'abr',
  'mai',
  'jun',
  'jul',
  'ago',
  'set',
  'out',
  'nov',
  'dez',
] as const;

export function formatReleaseDatePtBr(isoDate: string): string {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(isoDate);
  if (!match) return isoDate;
  const [, year, monthStr, dayStr] = match;
  const month = PT_BR_MONTHS[Number(monthStr) - 1];
  if (!month) return isoDate;
  return `${Number(dayStr)} ${month} ${year}`;
}

export const PREFLIGHT_VERSION: PreflightVersionInfo = {
  version: versionManifest.version,
  releaseDate: versionManifest.releaseDate,
  downloadFilename: versionManifest.downloadFilename,
  versionTag: `v${versionManifest.version}`,
  releaseDateDisplay: formatReleaseDatePtBr(versionManifest.releaseDate),
};
