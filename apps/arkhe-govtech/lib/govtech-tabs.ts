export const GOVTECH_TABS = [
  'overview',
  'cases',
  'queue',
  'execution',
  'policies',
  'evidence',
  'connectors',
  'pilot',
  'verify',
] as const;

export type GovTechTab = (typeof GOVTECH_TABS)[number];

export const DEFAULT_GOVTECH_TAB: GovTechTab = 'overview';

const VALID_TABS: ReadonlySet<string> = new Set(GOVTECH_TABS);

export type GovTechSearchParamsInput =
  | URLSearchParams
  | Pick<URLSearchParams, 'get'>
  | Record<string, string | string[] | undefined>
  | string
  | null
  | undefined;

export type GovTechCurrentParamsInput =
  | URLSearchParams
  | Pick<URLSearchParams, 'toString'>
  | Record<string, string | string[] | undefined>
  | string
  | null
  | undefined;

export function isGovTechTab(value: unknown): value is GovTechTab {
  return typeof value === 'string' && VALID_TABS.has(value);
}

export function parseGovTechTab(searchParams?: GovTechSearchParamsInput): GovTechTab {
  if (searchParams == null) return DEFAULT_GOVTECH_TAB;

  let raw: string | null | undefined;
  if (typeof searchParams === 'string') {
    raw = new URLSearchParams(searchParams).get('tab');
  } else if (typeof (searchParams as Pick<URLSearchParams, 'get'>).get === 'function') {
    raw = (searchParams as Pick<URLSearchParams, 'get'>).get('tab');
  } else {
    const entry = (searchParams as Record<string, string | string[] | undefined>).tab;
    raw = Array.isArray(entry) ? entry[0] : entry;
  }

  if (typeof raw !== 'string') return DEFAULT_GOVTECH_TAB;
  const candidate = raw.trim();
  return isGovTechTab(candidate) ? candidate : DEFAULT_GOVTECH_TAB;
}

function toMutableSearchParams(currentParams?: GovTechCurrentParamsInput): URLSearchParams {
  if (currentParams == null) return new URLSearchParams();
  if (currentParams instanceof URLSearchParams) return new URLSearchParams(currentParams.toString());
  if (typeof currentParams === 'string') return new URLSearchParams(currentParams);
  if (typeof (currentParams as Pick<URLSearchParams, 'toString'>).toString === 'function' && Object.prototype.toString.call(currentParams) !== '[object Object]') {
    return new URLSearchParams((currentParams as Pick<URLSearchParams, 'toString'>).toString());
  }

  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(currentParams as Record<string, string | string[] | undefined>)) {
    if (Array.isArray(value)) {
      for (const item of value) {
        if (typeof item === 'string') params.append(key, item);
      }
    } else if (typeof value === 'string') {
      params.set(key, value);
    }
  }
  return params;
}

export function buildGovTechUrl(
  tab: GovTechTab | string,
  currentParams?: GovTechCurrentParamsInput,
): string {
  const normalizedTab = isGovTechTab(tab) ? tab : DEFAULT_GOVTECH_TAB;
  const params = toMutableSearchParams(currentParams);

  if (normalizedTab === DEFAULT_GOVTECH_TAB) {
    params.delete('tab');
  } else {
    params.set('tab', normalizedTab);
  }

  const query = params.toString();
  return query ? `/?${query}` : '/';
}
