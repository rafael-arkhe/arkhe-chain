export type ArkheSurfaceId = 'core' | 'enterprise' | 'govtech';

export interface ArkheSurfaceLink {
  readonly id: ArkheSurfaceId;
  readonly name: string;
  readonly description: string;
  readonly href: string;
}

export interface SurfaceUrlOverrides {
  core?: string;
  enterprise?: string;
  govtech?: string;
}

export const DEFAULT_SURFACE_URLS: Readonly<Record<ArkheSurfaceId, string>> = Object.freeze({
  core: 'http://127.0.0.1:3003',
  enterprise: 'http://127.0.0.1:3004',
  govtech: 'http://127.0.0.1:3012',
});

function trimTrailingSlash(url: string): string {
  return url.replace(/\/+$/, '');
}

/**
 * Resolves the base URLs for the three standalone Arkhe web applications.
 * Reads NEXT_PUBLIC_ARKHE_*_URL at build/runtime when overrides are omitted.
 */
export function resolveSurfaceUrls(
  overrides: SurfaceUrlOverrides = {},
): Record<ArkheSurfaceId, string> {
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  const env = proc?.env ?? {};
  return {
    core: trimTrailingSlash(
      overrides.core || env.NEXT_PUBLIC_ARKHE_CORE_URL || DEFAULT_SURFACE_URLS.core,
    ),
    enterprise: trimTrailingSlash(
      overrides.enterprise ||
        env.NEXT_PUBLIC_ARKHE_ENTERPRISE_URL ||
        DEFAULT_SURFACE_URLS.enterprise,
    ),
    govtech: trimTrailingSlash(
      overrides.govtech || env.NEXT_PUBLIC_ARKHE_GOVTECH_URL || DEFAULT_SURFACE_URLS.govtech,
    ),
  };
}

export function getArkheSurfaces(overrides?: SurfaceUrlOverrides): readonly ArkheSurfaceLink[] {
  const urls = resolveSurfaceUrls(overrides);
  return [
    {
      id: 'core',
      name: 'Arkhe-Intra Core',
      description: 'Núcleo de documentos e evidências',
      href: urls.core,
    },
    {
      id: 'enterprise',
      name: 'Arkhe Enterprise',
      description: 'Governança e conformidade corporativa',
      href: urls.enterprise,
    },
    {
      id: 'govtech',
      name: 'Arkhe GovTech',
      description: 'Conformidade e operações públicas',
      href: urls.govtech,
    },
  ];
}
