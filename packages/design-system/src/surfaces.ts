export type ArkheSurfaceId = 'core' | 'enterprise' | 'govtech';
export type SurfaceId = ArkheSurfaceId;

export interface ArkheSurfaceLink {
  readonly id: ArkheSurfaceId;
  readonly name: string;
  readonly description: string;
  readonly href: string;
}

export interface SurfacePalette {
  readonly id: SurfaceId;
  readonly name: string;
  readonly subtitle: string;
  readonly href: string;
  readonly accent: string;
  readonly accentHover: string;
  readonly accentSoft: string;
  readonly accentBorder: string;
  readonly accentInk: string;
  readonly onAccent: string;
  readonly sidebarIndicator: string;
  readonly sidebarBadge: string;
}

export interface SurfaceUrlOverrides {
  core?: string;
  enterprise?: string;
  govtech?: string;
}

export const SURFACE_IDS = ['core', 'enterprise', 'govtech'] as const;

export const LIGHT_SURFACES = Object.freeze({
  white: '#ffffff',
  canvas: '#f7f9fc',
  coolGray: '#f2f4f7',
  sidebar: '#131b2e',
});

export const DARK_SURFACES = Object.freeze({
  slate950: '#020617',
  slate900: '#0f172a',
  preflightCanvas: '#0d1322',
});

export const SURFACE_PALETTES: Readonly<Record<SurfaceId, SurfacePalette>> = Object.freeze({
  core: Object.freeze({
    id: 'core',
    name: 'Arkhe Core',
    subtitle: 'Infraestrutura criptográfica',
    href: '/',
    accent: '#004ac6',
    accentHover: '#003ea8',
    accentSoft: '#eff4ff',
    accentBorder: '#b4c5ff',
    accentInk: '#002b7a',
    onAccent: '#ffffff',
    sidebarIndicator: '#93c5fd',
    sidebarBadge: '#2563eb',
  }),
  enterprise: Object.freeze({
    id: 'enterprise',
    name: 'Arkhe Enterprise',
    subtitle: 'Workspace de evidências',
    href: '/enterprise',
    accent: '#006242',
    accentHover: '#005236',
    accentSoft: '#ecfdf5',
    accentBorder: '#a7f3d0',
    accentInk: '#003824',
    onAccent: '#ffffff',
    sidebarIndicator: '#4edea3',
    sidebarBadge: '#00704b',
  }),
  govtech: Object.freeze({
    id: 'govtech',
    name: 'Arkhe GovTech',
    subtitle: 'Conformidade pública',
    href: '/govtech',
    accent: '#166534',
    accentHover: '#14532d',
    accentSoft: '#f0fdf4',
    accentBorder: '#bbf7d0',
    accentInk: '#14532d',
    onAccent: '#ffffff',
    sidebarIndicator: '#86efac',
    sidebarBadge: '#166534',
  }),
});

export const SURFACES: readonly SurfacePalette[] = Object.freeze([
  SURFACE_PALETTES.core,
  SURFACE_PALETTES.enterprise,
  SURFACE_PALETTES.govtech,
]);

/**
 * Resolve o identificador da superfície ativa a partir do caminho da rota.
 */
export function resolveSurfaceFromPathname(pathname: string): SurfaceId {
  if (typeof pathname === 'string') {
    if (pathname === '/enterprise' || pathname.startsWith('/enterprise/')) return 'enterprise';
    if (pathname === '/govtech' || pathname.startsWith('/govtech/')) return 'govtech';
  }
  return 'core';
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
