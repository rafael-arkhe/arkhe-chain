export const SURFACE_IDS = /** @type {const} */ (['core', 'enterprise', 'govtech']);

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

export const SURFACE_PALETTES = Object.freeze({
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

export const SURFACES = Object.freeze([
  SURFACE_PALETTES.core,
  SURFACE_PALETTES.enterprise,
  SURFACE_PALETTES.govtech,
]);

/**
 * Resolve o identificador da superfície ativa a partir do caminho da rota.
 * @param {string} pathname
 * @returns {'core' | 'enterprise' | 'govtech'}
 */
export function resolveSurfaceFromPathname(pathname) {
  if (typeof pathname === 'string') {
    if (pathname === '/enterprise' || pathname.startsWith('/enterprise/')) return 'enterprise';
    if (pathname === '/govtech' || pathname.startsWith('/govtech/')) return 'govtech';
  }
  return 'core';
}
