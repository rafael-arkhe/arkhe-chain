export type SurfaceId = 'core' | 'enterprise' | 'govtech';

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

export declare const SURFACE_IDS: readonly ['core', 'enterprise', 'govtech'];

export declare const LIGHT_SURFACES: Readonly<{
  white: string;
  canvas: string;
  coolGray: string;
  sidebar: string;
}>;

export declare const DARK_SURFACES: Readonly<{
  slate950: string;
  slate900: string;
  preflightCanvas: string;
}>;

export declare const SURFACE_PALETTES: Readonly<Record<SurfaceId, SurfacePalette>>;

export declare const SURFACES: readonly SurfacePalette[];

export declare function resolveSurfaceFromPathname(pathname: string): SurfaceId;
