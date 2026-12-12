'use client';
import { useEffect, useRef, useState } from 'react';
import { Grip, Landmark, LayoutGrid, ShieldCheck } from 'lucide-react';
import {
  getArkheSurfaces,
  type ArkheSurfaceId,
  type SurfaceUrlOverrides,
} from './surfaces.js';

export interface AppLauncherProps {
  current: ArkheSurfaceId;
  urls?: SurfaceUrlOverrides;
}

const SURFACE_ICONS = {
  core: LayoutGrid,
  enterprise: ShieldCheck,
  govtech: Landmark,
} as const;

/**
 * Shared 9-dot app launcher menu allowing authenticated users to switch
 * cleanly between Arkhe-Intra Core, Arkhe Enterprise, and Arkhe GovTech.
 */
export function AppLauncher({ current, urls }: AppLauncherProps) {
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);
  const surfaces = getArkheSurfaces(urls);

  useEffect(() => {
    if (!open) return;
    function onPointerDown(event: MouseEvent) {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    }
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') setOpen(false);
    }
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  return (
    <div className="arkhe-launcher" ref={containerRef}>
      <button
        type="button"
        className="arkhe-launcher-btn"
        aria-label="Alternar aplicativo"
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen(value => !value)}
      >
        <Grip size={19} aria-hidden="true" />
      </button>
      {open ? (
        <div
          className="arkhe-launcher-menu"
          role="menu"
          aria-label="Ecossistema Arkhe"
        >
          <div className="arkhe-launcher-heading">ECOSSISTEMA ARKHE</div>
          {surfaces.map(surface => {
            const Icon = SURFACE_ICONS[surface.id];
            const isCurrent = surface.id === current;
            return (
              <a
                key={surface.id}
                role="menuitem"
                href={surface.href}
                className={`arkhe-launcher-item${isCurrent ? ' active' : ''}`}
                aria-current={isCurrent ? 'page' : undefined}
                onClick={() => setOpen(false)}
              >
                <span className={`arkhe-launcher-icon ${surface.id}`} aria-hidden="true">
                  <Icon size={18} />
                </span>
                <span className="arkhe-launcher-copy">
                  <strong>{surface.name}</strong>
                  <small>{surface.description}</small>
                </span>
              </a>
            );
          })}
        </div>
      ) : null}
    </div>
  );
}
