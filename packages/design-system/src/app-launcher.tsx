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
  const triggerRef = useRef<HTMLButtonElement>(null);
  const itemRefs = useRef<Array<HTMLAnchorElement | null>>([]);
  const pendingFocusIndexRef = useRef<number | null>(null);
  const surfaces = getArkheSurfaces(urls);

  useEffect(() => {
    if (!open) return;
    const activeIndex = surfaces.findIndex(surface => surface.id === current);
    const targetIndex = pendingFocusIndexRef.current ?? (activeIndex >= 0 ? activeIndex : 0);
    pendingFocusIndexRef.current = null;
    itemRefs.current[targetIndex]?.focus();
  }, [open, current, surfaces]);

  useEffect(() => {
    if (!open) return;
    function onPointerDown(event: MouseEvent) {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    }
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        setOpen(false);
        triggerRef.current?.focus();
      }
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
        ref={triggerRef}
        type="button"
        className="arkhe-launcher-btn"
        aria-label="Alternar aplicativo"
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen(value => !value)}
        onKeyDown={event => {
          if (event.key === 'ArrowDown') {
            event.preventDefault();
            const activeIndex = surfaces.findIndex(surface => surface.id === current);
            const targetIndex = activeIndex >= 0 ? activeIndex : 0;
            if (open) {
              itemRefs.current[targetIndex]?.focus();
            } else {
              pendingFocusIndexRef.current = targetIndex;
              setOpen(true);
            }
          } else if (event.key === 'ArrowUp') {
            event.preventDefault();
            const lastIndex = surfaces.length - 1;
            if (open) {
              itemRefs.current[lastIndex]?.focus();
            } else {
              pendingFocusIndexRef.current = lastIndex;
              setOpen(true);
            }
          }
        }}
      >
        <Grip size={19} aria-hidden="true" />
      </button>
      {open ? (
        <div
          className="arkhe-launcher-menu"
          role="menu"
          aria-label="Ecossistema Arkhe"
          onKeyDown={event => {
            const count = surfaces.length;
            if (count === 0) return;
            const currentIndex = itemRefs.current.findIndex(
              item => item === document.activeElement,
            );
            if (event.key === 'ArrowDown') {
              event.preventDefault();
              const nextIndex = currentIndex >= 0 ? (currentIndex + 1) % count : 0;
              itemRefs.current[nextIndex]?.focus();
            } else if (event.key === 'ArrowUp') {
              event.preventDefault();
              const prevIndex =
                currentIndex >= 0 ? (currentIndex - 1 + count) % count : count - 1;
              itemRefs.current[prevIndex]?.focus();
            } else if (event.key === 'Home') {
              event.preventDefault();
              itemRefs.current[0]?.focus();
            } else if (event.key === 'End') {
              event.preventDefault();
              itemRefs.current[count - 1]?.focus();
            } else if (event.key === 'Escape') {
              event.preventDefault();
              event.stopPropagation();
              setOpen(false);
              triggerRef.current?.focus();
            }
          }}
        >
          <div className="arkhe-launcher-heading">ECOSSISTEMA ARKHE</div>
          {surfaces.map((surface, index) => {
            const Icon = SURFACE_ICONS[surface.id];
            const isCurrent = surface.id === current;
            return (
              <a
                key={surface.id}
                ref={element => {
                  itemRefs.current[index] = element;
                }}
                role="menuitem"
                href={surface.href}
                tabIndex={isCurrent ? 0 : -1}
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
