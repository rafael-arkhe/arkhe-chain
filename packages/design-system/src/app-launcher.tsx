'use client';
import { useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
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

function resolveLauncherFocusIndex(
  currentIndex: number,
  key: string,
  itemCount: number,
): number {
  if (itemCount <= 0) return -1;
  switch (key) {
    case 'ArrowDown':
      return (currentIndex + 1 + itemCount) % itemCount;
    case 'ArrowUp':
      return (currentIndex - 1 + itemCount) % itemCount;
    case 'Home':
      return 0;
    case 'End':
      return itemCount - 1;
    default:
      return -1;
  }
}

/**
 * Shared 9-dot app launcher menu allowing authenticated users to switch
 * cleanly between Arkhe-Intra Core, Arkhe Enterprise, and Arkhe GovTech.
 */
export function AppLauncher({ current, urls }: AppLauncherProps) {
  const surfaces = getArkheSurfaces(urls);
  const currentIndex = Math.max(
    0,
    surfaces.findIndex(surface => surface.id === current),
  );
  const [open, setOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(currentIndex);
  const menuId = useId();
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
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
    };
  }, [open]);

  function openMenuAt(index: number) {
    const clamped = Math.max(0, Math.min(index, surfaces.length - 1));
    setActiveIndex(clamped);
    pendingFocusIndex.current = clamped;
    setOpen(true);
  }

  function closeMenu(restoreFocus: boolean) {
    setOpen(false);
    if (restoreFocus) {
      triggerRef.current?.focus();
    }
  }

  function handleTriggerClick() {
    if (open) {
      closeMenu(false);
    } else {
      openMenuAt(currentIndex);
    }
  }

  function handleTriggerKeyDown(event: KeyboardEvent<HTMLButtonElement>) {
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      openMenuAt(0);
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      openMenuAt(surfaces.length - 1);
    } else if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      if (open) {
        closeMenu(true);
      } else {
        openMenuAt(currentIndex);
      }
    } else if (event.key === 'Escape' && open) {
      event.preventDefault();
      event.stopPropagation();
      closeMenu(true);
    }
  }

  function handleMenuKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      closeMenu(true);
      return;
    }
    if (event.key === 'Tab') {
      closeMenu(false);
      return;
    }
    const nextIndex = resolveLauncherFocusIndex(activeIndex, event.key, surfaces.length);
    if (nextIndex >= 0) {
      event.preventDefault();
      setActiveIndex(nextIndex);
      itemRefs.current[nextIndex]?.focus();
    }
  }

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
          id={menuId}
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
                onFocus={() => setActiveIndex(index)}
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
