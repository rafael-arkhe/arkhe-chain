'use client';
import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from 'react';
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

export function resolveLauncherFocusIndex(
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

export interface LauncherKeyTransition {
  readonly open: boolean;
  readonly activeIndex: number;
  readonly focusTarget: 'none' | 'trigger' | 'item';
  readonly preventDefault: boolean;
  readonly stopPropagation: boolean;
}

export function resolveTriggerKeyTransition(
  open: boolean,
  currentIndex: number,
  key: string,
  itemCount: number,
): LauncherKeyTransition | null {
  if (itemCount <= 0) return null;
  const clampedCurrent = Math.max(0, Math.min(currentIndex, itemCount - 1));
  if (key === 'ArrowDown') {
    return {
      open: true,
      activeIndex: 0,
      focusTarget: 'item',
      preventDefault: true,
      stopPropagation: false,
    };
  }
  if (key === 'ArrowUp') {
    return {
      open: true,
      activeIndex: itemCount - 1,
      focusTarget: 'item',
      preventDefault: true,
      stopPropagation: false,
    };
  }
  if (key === 'Enter' || key === ' ') {
    if (open) {
      return {
        open: false,
        activeIndex: clampedCurrent,
        focusTarget: 'trigger',
        preventDefault: true,
        stopPropagation: false,
      };
    }
    return {
      open: true,
      activeIndex: clampedCurrent,
      focusTarget: 'item',
      preventDefault: true,
      stopPropagation: false,
    };
  }
  if (key === 'Escape' && open) {
    return {
      open: false,
      activeIndex: clampedCurrent,
      focusTarget: 'trigger',
      preventDefault: true,
      stopPropagation: true,
    };
  }
  return null;
}

export function resolveMenuKeyTransition(
  activeIndex: number,
  key: string,
  itemCount: number,
): LauncherKeyTransition | null {
  if (key === 'Escape') {
    return {
      open: false,
      activeIndex,
      focusTarget: 'trigger',
      preventDefault: true,
      stopPropagation: true,
    };
  }
  if (key === 'Tab') {
    return {
      open: false,
      activeIndex,
      focusTarget: 'none',
      preventDefault: false,
      stopPropagation: false,
    };
  }
  const nextIndex = resolveLauncherFocusIndex(activeIndex, key, itemCount);
  if (nextIndex >= 0) {
    return {
      open: true,
      activeIndex: nextIndex,
      focusTarget: 'item',
      preventDefault: true,
      stopPropagation: false,
    };
  }
  return null;
}

/**
 * Shared 9-dot app launcher menu allowing authenticated users to switch
 * cleanly between Arkhe-Intra Core, Arkhe Enterprise, and Arkhe GovTech.
 */
export function AppLauncher({ current, urls }: AppLauncherProps) {
  const surfaces = useMemo(
    () => getArkheSurfaces(urls),
    [urls?.core, urls?.enterprise, urls?.govtech],
  );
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
  const pendingFocusIndex = useRef<number | null>(null);

  useEffect(() => {
    if (!open || pendingFocusIndex.current === null) return;
    const targetIndex = pendingFocusIndex.current;
    pendingFocusIndex.current = null;
    itemRefs.current[targetIndex]?.focus();
  }, [open]);

  useEffect(() => {
    if (!open) return;
    function onPointerDown(event: MouseEvent) {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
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
    const transition = resolveTriggerKeyTransition(open, currentIndex, event.key, surfaces.length);
    if (!transition) return;
    if (transition.preventDefault) event.preventDefault();
    if (transition.stopPropagation) event.stopPropagation();
    if (transition.open) {
      openMenuAt(transition.activeIndex);
    } else {
      closeMenu(transition.focusTarget === 'trigger');
    }
  }

  function handleMenuKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    const transition = resolveMenuKeyTransition(activeIndex, event.key, surfaces.length);
    if (!transition) return;
    if (transition.preventDefault) event.preventDefault();
    if (transition.stopPropagation) event.stopPropagation();
    if (!transition.open) {
      closeMenu(transition.focusTarget === 'trigger');
      return;
    }
    setActiveIndex(transition.activeIndex);
    if (transition.focusTarget === 'item') {
      itemRefs.current[transition.activeIndex]?.focus();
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
        aria-controls={open ? menuId : undefined}
        onClick={handleTriggerClick}
        onKeyDown={handleTriggerKeyDown}
      >
        <Grip size={19} aria-hidden="true" />
      </button>
      {open ? (
        <div
          id={menuId}
          className="arkhe-launcher-menu"
          role="menu"
          aria-label="Ecossistema Arkhe"
          onKeyDown={handleMenuKeyDown}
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
                tabIndex={index === activeIndex ? 0 : -1}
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
