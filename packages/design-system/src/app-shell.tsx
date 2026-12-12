'use client';
import type { ReactNode } from 'react';
import { AppLauncher } from './app-launcher.js';
import type { ArkheSurfaceId, SurfaceUrlOverrides } from './surfaces.js';

export interface TopbarNavItem {
  readonly key: string;
  readonly label: string;
  readonly href?: string;
  readonly active?: boolean;
  readonly onClick?: () => void;
}

export interface ArkheTopbarProps {
  currentSurface: ArkheSurfaceId;
  brandTitle: string;
  brandHref?: string;
  brandIcon: ReactNode;
  navItems?: readonly TopbarNavItem[];
  navLabel?: string;
  rightSlot?: ReactNode;
  surfaceUrls?: SurfaceUrlOverrides;
}

export function userInitials(name: string): string {
  return name
    .trim()
    .split(/\s+/)
    .slice(0, 2)
    .map(part => part[0]?.toUpperCase() ?? '')
    .join('');
}

/**
 * Unified single top-level white application bar shared across Arkhe standalone apps.
 */
export function ArkheTopbar({
  currentSurface,
  brandTitle,
  brandHref = '/',
  brandIcon,
  navItems,
  navLabel = 'Navegação principal',
  rightSlot,
  surfaceUrls,
}: ArkheTopbarProps) {
  return (
    <header className="arkhe-topbar">
      <div className="arkhe-topbar-inner">
        <div className="arkhe-topbar-left">
          <AppLauncher current={currentSurface} urls={surfaceUrls} />
          <a className="arkhe-brand" href={brandHref}>
            <span className="arkhe-brand-badge" aria-hidden="true">
              {brandIcon}
            </span>
            <span className="arkhe-brand-title">{brandTitle}</span>
          </a>
        </div>
        {navItems && navItems.length > 0 ? (
          <nav className="arkhe-nav" aria-label={navLabel}>
            {navItems.map(item =>
              item.href ? (
                <a
                  key={item.key}
                  href={item.href}
                  className={`arkhe-nav-link${item.active ? ' active' : ''}`}
                  aria-current={item.active ? 'page' : undefined}
                >
                  {item.label}
                </a>
              ) : (
                <button
                  key={item.key}
                  type="button"
                  className={`arkhe-nav-link${item.active ? ' active' : ''}`}
                  aria-current={item.active ? 'page' : undefined}
                  onClick={item.onClick}
                >
                  {item.label}
                </button>
              ),
            )}
          </nav>
        ) : null}
        {rightSlot ? <div className="arkhe-topbar-right">{rightSlot}</div> : null}
      </div>
    </header>
  );
}

export interface ArkheFooterProps {
  left: ReactNode;
  right?: ReactNode;
}

export function ArkheFooter({ left, right }: ArkheFooterProps) {
  return (
    <footer className="arkhe-footer">
      <div className="arkhe-footer-inner">
        <span>{left}</span>
        {right ? <span>{right}</span> : null}
      </div>
    </footer>
  );
}
