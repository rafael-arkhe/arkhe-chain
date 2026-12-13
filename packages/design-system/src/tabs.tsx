'use client';
import { useRef, type KeyboardEvent, type ReactNode } from 'react';

export interface ArkheTabItem<T extends string = string> {
  readonly id: T;
  readonly label: ReactNode;
  readonly disabled?: boolean;
}

export interface TabKeyTransition {
  readonly activeIndex: number;
  readonly preventDefault: boolean;
}

/**
 * Resolve o próximo índice de foco para uma lista horizontal de abas ARIA
 * com suporte a ArrowRight, ArrowLeft, Home e End com wrap-around.
 */
export function resolveTabFocusIndex(
  currentIndex: number,
  key: string,
  itemCount: number,
): number {
  if (itemCount <= 0) return -1;
  const normalizedCurrent =
    currentIndex >= 0 && currentIndex < itemCount ? currentIndex : 0;
  switch (key) {
    case 'ArrowRight':
      return (normalizedCurrent + 1) % itemCount;
    case 'ArrowLeft':
      return (normalizedCurrent - 1 + itemCount) % itemCount;
    case 'Home':
      return 0;
    case 'End':
      return itemCount - 1;
    default:
      return -1;
  }
}

export function resolveTabKeyTransition(
  currentIndex: number,
  key: string,
  itemCount: number,
): TabKeyTransition | null {
  const nextIndex = resolveTabFocusIndex(currentIndex, key, itemCount);
  if (nextIndex < 0) return null;
  return {
    activeIndex: nextIndex,
    preventDefault: true,
  };
}

export function getArkheTabId(id: string, idPrefix?: string): string {
  return idPrefix ? `${idPrefix}-tab-${id}` : `tab-${id}`;
}

export function getArkheTabPanelId(id: string, idPrefix?: string): string {
  return idPrefix ? `${idPrefix}-panel-${id}` : `panel-${id}`;
}

export interface ArkheTabListProps<T extends string = string> {
  readonly tabs: readonly ArkheTabItem<T>[];
  readonly activeTab: T;
  readonly onSelectTab: (id: T) => void;
  readonly ariaLabel: string;
  readonly idPrefix?: string;
  readonly className?: string;
  readonly tabClassName?: string;
  readonly activeTabClassName?: string;
}

/**
 * Primitivo compartilhado de barra de abas ARIA (WCAG 2.2 SC 4.1.2 e SC 2.1.1)
 * com roving tabIndex e navegação por teclado (ArrowLeft, ArrowRight, Home, End).
 */
export function ArkheTabList<T extends string = string>({
  tabs,
  activeTab,
  onSelectTab,
  ariaLabel,
  idPrefix,
  className,
  tabClassName = '',
  activeTabClassName = 'active',
}: ArkheTabListProps<T>) {
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const activeIndex = Math.max(
    0,
    tabs.findIndex(tab => tab.id === activeTab),
  );

  function handleKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    const transition = resolveTabKeyTransition(activeIndex, event.key, tabs.length);
    if (!transition) return;
    if (transition.preventDefault) event.preventDefault();

    let nextIndex = transition.activeIndex;
    const step = event.key === 'ArrowLeft' || event.key === 'End' ? -1 : 1;
    for (let attempts = 0; attempts < tabs.length; attempts++) {
      if (!tabs[nextIndex]?.disabled) break;
      nextIndex = (nextIndex + step + tabs.length) % tabs.length;
    }

    const nextTab = tabs[nextIndex];
    if (!nextTab || nextTab.disabled) return;

    onSelectTab(nextTab.id);
    tabRefs.current[nextIndex]?.focus();
  }

  return (
    <div
      className={className}
      role="tablist"
      aria-label={ariaLabel}
      onKeyDown={handleKeyDown}
    >
      {tabs.map((tab, index) => {
        const isSelected = tab.id === activeTab;
        const resolvedClassName = [tabClassName, isSelected ? activeTabClassName : '']
          .filter(Boolean)
          .join(' ');
        return (
          <button
            key={tab.id}
            ref={element => {
              tabRefs.current[index] = element;
            }}
            type="button"
            role="tab"
            id={getArkheTabId(tab.id, idPrefix)}
            aria-selected={isSelected}
            aria-controls={getArkheTabPanelId(tab.id, idPrefix)}
            tabIndex={isSelected ? 0 : -1}
            disabled={tab.disabled}
            className={resolvedClassName || undefined}
            onClick={() => {
              if (!tab.disabled) onSelectTab(tab.id);
            }}
          >
            {tab.label}
          </button>
        );
      })}
    </div>
  );
}

export interface ArkheTabPanelProps {
  readonly id: string;
  readonly idPrefix?: string;
  readonly active?: boolean;
  readonly className?: string;
  readonly children: ReactNode;
}

/**
 * Painel vinculado a uma aba ARIA via role="tabpanel", id e aria-labelledby.
 */
export function ArkheTabPanel({
  id,
  idPrefix,
  active = true,
  className,
  children,
}: ArkheTabPanelProps) {
  if (!active) return null;
  return (
    <div
      role="tabpanel"
      id={getArkheTabPanelId(id, idPrefix)}
      aria-labelledby={getArkheTabId(id, idPrefix)}
      className={className}
    >
      {children}
    </div>
  );
}
