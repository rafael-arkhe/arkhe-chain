'use client';

import { useRef, type ReactNode } from 'react';
import { resolveNextUsfTabIndex } from '@/lib/usf-studio';

export interface UsfSubTabItem<T extends string = string> {
  readonly id: T;
  readonly label: string;
}

export interface UsfSubTabsProps<T extends string = string> {
  readonly idPrefix: string;
  readonly ariaLabel: string;
  readonly tabs: ReadonlyArray<UsfSubTabItem<T>>;
  readonly value: T;
  readonly onValueChange: (next: T) => void;
  readonly children: ReactNode;
  readonly listClassName?: string;
  readonly panelClassName?: string;
}

/**
 * Barra de sub-abas acessível (padrão WAI-ARIA Tabs) com roving tabIndex,
 * navegação por teclado (ArrowLeft/ArrowRight/Home/End) e vínculo explícito
 * entre aba (`id`/`aria-controls`) e painel (`role="tabpanel"`/`aria-labelledby`).
 */
export function UsfSubTabs<T extends string = string>({
  idPrefix,
  ariaLabel,
  tabs,
  value,
  onValueChange,
  children,
  listClassName = 'usf-filters',
  panelClassName,
}: UsfSubTabsProps<T>) {
  const tabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const activeTabId = `${idPrefix}-tab-${value}`;
  const activePanelId = `${idPrefix}-panel-${value}`;

  return (
    <>
      <div className={listClassName} role="tablist" aria-label={ariaLabel}>
        {tabs.map((tab, idx) => {
          const selected = value === tab.id;
          return (
            <button
              key={tab.id}
              ref={el => {
                tabRefs.current[idx] = el;
              }}
              type="button"
              role="tab"
              id={`${idPrefix}-tab-${tab.id}`}
              tabIndex={selected ? 0 : -1}
              aria-selected={selected}
              aria-controls={`${idPrefix}-panel-${tab.id}`}
              className="usf-tab"
              onClick={() => onValueChange(tab.id)}
              onKeyDown={event => {
                const nextIdx = resolveNextUsfTabIndex(idx, event.key, tabs.length);
                if (nextIdx === null) return;
                event.preventDefault();
                onValueChange(tabs[nextIdx].id);
                tabRefs.current[nextIdx]?.focus();
              }}
            >
              {tab.label}
            </button>
          );
        })}
      </div>
      <div
        id={activePanelId}
        role="tabpanel"
        aria-labelledby={activeTabId}
        className={panelClassName}
      >
        {children}
      </div>
    </>
  );
}
