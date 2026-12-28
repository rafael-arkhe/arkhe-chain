'use client';

import type { ReactNode } from 'react';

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
 * Contrato de interface para sub-abas acessíveis (WAI-ARIA Tabs) do USF P7 Unified Studio.
 * Implementação completa entregue no commit seguinte.
 */
export function UsfSubTabs<T extends string = string>({
  children,
}: UsfSubTabsProps<T>) {
  return <>{children}</>;
}
