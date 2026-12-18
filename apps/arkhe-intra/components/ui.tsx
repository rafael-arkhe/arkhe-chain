'use client';

import type { ReactNode } from 'react';

export interface QueryPanelStateProps {
  isPending: boolean;
  isError: boolean;
  error?: unknown;
  errorMessage?: string;
  onRetry?: () => void;
  retryLabel?: string;
  isEmpty?: boolean;
  emptyMessage?: string;
  children: ReactNode;
}

export {
  Badge,
  Digest,
  Empty,
  LoadingCards,
  Notice,
  PageTitle,
  PublicMain,
} from '@arkhe/ui';

export { ArkheDrawer, resolveDrawerModalState } from './drawer';
export type { ArkheDrawerMode, ArkheDrawerProps, DrawerModalState } from './drawer';
export { LiveStatus, resolveNextLiveMessage } from './live-status';
export type { LiveMessageResolution, LiveStatusProps } from './live-status';
export { CopyButton } from './copy-button';
export type { CopyButtonProps } from './copy-button';
export { PasswordField } from './password-field';
export type { PasswordFieldProps } from './password-field';
export { SearchFilterField } from './search-filter-field';
export type { SearchFilterFieldProps } from './search-filter-field';
export {
  FOCUSABLE_SELECTOR,
  getFocusableElements,
  resolveFocusTrapTarget,
  restoreFocusIfConnected,
  useFocusRestoration,
  useFocusTrap,
} from './focus';
export type { UseFocusRestorationOptions, UseFocusTrapOptions } from './focus';
