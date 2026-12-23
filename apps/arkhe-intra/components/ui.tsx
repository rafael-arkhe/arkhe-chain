'use client';

import type { ReactNode } from 'react';
import { LoadingCards, Notice } from '@arkhe/ui';

export interface PublicMainProps {
  children: ReactNode;
  className?: string;
  skipLabel?: string;
}

export function PublicMain({
  children,
  className = 'main-content',
  skipLabel = 'Pular para o conteúdo',
}: PublicMainProps) {
  return (
    <>
      <a className="skip" href="#conteudo">
        {skipLabel}
      </a>
      <main id="conteudo" tabIndex={-1} className={className}>
        {children}
      </main>
    </>
  );
}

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

export function QueryPanelState({
  isPending,
  isError,
  error,
  errorMessage = 'Não foi possível carregar os dados deste painel.',
  onRetry,
  retryLabel = 'Tentar novamente',
  isEmpty = false,
  emptyMessage,
  children,
}: QueryPanelStateProps) {
  if (isPending) {
    return (
      <div className="query-panel-loading" data-loading-state="loading" aria-busy="true">
        <LoadingCards />
      </div>
    );
  }
  if (isError) {
    const resolvedMessage =
      error instanceof Error && error.message.trim() ? error.message : errorMessage;
    return (
      <div className="query-panel-error">
        <Notice error>
          <span className="query-panel-error-text">{resolvedMessage}</span>
          {onRetry ? (
            <button
              type="button"
              className="billing-retry-btn"
              onClick={() => {
                onRetry();
              }}
            >
              {retryLabel}
            </button>
          ) : null}
        </Notice>
      </div>
    );
  }
  if (isEmpty && emptyMessage) {
    return <div className="billing-chart-empty">{emptyMessage}</div>;
  }
  return <>{children}</>;
}

export {
  Badge,
  Digest,
  Empty,
  isTau,
  LoadingCards,
  Notice,
  PageTitle,
  TAU,
  TauBadge,
} from '@arkhe/ui';
export type { Tau } from '@arkhe/ui';

export { ArkheDrawer, canCloseArkheDrawer, resolveDrawerModalState } from './drawer';
export type { ArkheDrawerMode, ArkheDrawerProps, DrawerModalState } from './drawer';
export { LiveStatus, resolveNextLiveMessage } from './live-status';
export type { LiveMessageResolution, LiveStatusProps } from './live-status';
export { CopyButton } from './copy-button';
export type { CopyButtonProps } from './copy-button';
export {
  CLIPBOARD_COPY_LIVE_REGION_PROPS,
  useClipboardCopy,
} from '../lib/use-clipboard-copy';
export type {
  ClipboardCopyLiveRegionProps,
  ClipboardCopyResetOptions,
  ClipboardCopyStatus,
  UseClipboardCopyOptions,
  UseClipboardCopyResult,
} from '../lib/use-clipboard-copy';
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
