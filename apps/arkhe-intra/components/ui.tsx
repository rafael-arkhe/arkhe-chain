'use client';

import type { ReactNode } from 'react';
import Link from 'next/link';
import {
  Digest as BaseDigest,
  LoadingCards,
  Notice,
  type DigestProps as BaseDigestProps,
} from '@arkhe/ui';
import { formatUiError } from '@/lib/client';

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
  retryDisabled?: boolean;
  fallbackHref?: string;
  fallbackLabel?: string;
  isEmpty?: boolean;
  emptyMessage?: string;
  children?: ReactNode;
}

export function QueryPanelState({
  isPending,
  isError,
  error,
  errorMessage = 'Não foi possível carregar os dados deste painel.',
  onRetry,
  retryLabel = 'Tentar novamente',
  retryDisabled = false,
  fallbackHref,
  fallbackLabel = 'Voltar',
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
    const resolvedMessage = formatUiError(error, errorMessage);
    return (
      <div className="query-panel-error">
        <Notice error>
          <span className="query-panel-error-text">{resolvedMessage}</span>
          {onRetry || fallbackHref ? (
            <div className="query-panel-error-actions">
              {onRetry ? (
                <button
                  type="button"
                  className="billing-retry-btn"
                  disabled={retryDisabled}
                  onClick={() => {
                    onRetry();
                  }}
                >
                  {retryLabel}
                </button>
              ) : null}
              {fallbackHref ? (
                <Link href={fallbackHref} className="billing-retry-btn query-panel-fallback-link">
                  {fallbackLabel}
                </Link>
              ) : null}
            </div>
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

export interface DigestProps extends BaseDigestProps {
  /** Renderiza o botão de digest em modo compacto para KPIs e células de tabela estreitas. */
  compact?: boolean;
  /** Classe CSS opcional aplicada ao contêiner externo quando compact ou className é informado. */
  className?: string;
}

export function Digest({ compact = false, className, ...props }: DigestProps) {
  if (!compact && !className) {
    return <BaseDigest {...props} />;
  }
  const wrapperClassName = [compact ? 'digest-compact' : '', className].filter(Boolean).join(' ');
  return (
    <span className={wrapperClassName} data-compact={compact ? 'true' : undefined}>
      <BaseDigest {...props} />
    </span>
  );
}

export {
  Badge,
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
